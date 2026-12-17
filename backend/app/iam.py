"""Integración con el módulo IAM (Autenticación y Gestión de Identidades, Grupo 2) de MediNet-Core.

Modelo de confianza (OWASP API2 / API5):
- AUTENTICACIÓN centralizada en IAM: FAR no emite tokens; solo valida los JWT que firma IAM
  (firma, algoritmo fijado, emisor `iss`, audiencia `aud`, expiración `exp`).
- AUTORIZACIÓN local en FAR (mínimo privilegio): el rol de farmacia se lee desde la BD de FAR por el
  email del token. Un usuario válido en IAM pero no habilitado en FAR recibe 403.

Modos (variable IAM_MODO):
- local  : comportamiento EVA03 (login propio, JWT HS256).
- mock   : IAM SIMULADO (RS256 + JWKS público) mientras el Grupo 2 no publique su endpoint.
- remoto : IAM real del Grupo 2 (login por HTTPS y validación por JWKS o secreto HS256 compartido).
"""
import base64
import json
import logging
import os
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models
from .config import get_settings

log = logging.getLogger("far.iam")
_AAD = b"mock-iam-llave"
_cache: dict = {}


class ErrorIAM(Exception):
    """IAM remoto no disponible o con respuesta inesperada (se traduce a 502)."""


# ------------------------------- IAM simulado (mock) -------------------------------
def _aes() -> AESGCM:
    return AESGCM(base64.b64decode(get_settings().data_key))


def asegurar_llave_mock(db: Session) -> None:
    """Crea (una sola vez, compartida por ambos nodos vía RDS) la llave RSA del IAM simulado."""
    fila = db.scalar(select(models.MockIamLlave).order_by(models.MockIamLlave.creada_en).limit(1))
    if fila is None:
        privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = privada.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        nonce = os.urandom(12)
        fila = models.MockIamLlave(kid=uuid.uuid4().hex[:16], privada_cifrada=nonce + _aes().encrypt(nonce, pem, _AAD))
        db.add(fila)
        db.flush()
    _cargar(fila)


def _cargar(fila: models.MockIamLlave) -> None:
    pem = _aes().decrypt(fila.privada_cifrada[:12], fila.privada_cifrada[12:], _AAD)
    privada = serialization.load_pem_private_key(pem, password=None)
    _cache.update(kid=fila.kid, privada=privada, publica=privada.public_key())


def _llave(db: Session | None = None):
    if "kid" not in _cache:
        if db is None:
            from .database import SessionLocal
            with SessionLocal() as sesion:
                fila = sesion.scalar(select(models.MockIamLlave).order_by(models.MockIamLlave.creada_en).limit(1))
        else:
            fila = db.scalar(select(models.MockIamLlave).order_by(models.MockIamLlave.creada_en).limit(1))
        if fila is None:
            raise ErrorIAM("IAM simulado sin llave inicializada")
        _cargar(fila)
    return _cache


def emitir_token_mock(usuario: models.Usuario) -> str:
    s, k = get_settings(), _llave()
    ahora = datetime.now(timezone.utc)
    payload = {"iss": s.iam_issuer, "aud": s.iam_audience, "sub": f"iam-{usuario.id}",
               s.iam_claim_email: usuario.email, "roles": [usuario.rol], "jti": uuid.uuid4().hex,
               "iat": ahora, "nbf": ahora, "exp": ahora + timedelta(minutes=s.jwt_minutes)}
    return jwt.encode(payload, k["privada"], algorithm="RS256", headers={"kid": k["kid"]})


def jwks_mock() -> dict:
    k = _llave()
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(k["publica"]))
    return {"keys": [{**jwk, "kid": k["kid"], "use": "sig", "alg": "RS256"}]}


# ------------------------------- IAM real (remoto) -------------------------------
@lru_cache
def _cliente_jwks(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=300, timeout=3)


def login_remoto(email: str, password: str) -> str:
    """Reenvía las credenciales al IAM del Grupo 2 por HTTPS y devuelve su JWT (FAR no las almacena)."""
    s = get_settings()
    if not (s.iam_login_url or "").startswith("https://"):
        raise ErrorIAM("IAM_LOGIN_URL debe ser HTTPS")
    cuerpo = json.dumps({s.iam_campo_usuario: email, "password": password}).encode()
    req = urllib.request.Request(s.iam_login_url, data=cuerpo, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # nosec B310
            datos = json.loads(r.read(65536))
    except urllib.error.HTTPError as e:
        if e.code in (400, 401, 403, 423):
            raise PermissionError(e.code) from None
        raise ErrorIAM(f"IAM respondió {e.code}") from None
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise ErrorIAM(type(e).__name__) from None
    token = datos.get(s.iam_campo_token) if isinstance(datos, dict) else None
    if not isinstance(token, str):
        raise ErrorIAM("respuesta de IAM sin token")
    return token


# ------------------------------- Validación del JWT (mock y remoto) -------------------------------
def validar_token(token: str) -> str:
    """Valida el JWT emitido por IAM y devuelve el email del usuario. Lanza jwt.PyJWTError si es inválido."""
    s = get_settings()
    opciones = {"require": ["exp", "iat", "iss"], "verify_aud": bool(s.iam_audience)}
    comunes = dict(issuer=s.iam_issuer, audience=s.iam_audience or None, options=opciones, leeway=30)
    if s.iam_modo == "mock":
        datos = jwt.decode(token, _llave()["publica"], algorithms=["RS256"], **comunes)
    elif s.iam_jwks_url:
        llave = _cliente_jwks(s.iam_jwks_url).get_signing_key_from_jwt(token)
        datos = jwt.decode(token, llave.key, algorithms=["RS256", "ES256"], **comunes)
    elif s.iam_hs256_secret:
        datos = jwt.decode(token, s.iam_hs256_secret, algorithms=["HS256"], **comunes)
    else:
        raise jwt.InvalidTokenError("IAM remoto sin JWKS ni secreto configurado")
    email = datos.get(s.iam_claim_email)
    if not isinstance(email, str) or "@" not in email:
        raise jwt.InvalidTokenError("token sin identidad")
    return email.lower()


def descripcion() -> dict:
    """Estado de la integración (para el panel de integraciones; sin secretos)."""
    s = get_settings()
    return {"modo": s.iam_modo, "emisor": s.iam_issuer, "audiencia": s.iam_audience,
            "proveedor": "Grupo 2 (IAM)",
            "jwks": ("/api/mock/iam/.well-known/jwks.json" if s.iam_modo == "mock"
                     else s.iam_jwks_url if s.iam_modo == "remoto" else None),
            "algoritmo": {"local": "HS256", "mock": "RS256"}.get(s.iam_modo,
                                                                 "RS256/ES256" if s.iam_jwks_url else "HS256")}
