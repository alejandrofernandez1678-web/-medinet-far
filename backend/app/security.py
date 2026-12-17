"""Controles criptográficos y de identidad.

- Contraseñas: Argon2id (nunca cifrado reversible, nunca MD5/SHA1).
- Sesión: JWT HS256 con expiración corta (15 min). Se fija el algoritmo => se rechaza alg=none.
- Autorización: el rol se lee de la BD en cada petición, NO del token (evita manipular el rol).
- RUT del paciente (dato de salud): AES-256-GCM en reposo + HMAC como índice ciego + enmascarado.
"""
import base64
import hashlib
import hmac
import os
import re
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import iam, models
from .config import get_settings
from .database import get_db
from .logs import log_evento

# ----------------------------- Contraseñas -----------------------------
_ph = PasswordHasher()  # parámetros por defecto = Argon2id (RFC 9106)
HASH_FICTICIO = _ph.hash("hash-ficticio-para-tiempo-constante")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verificar_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ----------------------------- JWT -----------------------------
ALGORITMO = "HS256"
EMISOR = "medinet-far"
_bearer = HTTPBearer(auto_error=False)


def crear_token(usuario: models.Usuario) -> str:
    s = get_settings()
    ahora = datetime.now(timezone.utc)
    payload = {"sub": str(usuario.id), "rol": usuario.rol, "iss": EMISOR,
               "iat": ahora, "exp": ahora + timedelta(minutes=s.jwt_minutes)}
    return jwt.encode(payload, s.jwt_secret, algorithm=ALGORITMO)


def _no_autorizado() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "No autenticado o token inválido",
                         headers={"WWW-Authenticate": "Bearer"})


def usuario_actual(cred: HTTPAuthorizationCredentials | None = Depends(_bearer),
                   db: Session = Depends(get_db)) -> models.Usuario:
    """Autentica la petición. Con IAM_MODO mock/remoto solo se aceptan JWT firmados por IAM (Grupo 2)."""
    if cred is None:
        raise _no_autorizado()
    s = get_settings()
    try:
        if s.iam_modo == "local":
            datos = jwt.decode(cred.credentials, s.jwt_secret, algorithms=[ALGORITMO],
                               issuer=EMISOR, options={"require": ["exp", "sub", "iss"]})
            usuario = db.get(models.Usuario, int(datos["sub"]))
        else:
            email = iam.validar_token(cred.credentials)
            usuario = db.scalar(select(models.Usuario).where(models.Usuario.email == email))
            if usuario is None:  # identidad válida en IAM, pero sin habilitación en FAR
                log_evento("ACCESO_DENEGADO", motivo="usuario_iam_no_habilitado_en_far")
                raise HTTPException(status.HTTP_403_FORBIDDEN, "Usuario sin acceso al módulo FAR")
    except (jwt.PyJWTError, ValueError, iam.ErrorIAM):
        log_evento("TOKEN_INVALIDO")
        raise _no_autorizado()
    if usuario is None:
        raise _no_autorizado()
    return usuario


def requiere_rol(*roles: str):
    """RBAC: verifica el rol (leído desde la BD) en cada endpoint."""
    def _dependencia(usuario: models.Usuario = Depends(usuario_actual)) -> models.Usuario:
        if usuario.rol not in roles:
            log_evento("ACCESO_DENEGADO", usuario_id=usuario.id, rol=usuario.rol)
            raise HTTPException(status.HTTP_403_FORBIDDEN, "No tiene permisos para esta acción")
        return usuario
    return _dependencia


# ----------------------------- RUT (dato sensible) -----------------------------
_RUT_RE = re.compile(r"^(\d{7,8})-([\dK])$")


def _digito_verificador(cuerpo: str) -> str:
    suma, factor = 0, 2
    for d in reversed(cuerpo):
        suma += int(d) * factor
        factor = factor + 1 if factor < 7 else 2
    resto = 11 - (suma % 11)
    return "0" if resto == 11 else "K" if resto == 10 else str(resto)


def normalizar_rut(rut: str) -> str:
    """Whitelist estricta: formato 12345678-5 con dígito verificador correcto."""
    limpio = rut.replace(".", "").strip().upper()
    m = _RUT_RE.match(limpio)
    if not m or _digito_verificador(m.group(1)) != m.group(2):
        raise ValueError("RUT inválido")
    return limpio


def enmascarar_rut(rut: str) -> str:
    cuerpo, dv = rut.split("-")
    return f"**.***.{cuerpo[-3:]}-{dv}"


def _llave_datos() -> bytes:
    return base64.b64decode(get_settings().data_key)


def cifrar_rut(rut: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(_llave_datos()).encrypt(nonce, rut.encode(), b"far-rut")


def descifrar_rut(blob: bytes) -> str:
    return AESGCM(_llave_datos()).decrypt(blob[:12], blob[12:], b"far-rut").decode()


def hash_rut(rut: str) -> str:
    return hmac.new(get_settings().hmac_key.encode(), rut.encode(), hashlib.sha256).hexdigest()
