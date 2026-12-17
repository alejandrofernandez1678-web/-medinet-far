"""Integración inter-modular MediNet-Core: IAM (Grupo 2) y AUD (Grupo 1) en modo simulado."""
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app import aud, iam
from app.config import get_settings
from conftest import API, cabecera, login


def test_login_devuelve_jwt_rs256_emitido_por_iam(client):
    import os
    r = login(client, os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"])
    token = r.json()["access_token"]
    cab = jwt.get_unverified_header(token)
    datos = jwt.decode(token, options={"verify_signature": False})
    assert cab["alg"] == "RS256" and cab["kid"]
    assert datos["iss"] == "medinet-iam" and datos["aud"] == "medinet-far"


def test_jwks_publico_valida_la_firma(client, admin):
    jwks = client.get("/api/mock/iam/.well-known/jwks.json").json()
    assert jwks["keys"][0]["kty"] == "RSA" and "d" not in jwks["keys"][0]  # nunca la llave privada
    token = admin["Authorization"].split()[1]
    llave = jwt.PyJWK(jwks["keys"][0]).key
    jwt.decode(token, llave, algorithms=["RS256"], audience="medinet-far", issuer="medinet-iam")


def _token_atacante(**cambios):
    llave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ahora = datetime.now(timezone.utc)
    payload = {"iss": "medinet-iam", "aud": "medinet-far", "sub": "iam-1", "email": "admin@far.test",
               "iat": ahora, "exp": ahora + timedelta(minutes=5), **cambios}
    return jwt.encode(payload, llave, algorithm="RS256", headers={"kid": iam._llave()["kid"]})


def test_token_firmado_por_otra_llave_rsa_es_rechazado(client, admin):
    assert client.get(f"{API}/medicamentos", headers=cabecera(_token_atacante())).status_code == 401


def test_token_local_hs256_ya_no_es_aceptado(client, admin):
    s = get_settings()
    token = jwt.encode({"sub": "1", "iss": "medinet-far", "exp": 9999999999}, s.jwt_secret, algorithm="HS256")
    assert client.get(f"{API}/medicamentos", headers=cabecera(token)).status_code == 401


def test_token_para_otra_audiencia_es_rechazado(client, admin):
    ahora = datetime.now(timezone.utc)
    k = iam._llave()
    token = jwt.encode({"iss": "medinet-iam", "aud": "medinet-lab", "email": "admin@far.test",
                        "iat": ahora, "exp": ahora + timedelta(minutes=5)},
                       k["privada"], algorithm="RS256", headers={"kid": k["kid"]})
    assert client.get(f"{API}/medicamentos", headers=cabecera(token)).status_code == 401


def test_identidad_iam_sin_habilitacion_en_far_recibe_403(client, admin):
    fantasma = SimpleNamespace(id=999, email="externo@hospital.cl", rol="ADMIN")
    token = iam.emitir_token_mock(fantasma)
    assert client.get(f"{API}/medicamentos", headers=cabecera(token)).status_code == 403


def test_auth_yo_devuelve_rol_desde_far(client, admin):
    r = client.get(f"{API}/auth/yo", headers=admin)
    assert r.status_code == 200 and r.json()["rol"] == "ADMIN"


def test_eventos_criticos_se_envian_a_aud_sin_datos_sensibles(client, eventos_aud):
    login(client, "no-existe@far.test", "x")
    evento = next(e for e in eventos_aud if e["tipo"] == "LOGIN_FALLIDO")
    assert evento["modulo"] == "FAR" and evento["severidad"] == "MEDIA"
    uuid.UUID(evento["id_evento"])
    assert "rut" not in str(evento).lower()


def _evento():
    return {"id_evento": str(uuid.uuid4()), "modulo": "FAR", "tipo": "ACCESO_DENEGADO", "severidad": "ALTA",
            "actor": "7", "nodo": "pruebas", "ocurrido_en": datetime.now(timezone.utc).isoformat(), "detalle": {}}


def test_webhook_aud_exige_credencial_de_servicio(client):
    assert client.post("/api/mock/aud/v1/eventos", json=_evento()).status_code == 401
    assert client.post("/api/mock/aud/v1/eventos", json=_evento(),
                       headers={"Authorization": "Bearer falso"}).status_code == 401


def test_webhook_aud_es_idempotente_e_integro(client, admin):
    servicio = {"Authorization": f"Bearer {aud.token_servicio()}"}
    e = _evento()
    assert client.post("/api/mock/aud/v1/eventos", json=e, headers=servicio).json()["estado"] == "recibido"
    assert client.post("/api/mock/aud/v1/eventos", json=e, headers=servicio).json()["estado"] == "duplicado"
    assert client.get("/api/mock/aud/v1/eventos", headers=admin).status_code == 200
    assert client.get("/api/mock/aud/v1/verificar", headers=admin).json()["integra"] is True


def test_consola_aud_restringida_por_rol(client, crear_usuario):
    email, clave = crear_usuario("TECNICO")
    token = login(client, email, clave).json()["access_token"]
    assert client.get("/api/mock/aud/v1/eventos", headers=cabecera(token)).status_code == 403


def test_estado_de_integraciones(client, admin):
    r = client.get(f"{API}/integraciones/estado", headers=admin).json()
    assert r["iam"]["modo"] == "mock" and r["aud"]["modo"] == "mock"
