"""Configuración de pruebas. Local: SQLite en memoria. CI: PostgreSQL real (DATABASE_URL del pipeline)."""
import base64
import os
import uuid
from datetime import date, timedelta

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")
os.environ.setdefault("JWT_SECRET", "secreto-solo-para-pruebas-" + "x" * 40)
os.environ.setdefault("DATA_KEY", base64.b64encode(b"0" * 32).decode())
os.environ.setdefault("HMAC_KEY", "hmac-solo-para-pruebas-" + "y" * 32)
os.environ.setdefault("ADMIN_EMAIL", "admin@far.test")
os.environ.setdefault("ADMIN_PASSWORD", "AdminDePruebas#2026")
os.environ.setdefault("CORS_ORIGINS", "https://far.test")
os.environ.setdefault("IAM_MODO", "mock")   # las pruebas corren con el mismo modo que producción
os.environ.setdefault("AUD_MODO", "mock")
os.environ.setdefault("AUD_URL", "sin-destino")  # nunca se hace HTTP real en las pruebas

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

API = "/api/v1"


@pytest.fixture(autouse=True)
def eventos_aud(monkeypatch):
    """Los eventos hacia AUD se capturan en memoria (el webhook simulado se prueba por HTTP aparte)."""
    from app import aud
    enviados = []
    monkeypatch.setattr(aud, "_despachar", enviados.append)
    return enviados


@pytest.fixture(scope="session")
def client():
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


def login(client, email, password):
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def cabecera(token):
    return {"Authorization": f"Bearer {token}"}


def unico(n=8):
    return uuid.uuid4().hex[:n].upper()


@pytest.fixture(scope="session")
def admin(client):
    r = login(client, os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"])
    assert r.status_code == 200, r.text
    return cabecera(r.json()["access_token"])


@pytest.fixture
def crear_usuario(client, admin):
    def _crear(rol):
        email, clave = f"{unico().lower()}@far.test", "ClaveSegura#2026"
        assert client.post(f"{API}/auth/usuarios", headers=admin,
                           json={"email": email, "password": clave, "rol": rol}).status_code == 201
        return email, clave
    return _crear


@pytest.fixture
def medicamento(client, admin):
    def _crear(controlado=False):
        r = client.post(f"{API}/medicamentos", headers=admin, json={
            "codigo": unico(), "nombre": "Paracetamol 500 mg", "principio_activo": "Paracetamol",
            "es_controlado": controlado, "stock_minimo": 5})
        assert r.status_code == 201, r.text
        return r.json()
    return _crear


@pytest.fixture
def lote(client, admin):
    def _crear(medicamento_id, cantidad):
        r = client.post(f"{API}/lotes", headers=admin, json={
            "medicamento_id": medicamento_id, "numero_lote": f"L-{unico(6)}",
            "fecha_vencimiento": str(date.today() + timedelta(days=365)), "cantidad": cantidad})
        assert r.status_code == 201, r.text
        return r.json()
    return _crear


@pytest.fixture
def receta(client, admin):
    def _crear(medicamento_id, cantidad, rut="12.345.678-5"):
        r = client.post(f"{API}/recetas", headers=admin, json={
            "paciente_rut": rut, "medicamento_id": medicamento_id, "cantidad_prescrita": cantidad})
        assert r.status_code == 201, r.text
        return r.json()
    return _crear
