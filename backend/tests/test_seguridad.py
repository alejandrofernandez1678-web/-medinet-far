"""Pruebas de controles de seguridad (OWASP Top 10 / ASVS)."""
import base64
import json

import jwt

from conftest import API, cabecera, login


def test_health_y_cabeceras_de_seguridad(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers["Strict-Transport-Security"].startswith("max-age=")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in r.headers
    assert r.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert r.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert r.headers["Cross-Origin-Embedder-Policy"] == "require-corp"


def test_swagger_desactivado_por_defecto_y_openapi_disponible(client):
    """Corrección DAST: /docs (CDN externo) apagado en producción; el contrato OpenAPI sigue publicado."""
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 200


def test_sin_token_responde_401(client):
    assert client.get(f"{API}/medicamentos").status_code == 401


def test_jwt_con_alg_none_es_rechazado(client):
    def b64(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    token = f'{b64({"alg": "none", "typ": "JWT"})}.{b64({"sub": "1", "rol": "ADMIN", "iss": "medinet-far", "exp": 9999999999})}.'
    assert client.get(f"{API}/medicamentos", headers=cabecera(token)).status_code == 401


def test_jwt_firmado_con_otra_llave_es_rechazado(client):
    token = jwt.encode({"sub": "1", "iss": "medinet-far", "exp": 9999999999}, "llave-del-atacante" * 3, algorithm="HS256")
    assert client.get(f"{API}/medicamentos", headers=cabecera(token)).status_code == 401


def test_rol_insuficiente_responde_403(client, crear_usuario):
    email, clave = crear_usuario("TECNICO")
    token = login(client, email, clave).json()["access_token"]
    r = client.post(f"{API}/medicamentos", headers=cabecera(token), json={
        "codigo": "ABCD1234", "nombre": "Ibuprofeno", "principio_activo": "Ibuprofeno"})
    assert r.status_code == 403


def test_inyeccion_sql_es_rechazada(client, admin):
    r = client.post(f"{API}/medicamentos", headers=admin, json={
        "codigo": "' OR 1=1--", "nombre": "x'); DROP TABLE lotes;--", "principio_activo": "x"})
    assert r.status_code == 422
    assert client.get(f"{API}/medicamentos", headers=admin, params={"buscar": "x' OR '1'='1"}).status_code == 422


def test_path_traversal_y_xss_son_rechazados(client, admin):
    r = client.post(f"{API}/lotes", headers=admin, json={
        "medicamento_id": 1, "numero_lote": "../../etc/passwd", "fecha_vencimiento": "2099-01-01", "cantidad": 1})
    assert r.status_code == 422
    r = client.post(f"{API}/medicamentos", headers=admin, json={
        "codigo": "XSSX0001", "nombre": "<script>alert(1)</script>", "principio_activo": "x"})
    assert r.status_code == 422


def test_campos_no_declarados_son_rechazados(client, admin):
    r = client.post(f"{API}/medicamentos", headers=admin, json={
        "codigo": "MASS0001", "nombre": "Test", "principio_activo": "Test", "id": 999})
    assert r.status_code == 422


def test_bloqueo_de_cuenta_tras_5_intentos(client, crear_usuario):
    email, clave = crear_usuario("TECNICO")
    for _ in range(5):
        assert login(client, email, "clave-incorrecta").status_code == 401
    assert login(client, email, clave).status_code == 423  # bloqueada aunque la clave sea correcta


def test_mensaje_de_login_no_revela_si_el_usuario_existe(client):
    r = login(client, "no-existe@far.test", "loquesea")
    assert r.status_code == 401
    assert r.json()["detail"] == "Credenciales inválidas"


def test_error_422_no_refleja_el_rut_enviado(client, admin):
    r = client.post(f"{API}/recetas", headers=admin, json={
        "paciente_rut": "12.345.678-9", "medicamento_id": 1, "cantidad_prescrita": 1})
    assert r.status_code == 422
    assert "345" not in r.text


def test_error_500_no_expone_traza(client):
    def falla():
        raise RuntimeError("detalle interno secreto")
    client.app.add_api_route("/_prueba_error", falla)
    r = client.get("/_prueba_error")
    assert r.status_code == 500
    assert "Traceback" not in r.text and "secreto" not in r.text
    assert "error_id" in r.json()
