"""Pruebas de la lógica de negocio del módulo FAR y protección de datos."""
from sqlalchemy import select

from app import models
from app.database import SessionLocal
from conftest import API, cabecera, login


def test_rut_se_guarda_cifrado_y_se_responde_enmascarado(medicamento, receta):
    m = medicamento()
    r = receta(m["id"], 1, rut="12.345.678-5")
    assert r["paciente_rut"] == "**.***.678-5"
    with SessionLocal() as db:
        fila = db.get(models.Receta, r["id"])
        assert b"12345678" not in fila.paciente_rut_cifrado
        assert "12345678" not in fila.paciente_rut_hash


def test_dispensacion_descuenta_stock(client, admin, medicamento, lote, receta):
    m = medicamento()
    lt = lote(m["id"], 10)
    rc = receta(m["id"], 3)
    r = client.post(f"{API}/dispensaciones", headers=admin, json={"receta_id": rc["id"], "lote_id": lt["id"]})
    assert r.status_code == 201, r.text
    assert r.json()["stock_restante"] == 7


def test_stock_insuficiente_responde_409_y_no_modifica(client, admin, medicamento, lote, receta):
    m = medicamento()
    lt = lote(m["id"], 2)
    rc = receta(m["id"], 5)
    assert client.post(f"{API}/dispensaciones", headers=admin, json={"receta_id": rc["id"], "lote_id": lt["id"]}).status_code == 409
    lotes = client.get(f"{API}/lotes/medicamento/{m['id']}", headers=admin).json()
    assert lotes[0]["cantidad"] == 2


def test_receta_no_se_dispensa_dos_veces(client, admin, medicamento, lote, receta):
    m = medicamento()
    lt = lote(m["id"], 10)
    rc = receta(m["id"], 1)
    cuerpo = {"receta_id": rc["id"], "lote_id": lt["id"]}
    assert client.post(f"{API}/dispensaciones", headers=admin, json=cuerpo).status_code == 201
    assert client.post(f"{API}/dispensaciones", headers=admin, json=cuerpo).status_code == 409


def test_controlado_requiere_quimico_farmaceutico(client, medicamento, lote, receta, crear_usuario):
    m = medicamento(controlado=True)
    lt = lote(m["id"], 10)
    rc = receta(m["id"], 1)
    email, clave = crear_usuario("TECNICO")
    token = login(client, email, clave).json()["access_token"]
    r = client.post(f"{API}/dispensaciones", headers=cabecera(token), json={"receta_id": rc["id"], "lote_id": lt["id"]})
    assert r.status_code == 403


def test_auditoria_es_integra_y_detecta_alteraciones(client, admin, medicamento, lote):
    m = medicamento()
    lote(m["id"], 4)
    r = client.get(f"{API}/movimientos/verificar", headers=admin).json()
    assert r["integra"] is True and r["total_registros"] >= 1
    with SessionLocal() as db:
        if db.bind.dialect.name != "sqlite":
            return  # en PostgreSQL el trigger impide modificar la tabla (ver test_concurrencia)
        mov = db.scalars(select(models.MovimientoStock).order_by(models.MovimientoStock.id)).first()
        mov.cantidad = 9999  # simulación de manipulación del historial
        db.commit()
    r = client.get(f"{API}/movimientos/verificar", headers=admin).json()
    assert r["integra"] is False


def test_lote_vencido_es_rechazado(client, admin, medicamento):
    m = medicamento()
    r = client.post(f"{API}/lotes", headers=admin, json={
        "medicamento_id": m["id"], "numero_lote": "VENCIDO-1", "fecha_vencimiento": "2020-01-01", "cantidad": 5})
    assert r.status_code == 422
