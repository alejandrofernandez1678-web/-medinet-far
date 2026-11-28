"""Prueba de condición de carrera con PostgreSQL real (se ejecuta en el pipeline CI).

Simula 2 nodos backend: 30 hilos con sesiones independientes intentan dispensar 30 recetas
de 1 unidad desde un lote con 10 unidades. Deben salir exactamente 10 y el stock quedar en 0.
"""
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import models
from app.database import SessionLocal, es_postgres
from app.services import dispensar_receta

pytestmark = pytest.mark.skipif(not es_postgres(), reason="requiere PostgreSQL (se ejecuta en CI)")


def test_rafaga_concurrente_no_deja_stock_negativo(medicamento, lote, receta):
    m = medicamento()
    lt = lote(m["id"], 10)
    recetas = [receta(m["id"], 1)["id"] for _ in range(30)]
    with SessionLocal() as db:
        admin_id = db.query(models.Usuario.id).filter_by(rol="ADMIN").first()[0]

    def intentar(receta_id):
        with SessionLocal() as db:
            usuario = db.get(models.Usuario, admin_id)
            try:
                dispensar_receta(db, receta_id, lt["id"], usuario)
                return 201
            except HTTPException as e:
                return e.status_code

    with ThreadPoolExecutor(max_workers=30) as ex:
        resultados = list(ex.map(intentar, recetas))

    assert resultados.count(201) == 10
    assert resultados.count(409) == 20
    with SessionLocal() as db:
        assert db.get(models.Lote, lt["id"]).cantidad == 0


def test_misma_receta_concurrente_se_dispensa_una_sola_vez(medicamento, lote, receta):
    m = medicamento()
    lt = lote(m["id"], 100)
    rc = receta(m["id"], 1)["id"]
    with SessionLocal() as db:
        admin_id = db.query(models.Usuario.id).filter_by(rol="ADMIN").first()[0]

    def intentar(_):
        with SessionLocal() as db:
            try:
                dispensar_receta(db, rc, lt["id"], db.get(models.Usuario, admin_id))
                return 201
            except HTTPException as e:
                return e.status_code

    with ThreadPoolExecutor(max_workers=10) as ex:
        resultados = list(ex.map(intentar, range(10)))
    assert resultados.count(201) == 1


def test_trigger_impide_modificar_auditoria(medicamento, lote):
    lote(medicamento()["id"], 3)
    with SessionLocal() as db, pytest.raises(DBAPIError):
        db.execute(text("UPDATE movimientos_stock SET cantidad = 9999"))
        db.commit()
