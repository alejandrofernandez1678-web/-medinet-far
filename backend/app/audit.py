"""Auditoría inmutable de movimientos de stock con hash encadenado.

Cada registro guarda el hash del anterior: si alguien altera o borra un registro histórico,
la verificación de la cadena lo detecta (No Repudio en STRIDE).
Con 2 nodos backend, un advisory lock de PostgreSQL serializa la escritura de la cadena.
"""
import hashlib
import json

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from . import models
from .database import es_postgres
from .logs import log_evento

GENESIS = "0" * 64
_LOCK_CADENA = 734_100


def _calcular_hash(tipo, lote_id, cantidad, usuario_id, detalle, fecha_iso, anterior) -> str:
    contenido = json.dumps({"tipo": tipo, "lote": lote_id, "cantidad": cantidad, "usuario": usuario_id,
                           "detalle": detalle, "fecha": fecha_iso, "anterior": anterior}, sort_keys=True)
    return hashlib.sha256(contenido.encode()).hexdigest()


def registrar_movimiento(db: Session, *, tipo: str, lote_id: int, cantidad: int,
                         usuario_id: int, detalle: str = "") -> models.MovimientoStock:
    if es_postgres():
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_CADENA})
    anterior = db.scalar(select(models.MovimientoStock.hash)
                         .order_by(models.MovimientoStock.id.desc()).limit(1)) or GENESIS
    fecha_iso = models.ahora().isoformat()
    h = _calcular_hash(tipo, lote_id, cantidad, usuario_id, detalle, fecha_iso, anterior)
    mov = models.MovimientoStock(tipo=tipo, lote_id=lote_id, cantidad=cantidad, usuario_id=usuario_id,
                                 detalle=detalle, fecha_iso=fecha_iso, hash_anterior=anterior, hash=h)
    db.add(mov)
    db.flush()
    log_evento("MOVIMIENTO_STOCK", movimiento=tipo, lote_id=lote_id, cantidad=cantidad, usuario_id=usuario_id)
    return mov


def verificar_cadena(db: Session) -> tuple[bool, int, int | None]:
    anterior, total = GENESIS, 0
    for m in db.scalars(select(models.MovimientoStock).order_by(models.MovimientoStock.id)):
        total += 1
        esperado = _calcular_hash(m.tipo, m.lote_id, m.cantidad, m.usuario_id, m.detalle, m.fecha_iso, anterior)
        if m.hash_anterior != anterior or m.hash != esperado:
            return False, total, m.id
        anterior = m.hash
    return True, total, None
