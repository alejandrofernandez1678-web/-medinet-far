"""Regla de negocio crítica del módulo FAR: dispensación concurrente segura.

Problema: con 2 nodos backend detrás del ALB, dos peticiones simultáneas pueden leer el mismo
stock y descontarlo dos veces (condición de carrera / race condition).

Solución (transacción ACID en RDS):
1. SELECT ... FOR UPDATE sobre la receta  -> solo una petición puede procesarla a la vez.
2. SELECT ... FOR UPDATE sobre el lote    -> el stock se lee y descuenta de forma serializada.
3. Validaciones de negocio con los datos ya bloqueados.
4. Respaldo en la BD: CHECK (cantidad >= 0) y UNIQUE (receta_id) en dispensaciones.
La cantidad a dispensar sale de la receta, nunca del cliente (evita manipulación / Tampering).
"""
from datetime import date

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models
from .audit import registrar_movimiento
from .logs import log_evento


def dispensar_receta(db: Session, receta_id: int, lote_id: int,
                     usuario: models.Usuario) -> tuple[models.Dispensacion, int]:
    try:
        receta = db.scalar(select(models.Receta).where(models.Receta.id == receta_id).with_for_update())
        if receta is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Receta no encontrada")
        if receta.estado != "PENDIENTE":
            raise HTTPException(status.HTTP_409_CONFLICT, "La receta ya fue dispensada o no está vigente")

        medicamento = db.get(models.Medicamento, receta.medicamento_id)
        if medicamento.es_controlado and usuario.rol == "TECNICO":
            log_evento("CONTROLADO_DENEGADO", usuario_id=usuario.id, receta_id=receta.id)
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                "Medicamento controlado: requiere Químico Farmacéutico")

        lote = db.scalar(select(models.Lote).where(models.Lote.id == lote_id).with_for_update())
        if lote is None or lote.medicamento_id != receta.medicamento_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Lote no encontrado para este medicamento")
        if lote.fecha_vencimiento <= date.today():
            raise HTTPException(status.HTTP_409_CONFLICT, "El lote está vencido")
        if lote.cantidad < receta.cantidad_prescrita:
            log_evento("STOCK_INSUFICIENTE", lote_id=lote.id, receta_id=receta.id)
            raise HTTPException(status.HTTP_409_CONFLICT, "Stock insuficiente en el lote")

        lote.cantidad -= receta.cantidad_prescrita
        lote.version += 1
        receta.estado = "DISPENSADA"
        dispensacion = models.Dispensacion(receta_id=receta.id, lote_id=lote.id,
                                           cantidad=receta.cantidad_prescrita, usuario_id=usuario.id)
        db.add(dispensacion)
        db.flush()
        registrar_movimiento(db, tipo="DISPENSACION", lote_id=lote.id, cantidad=-receta.cantidad_prescrita,
                             usuario_id=usuario.id, detalle=f"receta={receta.id}")
        db.commit()
        log_evento("DISPENSACION_OK", receta_id=receta.id, lote_id=lote.id, usuario_id=usuario.id,
                   controlado=medicamento.es_controlado)
        return dispensacion, lote.cantidad
    except Exception:
        db.rollback()  # libera los bloqueos de fila ante cualquier error
        raise
