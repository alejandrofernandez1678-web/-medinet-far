"""Recetas, dispensación y auditoría."""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..audit import verificar_cadena
from ..database import get_db
from ..logs import log_evento
from ..security import cifrar_rut, descifrar_rut, enmascarar_rut, hash_rut, requiere_rol
from ..services import dispensar_receta

router = APIRouter(tags=["Farmacia"])
GESTORES = ("ADMIN", "QUIMICO_FARMACEUTICO")
TODOS = ("ADMIN", "QUIMICO_FARMACEUTICO", "TECNICO")


def _receta_out(r: models.Receta) -> schemas.RecetaOut:
    return schemas.RecetaOut(id=r.id, paciente_rut=enmascarar_rut(descifrar_rut(r.paciente_rut_cifrado)),
                             medicamento_id=r.medicamento_id, cantidad_prescrita=r.cantidad_prescrita,
                             estado=r.estado)


@router.post("/recetas", response_model=schemas.RecetaOut, status_code=201,
             responses={403: {"model": schemas.Error}, 404: {"model": schemas.Error}})
def crear_receta(datos: schemas.RecetaIn, db: Session = Depends(get_db),
                 usuario: models.Usuario = Depends(requiere_rol(*GESTORES))):
    """Registra una receta. El RUT se guarda cifrado (AES-256-GCM) y se responde enmascarado."""
    if db.get(models.Medicamento, datos.medicamento_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Medicamento no encontrado")
    r = models.Receta(paciente_rut_hash=hash_rut(datos.paciente_rut),
                      paciente_rut_cifrado=cifrar_rut(datos.paciente_rut),
                      medicamento_id=datos.medicamento_id, cantidad_prescrita=datos.cantidad_prescrita,
                      estado="PENDIENTE", creada_por=usuario.id)
    db.add(r)
    db.commit()
    log_evento("RECETA_CREADA", receta_id=r.id, usuario_id=usuario.id)
    return _receta_out(r)


@router.get("/recetas/{receta_id}", response_model=schemas.RecetaOut, responses={404: {"model": schemas.Error}})
def obtener_receta(receta_id: int, db: Session = Depends(get_db),
                   _: models.Usuario = Depends(requiere_rol(*TODOS))):
    r = db.get(models.Receta, receta_id)
    if r is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Receta no encontrada")
    return _receta_out(r)


@router.post("/recetas/buscar", response_model=list[schemas.RecetaOut])
def buscar_recetas(datos: schemas.BusquedaRecetaIn, db: Session = Depends(get_db),
                   usuario: models.Usuario = Depends(requiere_rol(*GESTORES))):
    """Busca por RUT usando el índice ciego (HMAC). Va por POST para que el RUT no quede en URLs ni logs."""
    log_evento("BUSQUEDA_POR_PACIENTE", usuario_id=usuario.id)
    recetas = db.scalars(select(models.Receta).where(models.Receta.paciente_rut_hash == hash_rut(datos.paciente_rut))
                         .order_by(models.Receta.id.desc()).limit(50)).all()
    return [_receta_out(r) for r in recetas]


@router.post("/dispensaciones", response_model=schemas.DispensacionOut, status_code=201,
             responses={403: {"model": schemas.Error}, 404: {"model": schemas.Error},
                        409: {"model": schemas.Error, "description": "Stock insuficiente, lote vencido o receta ya dispensada"}})
def dispensar(datos: schemas.DispensacionIn, db: Session = Depends(get_db),
              usuario: models.Usuario = Depends(requiere_rol(*TODOS))):
    """Dispensa una receta desde un lote. Segura ante peticiones concurrentes entre nodos (ver services.py)."""
    d, restante = dispensar_receta(db, datos.receta_id, datos.lote_id, usuario)
    return schemas.DispensacionOut(id=d.id, receta_id=d.receta_id, lote_id=d.lote_id,
                                   cantidad=d.cantidad, stock_restante=restante)


@router.get("/movimientos", response_model=list[schemas.MovimientoOut], tags=["Auditoría"])
def listar_movimientos(limite: int = Query(100, ge=1, le=500), db: Session = Depends(get_db),
                       _: models.Usuario = Depends(requiere_rol(*GESTORES))):
    return db.scalars(select(models.MovimientoStock).order_by(models.MovimientoStock.id.desc()).limit(limite)).all()


@router.get("/movimientos/verificar", response_model=schemas.CadenaOut, tags=["Auditoría"])
def verificar_movimientos(db: Session = Depends(get_db), _: models.Usuario = Depends(requiere_rol(*GESTORES))):
    """Recalcula la cadena de hashes: detecta cualquier alteración del historial."""
    integra, total, invalido = verificar_cadena(db)
    return schemas.CadenaOut(integra=integra, total_registros=total, primer_registro_invalido=invalido)
