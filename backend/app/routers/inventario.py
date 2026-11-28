"""Medicamentos y lotes (inventario de farmacia e insumos)."""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..audit import registrar_movimiento
from ..database import get_db
from ..security import requiere_rol, usuario_actual

router = APIRouter(tags=["Inventario"])
GESTORES = ("ADMIN", "QUIMICO_FARMACEUTICO")


def _con_stock(db: Session, consulta):
    stock = (select(models.Lote.medicamento_id, func.coalesce(func.sum(models.Lote.cantidad), 0).label("total"))
             .group_by(models.Lote.medicamento_id).subquery())
    filas = db.execute(consulta.add_columns(func.coalesce(stock.c.total, 0))
                       .outerjoin(stock, stock.c.medicamento_id == models.Medicamento.id)).all()
    return [schemas.MedicamentoOut.model_validate(m).model_copy(update={"stock_total": int(t)}) for m, t in filas]


@router.get("/medicamentos", response_model=list[schemas.MedicamentoOut], responses={401: {"model": schemas.Error}})
def listar_medicamentos(
        buscar: str | None = Query(None, max_length=60, pattern=r"^[\w áéíóúÁÉÍÓÚñÑ-]*$",
                                   description="Texto a buscar en el nombre (lista blanca de caracteres)"),
        limite: int = Query(50, ge=1, le=100), desde: int = Query(0, ge=0),
        db: Session = Depends(get_db), _: models.Usuario = Depends(usuario_actual)):
    consulta = select(models.Medicamento).order_by(models.Medicamento.id).offset(desde).limit(limite)
    if buscar:
        consulta = consulta.where(models.Medicamento.nombre.ilike(f"%{buscar}%"))  # parámetro enlazado (no SQLi)
    return _con_stock(db, consulta)


@router.get("/medicamentos/{medicamento_id}", response_model=schemas.MedicamentoOut,
            responses={404: {"model": schemas.Error}})
def obtener_medicamento(medicamento_id: int, db: Session = Depends(get_db),
                        _: models.Usuario = Depends(usuario_actual)):
    resultado = _con_stock(db, select(models.Medicamento).where(models.Medicamento.id == medicamento_id))
    if not resultado:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Medicamento no encontrado")
    return resultado[0]


@router.post("/medicamentos", response_model=schemas.MedicamentoOut, status_code=201,
             responses={403: {"model": schemas.Error}, 409: {"model": schemas.Error}})
def crear_medicamento(datos: schemas.MedicamentoIn, db: Session = Depends(get_db),
                      _: models.Usuario = Depends(requiere_rol(*GESTORES))):
    if db.scalar(select(models.Medicamento).where(models.Medicamento.codigo == datos.codigo)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe un medicamento con ese código")
    m = models.Medicamento(**datos.model_dump())
    db.add(m)
    db.commit()
    return schemas.MedicamentoOut.model_validate(m)


@router.post("/lotes", response_model=schemas.LoteOut, status_code=201,
             responses={403: {"model": schemas.Error}, 404: {"model": schemas.Error}, 409: {"model": schemas.Error}})
def ingresar_lote(datos: schemas.LoteIn, db: Session = Depends(get_db),
                  usuario: models.Usuario = Depends(requiere_rol(*GESTORES))):
    """Ingreso de stock. Genera un movimiento INGRESO en la auditoría inmutable."""
    if db.get(models.Medicamento, datos.medicamento_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Medicamento no encontrado")
    lote = models.Lote(**datos.model_dump(), version=1)
    db.add(lote)
    db.flush()
    registrar_movimiento(db, tipo="INGRESO", lote_id=lote.id, cantidad=lote.cantidad,
                         usuario_id=usuario.id, detalle=f"lote={lote.numero_lote}")
    db.commit()
    return lote


@router.get("/lotes/medicamento/{medicamento_id}", response_model=list[schemas.LoteOut])
def lotes_de_medicamento(medicamento_id: int, db: Session = Depends(get_db),
                         _: models.Usuario = Depends(usuario_actual)):
    return db.scalars(select(models.Lote).where(models.Lote.medicamento_id == medicamento_id)
                      .order_by(models.Lote.fecha_vencimiento)).all()
