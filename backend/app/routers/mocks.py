"""SIMULADORES (mocks) controlados de módulos proveedores de MediNet-Core.

Se activan solo con IAM_MODO=mock / AUD_MODO=mock y se declaran explícitamente en el video y en el informe
(regla de transparencia de la EVA04). Reproducen el CONTRATO esperado, no la implementación del otro grupo:
- IAM (Grupo 2): login que emite JWT RS256 con kid + JWKS público para validar la firma.
- AUD (Grupo 1): webhook de ingesta autenticado (Bearer de servicio), idempotente y de solo inserción
  con hash encadenado, más una consulta de eventos para la consola.
"""
import hashlib
import hmac
import json
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import aud, iam, models, schemas
from ..config import get_settings
from ..database import es_postgres, get_db
from ..security import requiere_rol
from .auth import autenticar_credenciales

GENESIS = "0" * 64
_LOCK_AUD = 734_200

router_iam = APIRouter(prefix="/mock/iam", tags=["Mock IAM (Grupo 2)"])
router_aud = APIRouter(prefix="/mock/aud", tags=["Mock AUD (Grupo 1)"])
router_estado = APIRouter(prefix="/integraciones", tags=["Integraciones MediNet-Core"])


# ------------------------------------ IAM simulado ------------------------------------
@router_iam.get("/.well-known/jwks.json", summary="JWKS público del IAM simulado")
def jwks():
    return iam.jwks_mock()


@router_iam.post("/v1/auth/login", response_model=schemas.TokenOut, summary="Login del IAM simulado",
                 responses={401: {"model": schemas.Error}, 423: {"model": schemas.Error}})
def login_iam(datos: schemas.LoginIn, db: Session = Depends(get_db)):
    usuario = autenticar_credenciales(datos, db)
    return schemas.TokenOut(access_token=iam.emitir_token_mock(usuario), expira_en_min=get_settings().jwt_minutes)


# ------------------------------------ AUD simulado ------------------------------------
class EventoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id_evento: str = Field(pattern=r"^[0-9a-f-]{36}$")
    modulo: str = Field(pattern=r"^[A-Z]{3}$")
    tipo: str = Field(pattern=r"^[A-Z_]{3,40}$")
    severidad: Literal["INFO", "BAJA", "MEDIA", "ALTA", "CRITICA"]
    actor: str = Field(max_length=120)
    nodo: str = Field(max_length=60)
    ocurrido_en: str = Field(max_length=40)
    detalle: dict = Field(default_factory=dict)


class EventoOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    id_evento: str
    modulo: str
    tipo: str
    severidad: str
    actor: str
    detalle: str
    ocurrido_en: str
    hash: str


def _hash(e: EventoIn | models.MockAudEvento, detalle: str, anterior: str) -> str:
    contenido = json.dumps({"id": e.id_evento, "modulo": e.modulo, "tipo": e.tipo, "sev": e.severidad,
                            "actor": e.actor, "detalle": detalle, "t": e.ocurrido_en, "ant": anterior},
                           sort_keys=True)
    return hashlib.sha256(contenido.encode()).hexdigest()


def _servicio_autorizado(authorization: str | None = Header(None)) -> None:
    esperado = f"Bearer {aud.token_servicio()}"
    if authorization is None or not hmac.compare_digest(authorization, esperado):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Credencial de servicio inválida")


@router_aud.post("/v1/eventos", status_code=202, summary="Webhook de ingesta de eventos (simulado)",
                 dependencies=[Depends(_servicio_autorizado)])
def ingerir(evento: EventoIn, db: Session = Depends(get_db)):
    detalle = json.dumps(evento.detalle, sort_keys=True, ensure_ascii=False)[:500]
    if es_postgres():
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_AUD})
    anterior = db.scalar(select(models.MockAudEvento.hash).order_by(models.MockAudEvento.id.desc()).limit(1)) or GENESIS
    fila = models.MockAudEvento(id_evento=evento.id_evento, modulo=evento.modulo, tipo=evento.tipo,
                                severidad=evento.severidad, actor=evento.actor, detalle=detalle,
                                ocurrido_en=evento.ocurrido_en, hash_anterior=anterior,
                                hash=_hash(evento, detalle, anterior))
    db.add(fila)
    try:
        db.commit()
    except IntegrityError:  # id_evento repetido por reintento: idempotente
        db.rollback()
        return {"estado": "duplicado"}
    return {"estado": "recibido", "id": fila.id}


@router_aud.get("/v1/eventos", response_model=list[EventoOut], summary="Consola AUD: últimos eventos")
def listar(limite: int = Query(50, ge=1, le=200),
           severidad: Literal["INFO", "BAJA", "MEDIA", "ALTA", "CRITICA"] | None = None,
           db: Session = Depends(get_db), _: models.Usuario = Depends(requiere_rol("ADMIN", "QUIMICO_FARMACEUTICO"))):
    consulta = select(models.MockAudEvento).order_by(models.MockAudEvento.id.desc()).limit(limite)
    if severidad:
        consulta = consulta.where(models.MockAudEvento.severidad == severidad)
    return db.scalars(consulta).all()


@router_aud.get("/v1/verificar", response_model=schemas.CadenaOut, summary="Integridad de la cadena de AUD")
def verificar(db: Session = Depends(get_db), _: models.Usuario = Depends(requiere_rol("ADMIN", "QUIMICO_FARMACEUTICO"))):
    anterior, total = GENESIS, 0
    for e in db.scalars(select(models.MockAudEvento).order_by(models.MockAudEvento.id)):
        total += 1
        if e.hash_anterior != anterior or e.hash != _hash(e, e.detalle, anterior):
            return schemas.CadenaOut(integra=False, total_registros=total, primer_registro_invalido=e.id)
        anterior = e.hash
    return schemas.CadenaOut(integra=True, total_registros=total)


# ------------------------------------ Estado de integraciones ------------------------------------
@router_estado.get("/estado", summary="Mapa de integraciones inter-modulares (en vivo vs. mock)")
def estado(_: models.Usuario = Depends(requiere_rol("ADMIN", "QUIMICO_FARMACEUTICO", "TECNICO"))):
    s = get_settings()
    return {
        "modulo": "FAR (Grupo 5)",
        "nodo": s.node_name,
        "iam": iam.descripcion(),
        "aud": {"modo": s.aud_modo, "proveedor": "Grupo 1 (AUD)", "envio": "asíncrono, 3 reintentos, idempotente",
                "destino": "webhook simulado" if s.aud_modo == "mock" else ("desactivado" if s.aud_modo == "off" else s.aud_url),
                **aud.estadisticas},
        "dependencias_sinteticas": [
            {"modulo": "HCE (recetas)", "proveedor": "sin grupo asignado", "tratamiento": "recetas sintéticas creadas en FAR"},
            {"modulo": "PAC (pacientes)", "proveedor": "Grupo 6", "tratamiento": "RUT sintéticos válidos (módulo 11)"},
            {"modulo": "MED (médicos)", "proveedor": "Grupo 8", "tratamiento": "médico prescriptor no validado en línea"},
        ],
    }
