"""Contratos de la API (OpenAPI/Swagger) con validación por lista blanca (whitelisting).

- extra="forbid": rechaza campos no declarados (evita asignación masiva / mass assignment).
- Expresiones regulares estrictas: códigos, lotes, nombres y RUT solo aceptan caracteres permitidos,
  por lo que payloads de inyección (' OR 1=1--, ../../etc/passwd, <script>) fallan con 422.
"""
from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .security import normalizar_rut

PATRON_EMAIL = r"^[\w.+-]{1,64}@[\w-]{1,63}(\.[\w-]{1,63})+$"
PATRON_TEXTO = r"^[\w áéíóúÁÉÍÓÚñÑüÜ.,()%/+-]+$"
Rol = Literal["ADMIN", "QUIMICO_FARMACEUTICO", "TECNICO"]


class Estricto(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Salida(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------- Autenticación ----------
class LoginIn(Estricto):
    email: str = Field(max_length=120, pattern=PATRON_EMAIL, examples=["admin@far.cl"])
    password: str = Field(min_length=1, max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expira_en_min: int


class UsuarioIn(Estricto):
    email: str = Field(max_length=120, pattern=PATRON_EMAIL)
    password: str = Field(min_length=12, max_length=128, description="Mínimo 12 caracteres (OWASP ASVS)")
    rol: Rol


class UsuarioOut(Salida):
    id: int
    email: str
    rol: str


# ---------- Medicamentos y lotes ----------
class MedicamentoIn(Estricto):
    codigo: str = Field(pattern=r"^[A-Z0-9]{8}$", examples=["PARA0500"])
    nombre: str = Field(min_length=2, max_length=120, pattern=PATRON_TEXTO, examples=["Paracetamol 500 mg"])
    principio_activo: str = Field(min_length=2, max_length=120, pattern=PATRON_TEXTO, examples=["Paracetamol"])
    es_controlado: bool = False
    stock_minimo: int = Field(default=0, ge=0, le=100_000)


class MedicamentoOut(Salida):
    id: int
    codigo: str
    nombre: str
    principio_activo: str
    es_controlado: bool
    stock_minimo: int
    stock_total: int = 0


class LoteIn(Estricto):
    medicamento_id: int = Field(gt=0)
    numero_lote: str = Field(pattern=r"^[A-Z0-9-]{3,30}$", examples=["L2026-001"])
    fecha_vencimiento: date
    cantidad: int = Field(gt=0, le=100_000)

    @field_validator("fecha_vencimiento")
    @classmethod
    def _no_vencido(cls, v: date) -> date:
        if v <= date.today():
            raise ValueError("No se puede ingresar un lote vencido")
        return v


class LoteOut(Salida):
    id: int
    medicamento_id: int
    numero_lote: str
    fecha_vencimiento: date
    cantidad: int


# ---------- Recetas y dispensación ----------
class RecetaIn(Estricto):
    paciente_rut: str = Field(max_length=12, examples=["12.345.678-5"])
    medicamento_id: int = Field(gt=0)
    cantidad_prescrita: int = Field(gt=0, le=1000)

    @field_validator("paciente_rut")
    @classmethod
    def _rut_valido(cls, v: str) -> str:
        return normalizar_rut(v)


class BusquedaRecetaIn(Estricto):
    paciente_rut: str = Field(max_length=12)

    @field_validator("paciente_rut")
    @classmethod
    def _rut_valido(cls, v: str) -> str:
        return normalizar_rut(v)


class RecetaOut(BaseModel):
    id: int
    paciente_rut: str = Field(description="Siempre enmascarado")
    medicamento_id: int
    cantidad_prescrita: int
    estado: str


class DispensacionIn(Estricto):
    receta_id: int = Field(gt=0)
    lote_id: int = Field(gt=0)


class DispensacionOut(BaseModel):
    id: int
    receta_id: int
    lote_id: int
    cantidad: int
    stock_restante: int


# ---------- Auditoría ----------
class MovimientoOut(Salida):
    id: int
    tipo: str
    lote_id: int
    cantidad: int
    usuario_id: int
    detalle: str
    fecha_iso: str
    hash_anterior: str
    hash: str


class CadenaOut(BaseModel):
    integra: bool
    total_registros: int
    primer_registro_invalido: int | None = None


class Error(BaseModel):
    detail: str
