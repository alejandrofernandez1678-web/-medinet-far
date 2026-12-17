"""Modelo relacional del módulo FAR.

Controles de integridad en la propia base de datos (defensa en profundidad):
- CHECK cantidad >= 0 en lotes: aunque falle la lógica de la app, el stock nunca queda negativo.
- UNIQUE receta_id en dispensaciones: una receta no se puede dispensar dos veces.
- movimientos_stock es de solo inserción (un trigger en PostgreSQL bloquea UPDATE/DELETE).
"""
from datetime import date, datetime, timezone

from sqlalchemy import (Boolean, CheckConstraint, Date, DateTime, ForeignKey, Index, Integer,
                        LargeBinary, String, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base

ROLES = ("ADMIN", "QUIMICO_FARMACEUTICO", "TECNICO")


def ahora() -> datetime:
    return datetime.now(timezone.utc)


class Usuario(Base):
    __tablename__ = "usuarios"
    __table_args__ = (
        CheckConstraint("rol IN ('ADMIN','QUIMICO_FARMACEUTICO','TECNICO')", name="ck_usuario_rol"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))          # Argon2id, nunca texto plano
    rol: Mapped[str] = mapped_column(String(30))
    intentos_fallidos: Mapped[int] = mapped_column(Integer, default=0)
    bloqueado_hasta: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Medicamento(Base):
    __tablename__ = "medicamentos"
    __table_args__ = (CheckConstraint("stock_minimo >= 0", name="ck_med_stock_minimo"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    codigo: Mapped[str] = mapped_column(String(8), unique=True, index=True)
    nombre: Mapped[str] = mapped_column(String(120), index=True)
    principio_activo: Mapped[str] = mapped_column(String(120))
    es_controlado: Mapped[bool] = mapped_column(Boolean, default=False)   # psicotrópico / estupefaciente
    stock_minimo: Mapped[int] = mapped_column(Integer, default=0)


class Lote(Base):
    __tablename__ = "lotes"
    __table_args__ = (
        CheckConstraint("cantidad >= 0", name="ck_lote_stock_no_negativo"),
        UniqueConstraint("medicamento_id", "numero_lote", name="uq_lote_medicamento"),
        Index("ix_lote_med_vencimiento", "medicamento_id", "fecha_vencimiento"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    medicamento_id: Mapped[int] = mapped_column(ForeignKey("medicamentos.id"))
    numero_lote: Mapped[str] = mapped_column(String(30))
    fecha_vencimiento: Mapped[date] = mapped_column(Date)
    cantidad: Mapped[int] = mapped_column(Integer)
    version: Mapped[int] = mapped_column(Integer, default=1)


class Receta(Base):
    __tablename__ = "recetas"
    __table_args__ = (
        CheckConstraint("cantidad_prescrita > 0", name="ck_receta_cantidad"),
        CheckConstraint("estado IN ('PENDIENTE','DISPENSADA','ANULADA')", name="ck_receta_estado"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    paciente_rut_hash: Mapped[str] = mapped_column(String(64), index=True)   # índice ciego (HMAC)
    paciente_rut_cifrado: Mapped[bytes] = mapped_column(LargeBinary)       # AES-256-GCM
    medicamento_id: Mapped[int] = mapped_column(ForeignKey("medicamentos.id"))
    cantidad_prescrita: Mapped[int] = mapped_column(Integer)
    estado: Mapped[str] = mapped_column(String(20), default="PENDIENTE")
    creada_por: Mapped[int] = mapped_column(ForeignKey("usuarios.id"))
    creada_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=ahora)


class Dispensacion(Base):
    __tablename__ = "dispensaciones"
    __table_args__ = (
        UniqueConstraint("receta_id", name="uq_dispensacion_receta"),
        CheckConstraint("cantidad > 0", name="ck_dispensacion_cantidad"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    receta_id: Mapped[int] = mapped_column(ForeignKey("recetas.id"))
    lote_id: Mapped[int] = mapped_column(ForeignKey("lotes.id"), index=True)
    cantidad: Mapped[int] = mapped_column(Integer)
    usuario_id: Mapped[int] = mapped_column(ForeignKey("usuarios.id"))
    fecha: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=ahora)


class MovimientoStock(Base):
    """Registro de auditoría inmutable con hash encadenado (estilo blockchain simple)."""
    __tablename__ = "movimientos_stock"
    __table_args__ = (
        CheckConstraint("tipo IN ('INGRESO','DISPENSACION','AJUSTE','MERMA')", name="ck_mov_tipo"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tipo: Mapped[str] = mapped_column(String(20))
    lote_id: Mapped[int] = mapped_column(ForeignKey("lotes.id"), index=True)
    cantidad: Mapped[int] = mapped_column(Integer)
    usuario_id: Mapped[int] = mapped_column(ForeignKey("usuarios.id"))
    detalle: Mapped[str] = mapped_column(String(200), default="")
    fecha_iso: Mapped[str] = mapped_column(String(40))
    hash_anterior: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


# ---------------------------------------------------------------------------------------------
# Tablas de los SIMULADORES (mocks) de otros módulos de MediNet-Core. Se usan solo mientras el
# grupo proveedor no publique su endpoint; se declaran como tales en el video y en el informe.
# ---------------------------------------------------------------------------------------------
class MockIamLlave(Base):
    """Par de llaves RSA del IAM simulado (Grupo 2). La privada se guarda cifrada con AES-256-GCM."""
    __tablename__ = "mock_iam_llaves"

    kid: Mapped[str] = mapped_column(String(32), primary_key=True)
    privada_cifrada: Mapped[bytes] = mapped_column(LargeBinary)
    creada_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=ahora)


class MockAudEvento(Base):
    """Eventos recibidos por el webhook simulado de AUD (Grupo 1). Solo INSERT + hash encadenado."""
    __tablename__ = "mock_aud_eventos"

    id: Mapped[int] = mapped_column(primary_key=True)
    id_evento: Mapped[str] = mapped_column(String(36), unique=True)   # idempotencia ante reintentos
    modulo: Mapped[str] = mapped_column(String(10))
    tipo: Mapped[str] = mapped_column(String(40), index=True)
    severidad: Mapped[str] = mapped_column(String(10))
    actor: Mapped[str] = mapped_column(String(120))
    detalle: Mapped[str] = mapped_column(String(500))
    ocurrido_en: Mapped[str] = mapped_column(String(40))
    recibido_en: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=ahora)
    hash_anterior: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
