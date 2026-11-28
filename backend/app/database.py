"""Conexión a la base de datos (PostgreSQL / Amazon RDS; SQLite solo en pruebas locales)."""
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

from .config import get_settings


class Base(DeclarativeBase):
    pass


def _crear_engine():
    url = get_settings().database_url
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
    # pool_pre_ping: si RDS hace failover, las conexiones muertas se descartan solas.
    return create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5)


engine = _crear_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def es_postgres() -> bool:
    return engine.dialect.name == "postgresql"


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()  # cierra y hace rollback de cualquier transacción abierta (libera bloqueos)
