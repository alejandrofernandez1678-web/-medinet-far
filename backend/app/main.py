"""Punto de entrada de la API del módulo FAR."""
import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, insert, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import iam, models
from .config import get_settings
from .database import Base, engine, es_postgres
from .logs import configurar_logs, log_evento
from .routers import auth, farmacia, inventario, mocks
from .security import hash_password

configurar_logs()
log = logging.getLogger("far")
settings = get_settings()

_TRIGGER_INMUTABLE = [
    """CREATE OR REPLACE FUNCTION far_bloquear_modificacion() RETURNS trigger AS $$
       BEGIN RAISE EXCEPTION 'movimientos_stock es inmutable (solo INSERT)'; END; $$ LANGUAGE plpgsql""",
    """CREATE OR REPLACE TRIGGER trg_movimientos_inmutables BEFORE UPDATE OR DELETE ON movimientos_stock
       FOR EACH ROW EXECUTE FUNCTION far_bloquear_modificacion()""",
    """CREATE OR REPLACE TRIGGER trg_mock_aud_inmutables BEFORE UPDATE OR DELETE ON mock_aud_eventos
       FOR EACH ROW EXECUTE FUNCTION far_bloquear_modificacion()""",
]


def inicializar_bd() -> None:
    """Crea el esquema y el admin inicial. El advisory lock evita choques si 2 nodos arrancan a la vez."""
    with engine.begin() as conn:
        if es_postgres():
            conn.execute(text("SELECT pg_advisory_xact_lock(734000)"))
        Base.metadata.create_all(conn)
        if es_postgres():
            for sentencia in _TRIGGER_INMUTABLE:
                conn.execute(text(sentencia))
        hay_usuarios = conn.scalar(select(func.count()).select_from(models.Usuario.__table__))
        if not hay_usuarios and settings.admin_email and settings.admin_password:
            conn.execute(insert(models.Usuario.__table__).values(
                email=settings.admin_email.lower(), password_hash=hash_password(settings.admin_password),
                rol="ADMIN", intentos_fallidos=0))
            log_evento("ADMIN_INICIAL_CREADO")
        if settings.iam_modo == "mock":
            with Session(bind=conn) as sesion:
                iam.asegurar_llave_mock(sesion)
                sesion.commit()


@asynccontextmanager
async def ciclo_de_vida(_app: FastAPI):
    inicializar_bd()
    yield


app = FastAPI(
    title="MediNet-Core · Módulo FAR (Farmacia e Insumos)",
    version="1.0.0",
    description=("API segura de inventario de medicamentos, recetas y dispensación.\n\n"
                 "1. Use **POST /api/v1/auth/login** para obtener un token.\n"
                 "2. Presione **Authorize** e ingrese el token.\n\n"
                 "Controles: JWT, RBAC, Argon2id, bloqueo de cuenta, RUT cifrado (AES-256-GCM) y enmascarado, "
                 "dispensación transaccional anti condiciones de carrera y auditoría inmutable."),
    # /docs solo si EXPONER_DOCS=true (local). El contrato /openapi.json se mantiene para el DAST de API.
    docs_url="/docs" if settings.exponer_docs else None, redoc_url=None, openapi_url="/openapi.json",
    lifespan=ciclo_de_vida,
)

app.add_middleware(CORSMiddleware, allow_origins=settings.lista_cors, allow_credentials=False,
                   allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])

CSP_API = "default-src 'none'; frame-ancestors 'none'"
CSP_DOCS = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "connect-src 'self'; frame-ancestors 'none'")


@app.middleware("http")
async def cabeceras_y_errores(request: Request, call_next):
    """Cabeceras de seguridad en todas las respuestas y errores 500 sin traza (stack trace) al cliente."""
    try:
        respuesta = await call_next(request)
    except Exception:
        id_error = uuid.uuid4().hex[:12]
        log.exception("Error no controlado id=%s ruta=%s", id_error, request.url.path)
        respuesta = JSONResponse(status_code=500, content={"detail": "Error interno del servidor", "error_id": id_error})
    h = respuesta.headers
    h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    h["Cache-Control"] = "no-store"
    es_docs = settings.exponer_docs and request.url.path.startswith("/docs")
    h["Content-Security-Policy"] = CSP_DOCS if es_docs else CSP_API
    # Aislamiento entre orígenes (hallazgos Low de ZAP: COOP / CORP / COEP)
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    if not es_docs:  # Swagger local usa recursos del CDN, incompatibles con require-corp
        h["Cross-Origin-Embedder-Policy"] = "require-corp"
    h["X-Served-By"] = settings.node_name  # identifica el nodo (evidencia de balanceo y failover)
    return respuesta


@app.exception_handler(RequestValidationError)
async def error_validacion(_request: Request, exc: RequestValidationError):
    """422 sin reflejar los valores enviados (no se devuelven datos sensibles como el RUT)."""
    errores = [{"campo": ".".join(str(x) for x in e["loc"][1:]), "mensaje": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": "Datos de entrada inválidos", "errores": errores})


@app.exception_handler(IntegrityError)
async def error_integridad(_request: Request, _exc: IntegrityError):
    """Las restricciones de la BD (CHECK/UNIQUE) son la última línea de defensa."""
    log_evento("RESTRICCION_BD_ACTIVADA")
    return JSONResponse(status_code=409, content={"detail": "Conflicto con el estado actual de los datos"})


@app.get("/health", tags=["Operación"], summary="Health check para el ALB")
def health():
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        log.exception("Health check: base de datos no disponible")
        return JSONResponse(status_code=503, content={"estado": "degradado", "nodo": settings.node_name})
    return {"estado": "ok", "nodo": settings.node_name}


for r in (auth.router, inventario.router, farmacia.router, mocks.router_estado):
    app.include_router(r, prefix="/api/v1")

# Simuladores de módulos proveedores: solo existen mientras el modo correspondiente sea "mock".
if settings.iam_modo == "mock":
    app.include_router(mocks.router_iam, prefix="/api")
if settings.aud_modo == "mock":
    app.include_router(mocks.router_aud, prefix="/api")
