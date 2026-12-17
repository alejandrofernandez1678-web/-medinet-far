import logging
from datetime import timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import iam, models, schemas
from ..config import get_settings
from ..database import get_db
from ..logs import log_evento
from ..security import (HASH_FICTICIO, crear_token, hash_password, requiere_rol,
                        usuario_actual, verificar_password)

router = APIRouter(prefix="/auth", tags=["Autenticación"])
log = logging.getLogger("far.auth")
CRED_INVALIDAS = "Credenciales inválidas"  # mensaje genérico: no revela si el email existe


def _con_zona(dt):
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def autenticar_credenciales(datos: schemas.LoginIn, db: Session) -> models.Usuario:
    """Verificación de credenciales con Argon2id y bloqueo de cuenta (lo usa el modo local y el IAM simulado)."""
    s = get_settings()
    # FOR UPDATE: dos nodos no pueden contar mal los intentos fallidos del mismo usuario.
    usuario = db.scalar(select(models.Usuario).where(models.Usuario.email == datos.email.lower()).with_for_update())
    ahora = models.ahora()
    if usuario is None:
        verificar_password(HASH_FICTICIO, datos.password)  # tiempo de respuesta similar (anti-enumeración)
        log_evento("LOGIN_FALLIDO", motivo="usuario_inexistente")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, CRED_INVALIDAS)

    bloqueado_hasta = _con_zona(usuario.bloqueado_hasta)
    if bloqueado_hasta and bloqueado_hasta > ahora:
        log_evento("LOGIN_CUENTA_BLOQUEADA", usuario_id=usuario.id)
        raise HTTPException(status.HTTP_423_LOCKED, "Cuenta bloqueada temporalmente. Intente más tarde.")

    if not verificar_password(usuario.password_hash, datos.password):
        usuario.intentos_fallidos += 1
        if usuario.intentos_fallidos >= s.max_intentos:
            usuario.bloqueado_hasta = ahora + timedelta(minutes=s.bloqueo_minutos)
            usuario.intentos_fallidos = 0
            log_evento("CUENTA_BLOQUEADA", usuario_id=usuario.id, minutos=s.bloqueo_minutos)
        else:
            log_evento("LOGIN_FALLIDO", usuario_id=usuario.id, intento=usuario.intentos_fallidos)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, CRED_INVALIDAS)

    usuario.intentos_fallidos = 0
    usuario.bloqueado_hasta = None
    db.commit()
    log_evento("LOGIN_OK", usuario_id=usuario.id)
    return usuario


@router.post("/login", response_model=schemas.TokenOut,
             responses={401: {"model": schemas.Error}, 423: {"model": schemas.Error, "description": "Cuenta bloqueada"},
                        502: {"model": schemas.Error, "description": "IAM (Grupo 2) no disponible"}})
def login(datos: schemas.LoginIn, db: Session = Depends(get_db)):
    """Inicia sesión a través de IAM (Grupo 2). Según IAM_MODO: local (EVA03), mock (IAM simulado) o remoto.

    FAR actúa como proxy del login: las credenciales viajan por HTTPS a IAM y FAR no las almacena (modo remoto).
    El token devuelto es el JWT de IAM, que FAR valida en cada petición.
    """
    s = get_settings()
    if s.iam_modo == "local":
        return schemas.TokenOut(access_token=crear_token(autenticar_credenciales(datos, db)),
                                expira_en_min=s.jwt_minutes)
    if s.iam_modo == "mock":
        return schemas.TokenOut(access_token=iam.emitir_token_mock(autenticar_credenciales(datos, db)),
                                expira_en_min=s.jwt_minutes)
    try:
        token = iam.login_remoto(datos.email, datos.password)
        iam.validar_token(token)  # nunca se reenvía al frontend un token que FAR no aceptaría
    except PermissionError:
        log_evento("LOGIN_FALLIDO", motivo="rechazado_por_iam")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, CRED_INVALIDAS)
    except (iam.ErrorIAM, jwt.PyJWTError) as e:
        log.warning("IAM remoto no disponible o token no válido: %s", type(e).__name__)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Servicio de identidad (IAM) no disponible")
    log_evento("LOGIN_OK", via="iam_remoto")
    return schemas.TokenOut(access_token=token, expira_en_min=s.jwt_minutes)


@router.get("/yo", response_model=schemas.UsuarioOut, responses={401: {"model": schemas.Error}})
def yo(usuario: models.Usuario = Depends(usuario_actual)):
    """Usuario autenticado y su rol en FAR (lo usa el frontend para mostrar u ocultar acciones)."""
    return usuario


@router.post("/usuarios", response_model=schemas.UsuarioOut, status_code=201,
             responses={403: {"model": schemas.Error}, 409: {"model": schemas.Error}})
def crear_usuario(datos: schemas.UsuarioIn, db: Session = Depends(get_db),
                  admin: models.Usuario = Depends(requiere_rol("ADMIN"))):
    """Crea un usuario (solo ADMIN). La contraseña se guarda con Argon2id."""
    if db.scalar(select(models.Usuario).where(models.Usuario.email == datos.email.lower())):
        raise HTTPException(status.HTTP_409_CONFLICT, "El usuario ya existe")
    u = models.Usuario(email=datos.email.lower(), password_hash=hash_password(datos.password),
                       rol=datos.rol, intentos_fallidos=0)
    db.add(u)
    db.commit()
    log_evento("USUARIO_CREADO", por=admin.id, nuevo=u.id, rol=u.rol)
    return u
