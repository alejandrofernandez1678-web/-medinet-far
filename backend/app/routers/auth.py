from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..config import get_settings
from ..database import get_db
from ..logs import log_evento
from ..security import (HASH_FICTICIO, crear_token, hash_password, requiere_rol,
                        verificar_password)

router = APIRouter(prefix="/auth", tags=["Autenticación"])
CRED_INVALIDAS = "Credenciales inválidas"  # mensaje genérico: no revela si el email existe


def _con_zona(dt):
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@router.post("/login", response_model=schemas.TokenOut,
             responses={401: {"model": schemas.Error}, 423: {"model": schemas.Error, "description": "Cuenta bloqueada"}})
def login(datos: schemas.LoginIn, db: Session = Depends(get_db)):
    """Inicia sesión. 5 intentos fallidos => bloqueo de 15 minutos (estado en RDS, válido entre nodos)."""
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
    return schemas.TokenOut(access_token=crear_token(usuario), expira_en_min=s.jwt_minutes)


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
