"""Cliente del módulo AUD (Auditoría y Trazabilidad, Grupo 1) de MediNet-Core.

Contrato: los módulos deben notificar de forma ASÍNCRONA los eventos críticos (login fallido, acceso
denegado, cambios de rol, etc.) al webhook de ingesta de AUD.

Controles aplicados:
- Asíncrono (pool de hilos): una caída de AUD nunca bloquea ni degrada la operación de la farmacia.
- Timeout corto + 3 reintentos con espera exponencial; id_evento (UUID) permite a AUD descartar duplicados.
- Minimización de datos: solo se envían identificadores técnicos; nunca el RUT ni datos clínicos.
- Credencial de servicio (Bearer) para que AUD autentique al emisor; HTTPS obligatorio en modo remoto.
"""
import hashlib
import hmac
import json
import logging
import threading
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .config import get_settings

log = logging.getLogger("far.aud")
MODULO = "FAR"

# Severidad de cada evento según la política de MediNet-Core (lo no listado no se envía a AUD).
SEVERIDAD = {
    "LOGIN_OK": "INFO",
    "LOGIN_FALLIDO": "MEDIA",
    "LOGIN_CUENTA_BLOQUEADA": "ALTA",
    "CUENTA_BLOQUEADA": "ALTA",
    "TOKEN_INVALIDO": "MEDIA",
    "ACCESO_DENEGADO": "ALTA",
    "CONTROLADO_DENEGADO": "ALTA",
    "USUARIO_CREADO": "ALTA",          # alta de usuario / asignación de rol
    "RESTRICCION_BD_ACTIVADA": "MEDIA",
    "STOCK_INSUFICIENTE": "BAJA",
    "DISPENSACION_OK": "INFO",
    "RECETA_CREADA": "INFO",
    "BUSQUEDA_POR_PACIENTE": "INFO",
}

_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aud")
_lock = threading.Lock()
estadisticas = {"enviados": 0, "fallidos": 0, "ultimo_estado": None, "ultimo_envio": None}


def token_servicio() -> str:
    """Credencial de servicio FAR -> AUD. En modo mock se deriva del secreto JWT (nunca se publica)."""
    s = get_settings()
    if s.aud_token:
        return s.aud_token
    return hmac.new(s.jwt_secret.encode(), b"far->aud-mock", hashlib.sha256).hexdigest()


def _registrar(ok: bool, estado: str) -> None:
    with _lock:
        estadisticas["enviados" if ok else "fallidos"] += 1
        estadisticas["ultimo_estado"] = estado
        estadisticas["ultimo_envio"] = datetime.now(timezone.utc).isoformat()


def _enviar(evento: dict) -> None:
    s = get_settings()
    cuerpo = json.dumps(evento).encode()
    for intento in range(3):
        try:
            req = urllib.request.Request(s.aud_url, data=cuerpo, method="POST", headers={
                "Content-Type": "application/json", "Authorization": f"Bearer {token_servicio()}"})
            # El esquema de la URL se valida en emitir() (https en remoto); no se usa input del usuario.
            with urllib.request.urlopen(req, timeout=3) as r:  # nosec B310
                _registrar(True, f"HTTP {r.status}")
                return
        except Exception as e:  # noqa: BLE001 - la auditoría externa nunca debe romper el flujo
            estado = type(e).__name__
            time.sleep(0.5 * 2 ** intento)
    _registrar(False, estado)
    log.warning("No se pudo entregar el evento %s a AUD tras 3 intentos (%s)", evento["tipo"], estado)


def emitir(tipo: str, datos: dict) -> None:
    s = get_settings()
    if s.aud_modo == "off" or tipo not in SEVERIDAD:
        return
    if s.aud_modo == "remoto" and not s.aud_url.startswith("https://"):
        log.error("AUD remoto requiere HTTPS; evento %s no enviado", tipo)
        return
    actor = datos.get("usuario_id") or datos.get("por") or "anonimo"
    evento = {
        "id_evento": str(uuid.uuid4()),
        "modulo": MODULO,
        "tipo": tipo,
        "severidad": SEVERIDAD[tipo],
        "actor": str(actor),
        "nodo": s.node_name,
        "ocurrido_en": datetime.now(timezone.utc).isoformat(),
        "detalle": {k: v for k, v in datos.items() if k not in ("usuario_id", "por")},
    }
    _despachar(evento)


def _despachar(evento: dict) -> None:
    if get_settings().aud_url.startswith(("http://", "https://")):
        _pool.submit(_enviar, evento)
