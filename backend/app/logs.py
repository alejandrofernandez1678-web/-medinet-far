"""Logs estructurados en JSON con enmascaramiento de datos sensibles.

Cualquier RUT que llegue a un log (mensaje, evento o traza de error) se reemplaza por
**.***.***-* antes de escribirse (Ley 19.628 / 21.719, Ley 20.584, ISO 27799).
"""
import json
import logging
import re

RUT_EN_TEXTO = re.compile(r"\b\d{1,2}\.?\d{3}\.?\d{3}-[\dkK]\b")
_MASCARA = "**.***.***-*"


class FormatoJSON(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        datos = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "nivel": record.levelname,
            "logger": record.name,
            "mensaje": record.getMessage(),
        }
        evento = getattr(record, "evento", None)
        if evento:
            datos["evento"] = evento
        if record.exc_info:
            datos["traza"] = self.formatException(record.exc_info)  # solo en el servidor, nunca al cliente
        return RUT_EN_TEXTO.sub(_MASCARA, json.dumps(datos, ensure_ascii=False, default=str))


def configurar_logs() -> None:
    manejador = logging.StreamHandler()
    manejador.setFormatter(FormatoJSON())
    raiz = logging.getLogger()
    raiz.handlers = [manejador]
    raiz.setLevel(logging.INFO)
    for nombre in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(nombre)
        lg.handlers = [manejador]
        lg.propagate = False


_auditoria = logging.getLogger("far.auditoria")


def log_evento(tipo: str, **datos) -> None:
    """Evento de seguridad: log JSON local (CloudWatch/SIEM) + envío al módulo AUD de MediNet-Core."""
    _auditoria.info(tipo, extra={"evento": {"tipo": tipo, **datos}})
    from . import aud  # import diferido: evita dependencia circular con config/security
    aud.emitir(tipo, datos)  # notificación asíncrona al módulo AUD (Grupo 1) de MediNet-Core
