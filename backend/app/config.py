"""Configuración leída SOLO desde variables de entorno.

Control de seguridad: ninguna credencial vive en el código fuente (ISO 27034 / OWASP A05).
En AWS los valores vienen de SSM Parameter Store (SecureString) y en local desde un .env
que está en .gitignore.
"""
import base64
from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str
    jwt_secret: str
    data_key: str          # llave AES-256 en base64 (32 bytes) para cifrar el RUT
    hmac_key: str          # llave para el índice ciego (búsqueda por RUT sin descifrar)
    cors_origins: str = ""
    node_name: str = "local"
    jwt_minutes: int = 15
    admin_email: str | None = None
    admin_password: str | None = None
    max_intentos: int = 5
    bloqueo_minutos: int = 15
    # Swagger UI (/docs) carga scripts desde un CDN externo (hallazgos Medium de ZAP: CSP y SRI).
    # Seguro por defecto: apagado en producción; se activa solo en local con EXPONER_DOCS=true.
    exponer_docs: bool = False

    @field_validator("jwt_secret", "hmac_key")
    @classmethod
    def _largo_minimo(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError("el secreto debe tener al menos 32 caracteres")
        return v

    @field_validator("data_key")
    @classmethod
    def _llave_aes(cls, v: str) -> str:
        if len(base64.b64decode(v)) != 32:
            raise ValueError("DATA_KEY debe ser base64 de exactamente 32 bytes (AES-256)")
        return v

    @property
    def lista_cors(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
