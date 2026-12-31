"""
NetShield Dashboard - Application Configuration
Uses pydantic-settings for type-safe environment variable management.
All settings are loaded from .env file or environment variables.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Central configuration for the NetShield Dashboard.
    Reads from .env file automatically.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── MikroTik CHR ─────────────────────────────────────────────
    mikrotik_host: str = "192.168.100.118"
    mikrotik_port: int = 8728
    mikrotik_user: str = "admin"
    mikrotik_password: str = ""
    # ¿La cuenta de API puede ESCRIBIR en el router? Si es False (default),
    # NetShield no empuja nada: los bloqueos quedan en el archivo
    # /blocklist.txt para que el propio MikroTik (o un script) haga pull.
    mikrotik_api_write_enabled: bool = False
    # El recolector se habilita cuando el lab tenga conectividad al router.
    mikrotik_log_collector_enabled: bool = False
    mikrotik_log_poll_seconds: int = Field(30, ge=5, le=3600)
    mikrotik_log_retention_days: int = Field(90, ge=1, le=3650)
    mikrotik_log_timezone: str = "America/Argentina/Buenos_Aires"
    # Historical WAN/DNS samples for incident questions; enabled only with router access.
    mikrotik_wan_snapshot_enabled: bool = False
    mikrotik_wan_snapshot_poll_seconds: int = Field(30, ge=5, le=3600)
    mikrotik_wan_snapshot_retention_days: int = Field(14, ge=1, le=3650)
    # JSONL handoff on the same host as a Wazuh agent; opt-in and local only.
    mikrotik_log_wazuh_export_enabled: bool = False
    mikrotik_log_wazuh_export_path: str = ""
    mikrotik_log_wazuh_export_poll_seconds: int = Field(5, ge=1, le=3600)

    @field_validator("mikrotik_log_timezone")
    @classmethod
    def valid_mikrotik_log_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as exc:
            raise ValueError("Zona horaria de MikroTik desconocida") from exc
        return value

    @model_validator(mode="after")
    def valid_mikrotik_log_export(self) -> "Settings":
        if self.mikrotik_log_wazuh_export_enabled:
            path = self.mikrotik_log_wazuh_export_path
            if not Path(path).is_absolute() or len(path) > 1024 or "\n" in path:
                raise ValueError("MIKROTIK_LOG_WAZUH_EXPORT_PATH debe ser una ruta absoluta válida")
        return self
    # Alcance inicial del panel de actividad. Ampliar si existen otras VLAN/VPN.
    network_activity_cidr: str = "10.2.0.0/16"

    # ── Wazuh SIEM ───────────────────────────────────────────────
    wazuh_host: str = "100.90.106.121"
    wazuh_port: int = 55000
    wazuh_user: str = "wazuh"
    wazuh_password: str = ""
    wazuh_syscollector_interval_seconds: int = Field(3600, ge=1)
    wazuh_agent_contact_max_age_seconds: int = Field(1800, ge=1)

    # Wazuh Indexer (OpenSearch 7.10) — alerts + vulnerabilities live here.
    # Server API does NOT expose /alerts. Real alerts come from Indexer :9200.
    wazuh_indexer_url: str = ""
    wazuh_indexer_user: str = "admin"
    wazuh_indexer_password: str = ""
    wazuh_indexer_verify_ssl: bool = False

    # ── Servidor de mail (observabilidad solo lectura vía Wazuh Indexer) ────
    mail_server_label: str = "patora"
    mail_agents: str = "patora"
    mail_agent_name: str = ""
    mail_log_location_prefix: str = ""
    mail_internal_domains: str = "fi.mdp.edu.ar"
    mail_roundcube_paths: str = "/webmail,/roundcube,_task=login,_action=send"
    mail_home_country: str = "Argentina"
    mail_home_country_code: str = "AR"


    # ── Groq AI (Daily Security Digest) ──────────────────────────────────────
    # Clave gratuita: https://console.groq.com/keys
    # Vacío = modo mock (muestra payload + respuesta simulada, ai_is_mock=true)
    # Con key = Groq real con modelos GPT-OSS de producción (ver groq_service.py)
    groq_api_key: str = ""
    fibot_model: str = "openai/gpt-oss-120b"
    fibot_turn_tokens: int = 18000
    fibot_browser_search: bool = False
    fibot_auto_model: bool = True
    # Explicit opt-in. In active mode the pilot also bounds legacy and saved-view queries.
    fibot_auto_scope: bool = False
    fibot_scope_shadow: bool = False
    fibot_scope_agents: str = ""
    fibot_catalog_refresh_seconds: int = Field(300, ge=30, le=86400)
    fibot_agent_overrides: dict[str, dict] = Field(default_factory=dict)
    fibot_model_attempts: int = 8
    # Independent RAG store; existing application data stays on DATABASE_URL.
    rag_enabled: bool = False
    rag_database_url: str = ""
    rag_max_bytes: int = 524288
    rag_context_tokens: int = 2800
    cloudflare_account_id: str = ""
    cloudflare_api_token: str = ""
    cloudflare_free_confirmed: bool = False
    cloudflare_daily_neurons: float = 9000
    cloudflare_chat_reserve: float = 3000
    fibot_alert_time_field: str = "timestamp"
    # Public free-plan baseline. Set these to the exact TPD limits in Groq Console.
    # Displayed remaining tokens are estimates from NetShield's own usage only.
    groq_tpd_120b: int = 200_000
    groq_tpd_20b: int = 200_000
    # Ajustar a los TPM reales de Groq Console; sirve para dosificar diagnósticos.
    groq_tpm_120b: int = 8_000
    groq_tpm_20b: int = 8_000
    # Si True → genera el digest automáticamente a las 08:00 AM UTC-3 (APScheduler)
    # Si False (default) → solo generación manual desde la UI
    digest_auto_generate: bool = False

    # ── Database ─────────────────────────────────────────────────
    database_url: str = "sqlite+aiosqlite:///./netshield.db"

    # ── Redis (optional) ─────────────────────────────────────────
    redis_url: Optional[str] = "redis://localhost:6379"

    # ── Application ──────────────────────────────────────────────
    app_env: str = "development"  # "development" | "production"
    log_level: str = "DEBUG"
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://localhost:5174",
        "http://localhost:5175",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
        "http://127.0.0.1:5175",
    ]

    # ── Security Thresholds ──────────────────────────────────────
    alert_notification_threshold: int = 10  # Min alert level for push notifications
    auto_block_threshold: int = 12  # Min alert level for auto-blocking
    auto_block_enabled: bool = False  # Toggle automatic IP blocking
    # Rollback switch for incremental refresh in block_candidate_service.py
    candidate_incremental_refresh: bool = True

    # ── GLPI Asset Management ─────────────────────────────────────────────
    # High-Level REST API (OAuth2, "password" grant).
    #   Token:     POST {glpi_api_url}/token
    #   Resources: {glpi_api_url}/{glpi_api_version}/Assets/Computer, ...
    glpi_url: str = "http://localhost"              # host (display / legacy)
    glpi_api_url: str = "http://localhost/api.php"  # API root (token + versions)
    glpi_api_version: str = "v3.0"
    glpi_client_id: str = ""
    glpi_client_secret: str = ""
    glpi_username: str = "glpi"
    glpi_password: str = "glpi"
    glpi_verify_ssl: bool = False
    # Legacy low-level API (apirest.php) — deprecated, disabled on this instance
    glpi_app_token: str = ""
    glpi_user_token: str = ""

    # ── Portal público de tickets (/soporte, sin autenticación) ───────────
    public_tickets_enabled: bool = False
    public_tickets_rate_limit: int = 5      # tickets por IP por hora
    public_tickets_max_mb: int = 5          # tamaño máximo de adjunto

    # ── CrowdSec IPS ──────────────────────────────────────────────────────
    # Local API (LAPI) del agente CrowdSec. Puerto 8080 por defecto.
    # Requiere CROWDSEC_API_KEY con las credenciales del bouncer.
    crowdsec_url: str = "http://localhost:8080"
    crowdsec_api_key: str = ""

    # Reputación de IPs (sección "Reputación IP"). Sin claves, la sección
    # muestra el estado "no configurado" en vez de fallar.
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    ipqualityscore_api_key: str = ""
    otx_api_key: str = ""
    threatfox_auth_key: str = ""
    safebrowsing_api_key: str = ""
    phishtank_app_key: str = ""
    urlhaus_auth_key: str = ""
    urlscan_api_key: str = ""
    disify_api_key: str = ""
    gravatar_api_key: str = ""
    globalping_api_token: str = ""

    # ── GeoIP (MaxMind GeoLite2) ──────────────────────────────────────────
    # Bases de datos locales .mmdb para geolocalización sin API externa.
    # Descargar con: python backend/scripts/download_geoip.py
    # Docs: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
    geoip_city_db: str = "backend/data/geoip/GeoLite2-City.mmdb"
    geoip_asn_db: str = "backend/data/geoip/GeoLite2-ASN.mmdb"
    maxmind_license_key: str = ""  # Requerida para descargar la DB

    # ── Telegram Bot ──────────────────────────────────────────────────────
    # Bot de Telegram para notificaciones bidireccionales.
    # Crear el bot con @BotFather y completar TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID.
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""  # Chat/Group/Channel ID principal
    telegram_webhook_secret: str = ""  # Secreto para validar webhook inbound
    telegram_admin_chat_ids: str = ""  # IDs separados por coma (autorizados para consultas)

    # ── Auth / JWT ─────────────────────────────────────────────
    jwt_secret_key: str = ""        # OBLIGATORIO — falla al arrancar si vacío
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60 
    default_admin_user: str = ""
    default_admin_password: str = ""

    # ── Audit / Action Log ─────────────────────────────────────
    # Nivel mínimo de severidad para registrar acciones.
    # Jerarquía: critical > high > medium > low > info
    # Opciones: "critical" | "high" | "medium" | "low" | "info"
    # Default "info" = registrar absolutamente todo.
    # Ejemplo: "medium" → solo registra medium, high y critical.
    audit_min_severity: str = "info"

    # Prefijos de action_type a EXCLUIR del registro, separados por coma.
    # Útil para silenciar categorías de bajo interés.
    # Ejemplo: "network_label_,view_,cli_" → no registra esas acciones.
    # Default vacío = no excluir nada.
    audit_disabled_actions: str = ""

    @model_validator(mode="after")
    def validate_jwt_secret(self) -> "Settings":
        """JWT_SECRET_KEY es obligatorio para la seguridad del sistema."""
        if not self.jwt_secret_key:
            raise ValueError(
                "\n\n"
                "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                "  JWT_SECRET_KEY es OBLIGATORIO en backend/.env            \n"
                "  Generá uno seguro con:                                   \n"
                "  python -c \"import secrets; print(secrets.token_hex(32))\"\n"
                "  Luego agregalo a .env: JWT_SECRET_KEY=<valor generado>   \n"
                "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            )
        if len(self.jwt_secret_key) < 32:
            raise ValueError(
                "JWT_SECRET_KEY debe tener al menos 32 caracteres. "
                "Usá: python -c \"import secrets; print(secrets.token_hex(32))\""
            )
        return self

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | list[str]) -> list[str]:
        """Parse CORS origins from JSON string or list."""
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return [origin.strip() for origin in v.split(",")]
        return v

    @property
    def is_development(self) -> bool:
        return self.app_env == "development"

    @property
    def wazuh_base_url(self) -> str:
        return f"https://{self.wazuh_host}:{self.wazuh_port}"

    @property
    def glpi_token_url(self) -> str:
        """OAuth2 token endpoint (High-Level API)."""
        return f"{self.glpi_api_url.rstrip('/')}/token"

    @property
    def glpi_api_base(self) -> str:
        """Versioned High-Level API base, e.g. http://host/api.php/v3.0."""
        return f"{self.glpi_api_url.rstrip('/')}/{self.glpi_api_version}"

    @property
    def glpi_legacy_base(self) -> str:
        """Legacy API base (NetworkPort/IPAddress), e.g. http://host/api.php/v1."""
        return f"{self.glpi_api_url.rstrip('/')}/v1"

    @property
    def glpi_configured(self) -> bool:
        """True when OAuth2 credentials are present."""
        return bool(
            self.glpi_client_id
            and self.glpi_client_secret
            and self.glpi_username
            and self.glpi_password
        )

    @property
    def glpi_base_url(self) -> str:
        """Deprecated: legacy low-level API (apirest.php). Unused after the v3 migration."""
        return f"{self.glpi_url.rstrip('/')}/apirest.php"

    @property
    def telegram_admin_ids_list(self) -> list[str]:
        """Lista de chat IDs autorizados para consultas al bot."""
        if not self.telegram_admin_chat_ids:
            return []
        return [cid.strip() for cid in self.telegram_admin_chat_ids.split(",") if cid.strip()]


@lru_cache()
def get_settings() -> Settings:
    """
    Cached singleton for application settings.
    Call get_settings() anywhere to get the same instance.
    """
    return Settings()
