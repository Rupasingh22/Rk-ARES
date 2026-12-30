from functools import lru_cache
from typing import List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "RK-ARES API"
    APP_VERSION: str = "0.2.0"
    APP_ENV: str = "development"
    DEBUG: bool = False

    HOST: str = "127.0.0.1"
    PORT: int = 8000
    API_V1_PREFIX: str = "/api/v1"
    LOG_LEVEL: str = "INFO"

    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # Database (set via environment / .env — never hardcode real credentials)
    DATABASE_URL: str = "postgresql+psycopg://rk_ares_app:CHANGE_ME@127.0.0.1:5432/rk_ares"
    TEST_DATABASE_URL: str = "postgresql+psycopg://rk_ares_app:CHANGE_ME@127.0.0.1:5432/rk_ares_test"

    # Authentication & JWT session settings
    AUTH_SECRET_KEY: str = "CHANGE_ME_DEV_ONLY_MIN_32_BYTES_RANDOM_SECRET"
    AUTH_JWT_ALGORITHM: str = "HS256"
    AUTH_JWT_ISSUER: str = "rk-ares-api"
    AUTH_JWT_AUDIENCE: str = "rk-ares-web"
    AUTH_SESSION_TTL_MINUTES: int = 30

    # Cookie & CSRF security settings
    AUTH_COOKIE_NAME: str = "rk_ares_session"
    CSRF_COOKIE_NAME: str = "rk_ares_csrf"
    CSRF_HEADER_NAME: str = "X-CSRF-Token"
    AUTH_COOKIE_SECURE: bool = True
    AUTH_COOKIE_SAMESITE: str = "lax"
    # Explicit opt-in for insecure HTTP cookies on localhost development only
    ALLOW_INSECURE_LOCAL_COOKIES: bool = False

    # Login rate limiting (per client IP + normalized email)
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Registration & invitation settings
    REGISTRATION_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    REGISTRATION_RATE_LIMIT_WINDOW_SECONDS: int = 60
    INVITATION_TTL_HOURS: int = 72

    # Event ingestion guardrails
    EVENT_BATCH_MAX_SIZE: int = 100
    EVENT_MAX_PAYLOAD_BYTES: int = 16384

    # Phase 6 AI Provider configuration (never hardcode API keys)
    AI_PROVIDER: str = "none"  # "none" | "openai_compatible"
    AI_API_BASE_URL: str = "https://api.openai.com/v1"
    AI_API_KEY: str = ""
    AI_MODEL: str = ""
    AI_TIMEOUT_SECONDS: float = 20.0
    AI_MAX_TOKENS: int = 1200
    AI_MAX_RETRIES: int = 1
    AI_INPUT_PRICE_PER_1K: float | None = None
    AI_OUTPUT_PRICE_PER_1K: float | None = None
    AI_INVESTIGATION_MAX_SECONDS: int = 120
    AI_TOOL_TIMEOUT_SECONDS: float = 10.0
    AI_RATE_LIMIT_MAX_ATTEMPTS: int = 10
    AI_RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Phase 6 Threat Intelligence Provider configuration (extensible)
    THREAT_INTEL_PROVIDER: str = "none"

    # Phase 10 Vulnerability Intelligence Provider (disabled by default — no external calls unless configured)
    VULN_INTEL_PROVIDER: str = "none"  # "none" | "local" | "nvd" | "cisa_kev"
    VULN_INTEL_TIMEOUT_SECONDS: float = 15.0

    # Phase 7 SOAR & External Response Provider configuration (defaults to none — no fake actions)
    SOAR_RESPONSE_PROVIDER: str = "none"
    SOAR_DEFAULT_TIMEOUT_SECONDS: int = 30
    SOAR_APPROVAL_DEFAULT_TTL_HOURS: int = 24
    SOAR_RATE_LIMIT_MAX_ATTEMPTS: int = 20
    SOAR_RATE_LIMIT_WINDOW_SECONDS: int = 60

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | List[str]) -> List[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @property
    def is_production(self) -> bool:
        return self.APP_ENV.strip().lower() == "production"

    def validate_production_security(self) -> None:
        """Fail securely in production when required secrets or cookie flags are unsafe."""
        if not self.is_production:
            return
        secret = self.AUTH_SECRET_KEY.strip()
        if not secret or len(secret) < 32 or "CHANGE_ME" in secret.upper():
            raise RuntimeError(
                "Production startup blocked: AUTH_SECRET_KEY must be a random secret of at least 32 characters."
            )
        if "CHANGE_ME" in self.DATABASE_URL.upper():
            raise RuntimeError(
                "Production startup blocked: DATABASE_URL contains a placeholder password."
            )
        if self.ALLOW_INSECURE_LOCAL_COOKIES or not self.AUTH_COOKIE_SECURE:
            raise RuntimeError(
                "Production startup blocked: AUTH_COOKIE_SECURE must be True and ALLOW_INSECURE_LOCAL_COOKIES must be False."
            )
        if self.DEBUG:
            raise RuntimeError(
                "Production startup blocked: DEBUG must be False in production."
            )

    @property
    def effective_cookie_secure(self) -> bool:
        if self.APP_ENV.lower() == "development" and self.ALLOW_INSECURE_LOCAL_COOKIES:
            return False
        return self.AUTH_COOKIE_SECURE


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


settings = get_settings()
