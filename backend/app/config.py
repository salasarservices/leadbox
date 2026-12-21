from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All secrets come from the environment (Secret Manager on Cloud Run). No defaults for secrets."""
    model_config = SettingsConfigDict(env_prefix="LEADBOX_", env_file=None)

    database_url: str = "sqlite+pysqlite:///:memory:"
    allowed_email_domain: str = "salasarservices.com"
    password_pepper: SecretStr = SecretStr("")      # HMAC key applied before Argon2id
    jwt_secret: SecretStr = SecretStr("")           # >= 32 bytes
    totp_encryption_key: SecretStr = SecretStr("")  # Fernet key for TOTP secrets
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    max_failed_attempts: int = 5
    lockout_minutes: int = 15
    min_password_length: int = 12
    cookie_secure: bool = True
    storage_backend: str = "local"                  # "local" for dev/tests, "gcs" on Cloud Run
    storage_local_dir: str = "blobs"
    policy_bucket: str = ""
    policy_max_mb: int = 10
    app_url: str = ""                               # e.g. https://leadbox.example; used to build invite links
    invite_hours: int = 72
    api_prefix: str = ""                            # "/api" when the API is served under the web app's address
    static_dir: str = ""                            # folder holding the built web app (set in the container)


@lru_cache
def get_settings() -> Settings:
    return Settings()
