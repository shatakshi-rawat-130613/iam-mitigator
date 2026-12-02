"""Application configuration for IAM Mitigator.

Phase 1 keeps LLM provider credentials strictly optional so all deterministic
simulation, validation, and API checks run without external model keys.
"""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCENARIO_PATH = BACKEND_ROOT / "data" / "payment_service_scenario.json"
SYNTHETIC_ACCOUNT_ID = "000000000000"


class Settings(BaseSettings):
    """Runtime settings loaded from environment or .env if present."""

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gemini_api_key: str | None = None
    trueforge_base_url: str = "http://localhost:8790"
    trueforge_model: str = "google-gemini/gemini-2.5-pro"

    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    frontend_port: int = 5173

    synthetic_aws_account_id: str = SYNTHETIC_ACCOUNT_ID
    scenario_path: Path = DEFAULT_SCENARIO_PATH


settings = Settings()
