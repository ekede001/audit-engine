from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    etherscan_api_key: str = ""
    cors_origins: list[str] = ["http://localhost:5500", "http://127.0.0.1:5500"]

    http_timeout_s: float = 20.0
    max_source_bytes: int = 1_000_000
    max_paste_bytes: int = 200_000
    slither_timeout_s: int = 90
    solc_install_timeout_s: int = 180
    max_concurrent_scans: int = 2


@lru_cache
def get_settings() -> Settings:
    return Settings()
