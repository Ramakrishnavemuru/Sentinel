from functools import lru_cache
from typing import Literal, Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # LLM
    llm_provider: Literal["anthropic", "openai", "groq"] = "groq"
    anthropic_api_key: Optional[str] = None
    openai_api_key: Optional[str] = None
    groq_api_key: Optional[str] = None
    anthropic_model: str = "claude-haiku-4-5-20251001"
    openai_model: str = "gpt-4o-mini"
    groq_model: str = "openai/gpt-oss-20b"

    # Weaviate
    weaviate_host: str = "localhost"
    weaviate_http_port: int = 8080
    weaviate_grpc_port: int = 50051
    weaviate_collection: str = "CVE"
    pdf_collection: str = "PDFPassage"

    # NVD
    nvd_api_key: Optional[str] = None
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_request_delay: float = 0.6

    # Embeddings
    embedding_model: str = "all-MiniLM-L6-v2"

    # App
    debug: bool = True
    port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    run_db_path: str = "data/agent_runs.sqlite3"
    pdf_upload_dir: str = "data/uploads"
    max_tool_calls: int = Field(8, ge=1, le=30)
    max_replans: int = Field(2, ge=0, le=5)
    query_timeout_seconds: int = Field(90, ge=5, le=300)


@lru_cache
def get_settings() -> Settings:
    return Settings()
