from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    app_name: str = "PDF Threat Intelligence Extraction Service"
    database_url: str = "sqlite:///./threat_intel.db"
    openai_api_key: Optional[str] = None
    gemini_api_key: Optional[str] = None
    upload_dir: str = "./uploads"
    max_file_size: int = 10 * 1024 * 1024 * 10 # 100MB

    class Config:
        env_file = ".env"


settings = Settings()