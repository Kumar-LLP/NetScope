import os
from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path("/tmp/netscope") if os.getenv("VERCEL") else BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

class Settings(BaseSettings):
    PROJECT_NAME: str = "NetScope"
    VERSION: str = "2.1.0"
    ENVIRONMENT: str = "development"
    API_PREFIX: str = "/api"
    HOST: str = "127.0.0.1"
    PORT: int = 8000

    DATABASE_URL: str = f"sqlite+aiosqlite:///{DATA_DIR / 'netscope.db'}"
    SYNC_DATABASE_URL: str = f"sqlite:///{DATA_DIR / 'netscope.db'}"

    # Explicit authorized network ranges and targets (in addition to active local interface subnets)
    AUTHORIZED_NETWORKS: List[str] = []
    AUTHORIZED_TARGETS: List[str] = ["127.0.0.1", "localhost", "::1"]

    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ]

    TELEMETRY_INTERVAL_SECONDS: float = 1.5
    DISCOVERY_INTERVAL_SECONDS: float = 10.0
    PRESENCE_MONITOR_ENABLED: bool = True
    OFFLINE_MISSED_SCAN_THRESHOLD: int = 2
    MAX_CONCURRENT_PORT_SCANS: int = 30
    ENABLE_SECURITY_HEADERS: bool = True
    DEFAULT_INTERFACE: Optional[str] = None

    model_config = SettingsConfigDict(env_file=".env", extra="allow")

settings = Settings()
