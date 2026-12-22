import logging
import asyncio
import sqlite3
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from sqlalchemy import event
from alembic.config import Config
from alembic import command
from app.core.config import settings

logger = logging.getLogger("netscope.database")

Base = declarative_base()

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    connect_args={"check_same_thread": False}
)

# Enable WAL (Write-Ahead Logging) mode in SQLite for high-concurrency non-blocking reads
@event.listens_for(engine.sync_engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False
)

async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

def run_alembic_migrations():
    """
    Authoritative database migration mechanism.
    Runs Alembic schema migrations directly to HEAD, ensuring consistent versioning
    while safely supporting both fresh installations and existing databases.
    """
    alembic_ini_path = Path(__file__).resolve().parent.parent.parent / "alembic.ini"
    if alembic_ini_path.exists():
        alembic_cfg = Config(str(alembic_ini_path))
        alembic_cfg.set_main_option("sqlalchemy.url", settings.SYNC_DATABASE_URL)
        command.upgrade(alembic_cfg, "head")
        logger.info("Authoritative Alembic migrations applied successfully to HEAD.")
    else:
        logger.warning(f"Alembic configuration not found at {alembic_ini_path}. Skipping migration.")

async def init_db():
    """Initializes database schema authoritatively using Alembic."""
    try:
        await asyncio.to_thread(run_alembic_migrations)
    except Exception as e:
        logger.error(f"Critical error during authoritative database migration: {e}")
        raise RuntimeError(f"Database initialization failed: {e}") from e

def _resolve_sqlite_path() -> Path:
    """Extracts filesystem path from SYNC_DATABASE_URL, stripping any URI query string."""
    raw = settings.SYNC_DATABASE_URL
    if "sqlite:///" in raw:
        raw = raw.split("sqlite:///", 1)[1]
    raw = raw.split("?", 1)[0]
    return Path(raw)


def create_database_backup(backup_dir: Optional[Path] = None) -> Dict[str, Any]:
    """
    Creates an atomic online snapshot of the SQLite database using sqlite3.backup().
    Guarantees non-blocking operations while WAL mode is active.
    """
    if backup_dir is None:
        backup_dir = Path(__file__).resolve().parent.parent.parent / "data" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    backup_filename = f"netscope_backup_{timestamp}.db"
    backup_path = backup_dir / backup_filename
    counter = 1
    while backup_path.exists():
        backup_filename = f"netscope_backup_{timestamp}_{counter}.db"
        backup_path = backup_dir / backup_filename
        counter += 1

    source_db_file = _resolve_sqlite_path()

    if not source_db_file.exists():
        raise FileNotFoundError(f"Source database file '{source_db_file}' does not exist.")

    source_conn = sqlite3.connect(str(source_db_file))
    dest_conn = sqlite3.connect(str(backup_path))
    try:
        source_conn.backup(dest_conn)
    finally:
        dest_conn.close()
        source_conn.close()

    size_bytes = backup_path.stat().st_size
    return {
        "filename": backup_filename,
        "path": str(backup_path),
        "size_bytes": size_bytes,
        "created_at": datetime.now(timezone.utc).isoformat()
    }

def restore_database_backup(backup_filename: str, backup_dir: Optional[Path] = None) -> Dict[str, Any]:
    """
    Performs atomic restore from a validated SQLite backup file into the live database.
    Enforces strict path traversal defenses, SQLite file header validation, and integrity checks.
    """
    clean_name = backup_filename.strip()
    if (
        not clean_name
        or ".." in clean_name
        or "/" in clean_name
        or "\\" in clean_name
        or "\x00" in clean_name
        or Path(clean_name).name != clean_name
    ):
        raise ValueError("Invalid backup filename. Path traversal characters not permitted.")
    if not clean_name.endswith(".db"):
        raise ValueError("Backup file must have a .db extension.")

    if backup_dir is None:
        backup_dir = Path(__file__).resolve().parent.parent.parent / "data" / "backups"
    resolved_dir = backup_dir.resolve()
    backup_path = (backup_dir / clean_name).resolve()
    if backup_path.parent != resolved_dir:
        raise ValueError("Invalid backup filename. Resolved path escapes backup directory.")

    if not backup_path.exists():
        raise FileNotFoundError(f"Backup file '{clean_name}' not found.")

    with open(backup_path, "rb") as f:
        header = f.read(16)
        if header != b"SQLite format 3\x00":
            raise ValueError("Invalid database backup file: Missing SQLite format header.")

    test_conn = sqlite3.connect(str(backup_path))
    try:
        res = test_conn.execute("PRAGMA integrity_check;").fetchone()
        if not res or res[0] != "ok":
            raise ValueError(f"Backup file integrity check failed: {res[0] if res else 'Unknown'}")
    finally:
        test_conn.close()

    source_db_file = _resolve_sqlite_path()

    backup_conn = sqlite3.connect(str(backup_path))
    live_conn = sqlite3.connect(str(source_db_file))
    try:
        backup_conn.backup(live_conn)
    finally:
        live_conn.close()
        backup_conn.close()

    return {
        "status": "success",
        "message": f"Successfully restored database from backup '{clean_name}'",
        "restored_at": datetime.now(timezone.utc).isoformat()
    }

def list_database_backups(backup_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Lists available backup archives with file size and timestamp metadata."""
    if backup_dir is None:
        backup_dir = Path(__file__).resolve().parent.parent.parent / "data" / "backups"
    if not backup_dir.exists():
        return []
    backups = []
    for file in sorted(backup_dir.glob("*.db"), key=lambda f: f.stat().st_mtime, reverse=True):
        st = file.stat()
        backups.append({
            "filename": file.name,
            "size_bytes": st.st_size,
            "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        })
    return backups
