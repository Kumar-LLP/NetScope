"""
Global pytest configuration ensuring 100% database isolation.

Sets DATABASE_URL and SYNC_DATABASE_URL to a fresh temporary SQLite database
BEFORE any `app.*` module is imported, so `app.core.database.engine`,
`AsyncSessionLocal`, `presence.py`, `traffic.py`, `main.py`, and backup helpers
can never read from or write to `backend/data/netscope.db`.
"""

import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

_TEST_TMP_DIR = Path(tempfile.mkdtemp(prefix="netscope_pytest_"))
TEST_DB_PATH = _TEST_TMP_DIR / "test_isolated_netscope.db"

os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["SYNC_DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["PRESENCE_MONITOR_ENABLED"] = "false"

# Run authoritative Alembic migrations once on the isolated temp database
from alembic import command
from alembic.config import Config

_alembic_cfg = Config(str(BASE_DIR / "alembic.ini"))
_alembic_cfg.set_main_option("sqlalchemy.url", os.environ["SYNC_DATABASE_URL"])
command.upgrade(_alembic_cfg, "head")


def _cleanup_test_tmp_dir() -> None:
    try:
        shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)
    except Exception:
        pass


atexit.register(_cleanup_test_tmp_dir)
