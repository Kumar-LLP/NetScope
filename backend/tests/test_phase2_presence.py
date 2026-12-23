import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy import inspect, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.core.database import Base, get_db
from app.main import app
from app.models.entities import NetworkDeviceModel
from app.monitoring.presence import PresenceMonitor, reconcile_discovery_result
from app.schemas.network import DeviceDiscoverResponse, DeviceSchema


@pytest_asyncio.fixture
async def isolated_db(tmp_path):
    db_file = tmp_path / "phase2_presence.db"
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{db_file.as_posix()}",
        echo=False,
        connect_args={"check_same_thread": False},
    )
    session_local = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield session_local
    await engine.dispose()


def test_alembic_head_includes_presence_columns(tmp_path, monkeypatch):
    from alembic import command
    from alembic.config import Config
    import sqlite3

    db_file = tmp_path / "alembic_p2.db"
    cfg = Config(str(BASE_DIR / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file.as_posix()}")
    command.upgrade(cfg, "head")

    conn = sqlite3.connect(str(db_file))
    cols = {row[1] for row in conn.execute("PRAGMA table_info(network_devices)").fetchall()}
    conn.close()

    assert "missed_scans" in cols
    assert "last_evidence_type" in cols
    assert "last_evidence_at" in cols
    assert "ipv6_address" in cols


@pytest.mark.asyncio
async def test_three_consecutive_completed_scans_mark_offline_and_emit_events(isolated_db):
    now = datetime.now(timezone.utc)
    phone = DeviceSchema(
        ip="192.168.10.25",
        mac="00:1A:2B:AA:BB:CC",
        vendor="Test Phone",
        status="online",
        evidence_type="probe_reply",
        first_seen=now,
        last_seen=now,
    )

    broadcasted = []

    async def fake_broadcast(ev):
        broadcasted.append(ev)

    with patch("app.monitoring.presence.traffic_monitor.broadcast_event", side_effect=fake_broadcast):
        # Scan 1: phone responds -> joined as online
        async with isolated_db() as session:
            r1 = DeviceDiscoverResponse(
                scan_id="p2scan01",
                scanned_cidr="192.168.10.0/24",
                total_targets=254,
                total_scanned=254,
                total_discovered=1,
                duration_seconds=1.2,
                status="completed",
                devices=[phone],
            )
            _, evs1 = await reconcile_discovery_result(session, r1, offline_threshold=3, emit_ws=True)
            assert [e.event_type for e in evs1] == ["device_joined"]

        # Partial (timed_out) scan without phone -> must NOT increment missed_scans or mark offline
        async with isolated_db() as session:
            rp = DeviceDiscoverResponse(
                scan_id="p2scan_p",
                scanned_cidr="192.168.10.0/24",
                total_targets=254,
                total_scanned=100,
                total_discovered=0,
                duration_seconds=10.0,
                status="timed_out",
                devices=[],
            )
            await reconcile_discovery_result(session, rp, offline_threshold=3, emit_ws=True)
            row = (await session.execute(select(NetworkDeviceModel))).scalars().first()
            assert row.status == "online"
            assert row.missed_scans == 0

        # Stopped scan without phone -> must NOT increment missed_scans or mark offline
        async with isolated_db() as session:
            rs = DeviceDiscoverResponse(
                scan_id="p2scan_s",
                scanned_cidr="192.168.10.0/24",
                total_targets=254,
                total_scanned=50,
                total_discovered=0,
                duration_seconds=2.0,
                status="stopped",
                devices=[],
            )
            await reconcile_discovery_result(session, rs, offline_threshold=3, emit_ws=True)
            row = (await session.execute(select(NetworkDeviceModel))).scalars().first()
            assert row.status == "online"
            assert row.missed_scans == 0

        # Missed completed scans 1 and 2 -> STILL online
        for idx in (1, 2):
            async with isolated_db() as session:
                rm = DeviceDiscoverResponse(
                    scan_id=f"p2miss0{idx}",
                    scanned_cidr="192.168.10.0/24",
                    total_targets=254,
                    total_scanned=254,
                    total_discovered=0,
                    duration_seconds=1.1,
                    status="completed",
                    devices=[],
                )
                _, evs_m = await reconcile_discovery_result(session, rm, offline_threshold=3, emit_ws=True)
                row = (await session.execute(select(NetworkDeviceModel))).scalars().first()
                assert row.missed_scans == idx
                assert row.status == "online"
                assert evs_m == []

        # Missed completed scan 3 -> transitions to offline and emits device_left
        async with isolated_db() as session:
            rm3 = DeviceDiscoverResponse(
                scan_id="p2miss03",
                scanned_cidr="192.168.10.0/24",
                total_targets=254,
                total_scanned=254,
                total_discovered=0,
                duration_seconds=1.1,
                status="completed",
                devices=[],
            )
            _, evs3 = await reconcile_discovery_result(session, rm3, offline_threshold=3, emit_ws=True)
            row = (await session.execute(select(NetworkDeviceModel))).scalars().first()
            assert row.missed_scans == 3
            assert row.status == "offline"
            assert [e.event_type for e in evs3] == ["device_left"]

        # Stale ARP entry alone must NOT mark offline device online
        async with isolated_db() as session:
            stale_phone = phone.model_copy(update={"status": "stale", "evidence_type": "arp_stale"})
            r_stale = DeviceDiscoverResponse(
                scan_id="p2stale1",
                scanned_cidr="192.168.10.0/24",
                total_targets=254,
                total_scanned=254,
                total_discovered=1,
                duration_seconds=1.0,
                status="completed",
                devices=[stale_phone],
            )
            await reconcile_discovery_result(session, r_stale, offline_threshold=3, emit_ws=True)
            row = (await session.execute(select(NetworkDeviceModel))).scalars().first()
            assert row.status == "stale"

        # Fresh probe reply brings it back online and emits device_updated/joined
        async with isolated_db() as session:
            r_back = DeviceDiscoverResponse(
                scan_id="p2back01",
                scanned_cidr="192.168.10.0/24",
                total_targets=254,
                total_scanned=254,
                total_discovered=1,
                duration_seconds=1.0,
                status="completed",
                devices=[phone],
            )
            _, evs_back = await reconcile_discovery_result(session, r_back, offline_threshold=3, emit_ws=True)
            row = (await session.execute(select(NetworkDeviceModel))).scalars().first()
            assert row.status == "online"
            assert row.missed_scans == 0
            assert len(evs_back) == 1

    types_sent = [b["type"] for b in broadcasted]
    assert "device_joined" in types_sent
    assert "device_left" in types_sent
    assert "device_updated" in types_sent


@pytest.mark.asyncio
async def test_presence_monitor_pause_resume_and_skip_on_lock():
    pm = PresenceMonitor()
    pm.pause()
    assert await pm.run_single_cycle() is False

    pm.resume()
    await pm.scan_lock.acquire()
    try:
        # While manual scan holds lock, background cycle skips cleanly with no error
        assert await pm.run_single_cycle() is False
    finally:
        pm.scan_lock.release()


@pytest.mark.asyncio
async def test_presence_endpoints_pause_and_resume():
    with patch("app.api.endpoints.traffic_monitor.broadcast_event", new_callable=AsyncMock):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            s0 = await ac.get("/api/devices/presence")
            assert s0.status_code == 200
            data0 = s0.json()
            assert "interval_seconds" in data0
            assert data0["offline_threshold"] == 3

            p_res = await ac.post("/api/devices/presence/pause")
            assert p_res.status_code == 200
            assert p_res.json()["paused"] is True

            r_res = await ac.post("/api/devices/presence/resume")
            assert r_res.status_code == 200
            assert r_res.json()["paused"] is False
