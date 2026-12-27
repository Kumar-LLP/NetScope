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
            assert data0["interval_seconds"] == 10.0
            assert data0["offline_threshold"] == 2

            p_res = await ac.post("/api/devices/presence/pause")
            assert p_res.status_code == 200
            assert p_res.json()["paused"] is True

            r_res = await ac.post("/api/devices/presence/resume")
            assert r_res.status_code == 200
            assert r_res.json()["paused"] is False


@pytest.mark.asyncio
async def test_disconnect_drops_topology_connected_count_and_marks_offline(isolated_db):
    """
    End-to-end simulation:
    1. Two phones (192.168.2.2, 192.168.2.6) are online -> Connected to Router == 3 (2 phones + This PC).
    2. Phone 192.168.2.6 disconnects from Wi-Fi, while Windows ARP cache STILL holds a stale entry:
       - Completed scan #1 -> 192.168.2.6 immediately becomes 'stale', missed_scans=1,
         and Connected to Router drops by 1 (3 -> 2).
       - Completed scan #2 (threshold=2) -> 192.168.2.6 becomes 'offline', emits device_left,
         Connected to Router stays 2 and offline_device_count == 1.
    """
    import ipaddress
    from app.network.topology import generate_topology

    now = datetime.now(timezone.utc)
    phone1 = DeviceSchema(
        ip="192.168.2.2", mac="9A:FA:0D:68:93:F2", vendor="Phone A",
        status="online", evidence_type="probe_reply", first_seen=now, last_seen=now,
    )
    phone2 = DeviceSchema(
        ip="192.168.2.6", mac="02:C3:FE:88:CC:91", vendor="Phone B",
        status="online", evidence_type="probe_reply", first_seen=now, last_seen=now,
    )
    phone2_stale_arp = phone2.model_copy(update={"status": "stale", "evidence_type": "arp_stale"})

    def _build_topo(schemas):
        with patch("app.network.topology.get_active_interface_ip", return_value="192.168.2.8"), \
             patch("app.network.topology.get_default_gateway", return_value="192.168.2.1"), \
             patch("app.network.topology.get_gateway_mac", return_value="14:20:04:3C:1C:F2"), \
             patch("app.network.topology.get_active_subnet", return_value=ipaddress.IPv4Network("192.168.2.0/24")), \
             patch("app.network.topology.get_dns_servers", return_value=["192.168.2.1"]), \
             patch("app.network.topology.check_internet_connectivity", return_value=(True, 10.0, 0.0)), \
             patch("app.network.topology.measure_tcp_connect_latency", return_value=12.0), \
             patch("app.network.topology.check_gateway_connectivity", return_value=(True, 1.0, 0.0)), \
             patch(
                 "app.network.topology.probe_dns_server",
                 return_value={"ip": "192.168.2.1", "status": "online", "latency_ms": 6.0, "error": None},
             ):
            return generate_topology(schemas)

    emitted_all = []
    with patch("app.monitoring.presence.traffic_monitor.broadcast_event", new_callable=AsyncMock):
        # Baseline: both phones online
        async with isolated_db() as session:
            r0 = DeviceDiscoverResponse(
                scan_id="disc0001", scanned_cidr="192.168.2.0/24",
                total_targets=254, total_scanned=254, total_discovered=2,
                duration_seconds=3.1, status="completed", devices=[phone1, phone2],
            )
            schemas0, _ = await reconcile_discovery_result(session, r0, offline_threshold=2, emit_ws=True)
        topo0 = _build_topo(schemas0)
        assert topo0.connected_devices_to_router == 3  # phone1 + phone2 + host
        assert topo0.online_device_count == 4  # gateway + host + phone1 + phone2

        # Completed scan #1: phone2 stops responding (only stale Windows ARP remains)
        async with isolated_db() as session:
            r1 = DeviceDiscoverResponse(
                scan_id="disc0002", scanned_cidr="192.168.2.0/24",
                total_targets=254, total_scanned=254, total_discovered=2,
                duration_seconds=3.2, status="completed", devices=[phone1, phone2_stale_arp],
            )
            schemas1, evs1 = await reconcile_discovery_result(session, r1, offline_threshold=2, emit_ws=True)
            emitted_all.extend(evs1)
        topo1 = _build_topo(schemas1)
        assert topo1.connected_devices_to_router == 2  # dropped by 1 immediately!
        assert topo1.stale_device_count == 1
        assert topo1.offline_device_count == 0

        # Completed scan #2 (threshold=2): phone2 still only stale ARP -> marked offline & emits device_left
        async with isolated_db() as session:
            r2 = DeviceDiscoverResponse(
                scan_id="disc0003", scanned_cidr="192.168.2.0/24",
                total_targets=254, total_scanned=254, total_discovered=2,
                duration_seconds=3.0, status="completed", devices=[phone1, phone2_stale_arp],
            )
            schemas2, evs2 = await reconcile_discovery_result(session, r2, offline_threshold=2, emit_ws=True)
            emitted_all.extend(evs2)
            row2 = (await session.execute(select(NetworkDeviceModel).where(NetworkDeviceModel.ip_address == "192.168.2.6"))).scalars().first()
            assert row2.status == "offline"
            assert row2.missed_scans == 2
        topo2 = _build_topo(schemas2)
        assert topo2.connected_devices_to_router == 2
        assert topo2.online_device_count == 3  # gateway + host + phone1
        assert topo2.stale_device_count == 0
        assert topo2.offline_device_count == 1
        assert any(e.event_type == "device_left" and e.ip == "192.168.2.6" for e in emitted_all)
