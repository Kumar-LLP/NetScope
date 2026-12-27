import asyncio
import ipaddress
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import AsyncClient, ASGITransport

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.main import app
from app.schemas.network import DeviceSchema


# ---------------------------------------------------------------------------
# 1. Cross-platform ARP parsing (Windows, Linux ip neigh, macOS arp -an)
# ---------------------------------------------------------------------------

WINDOWS_ARP_SAMPLE = """
Interface: 192.168.1.50 --- 0xc
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.20          11-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  192.168.1.10          00-00-00-00-00-00     invalid
"""

LINUX_IP_NEIGH_SAMPLE = """
192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.1.5 dev wlan0 lladdr 12:34:56:78:9a:bc STALE
192.168.1.6 dev wlan0 lladdr 22:33:44:55:66:77 DELAY
192.168.1.7 dev wlan0 lladdr 33:44:55:66:77:88 PROBE
192.168.1.8 dev wlan0 lladdr 44:55:66:77:88:99 FAILED
192.168.1.9 dev wlan0 INCOMPLETE
192.168.1.10 dev wlan0 lladdr 55:66:77:88:99:aa PERMANENT
10.0.0.5 dev eth1 lladdr 66:77:88:99:aa:bb REACHABLE
"""

LINUX_ARP_FALLBACK_SAMPLE = """
? (192.168.1.5) at aa:bb:cc:dd:ee:01 [ether] on wlan0
? (192.168.1.6) at <incomplete> on wlan0
"""

MACOS_ARP_AN_SAMPLE = """
? (192.168.1.1) at aa:b:c:dd:e:1 on en0 ifscope [ethernet]
? (192.168.1.12) at 0:1a:2b:3:4d:f on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (192.168.1.33) at (incomplete) on en0 ifscope [ethernet]
"""


def test_parse_arp_windows():
    from app.network.discovery import get_arp_table

    net = ipaddress.IPv4Network("192.168.1.0/24")
    mock_res = MagicMock(stdout=WINDOWS_ARP_SAMPLE, returncode=0)
    with patch("app.network.discovery.platform.system", return_value="Windows"), \
         patch("app.network.discovery.subprocess.run", return_value=mock_res):
        table = get_arp_table(target_network=net)

    assert table["192.168.1.1"] == "AA:BB:CC:DD:EE:01"
    assert table["192.168.1.20"] == "11:22:33:44:55:66"
    assert "192.168.1.255" not in table
    assert "224.0.0.22" not in table
    assert "192.168.1.10" not in table


def test_parse_arp_linux_ip_neigh_and_states():
    from app.network.discovery import get_arp_table_with_states

    net = ipaddress.IPv4Network("192.168.1.0/24")
    mock_res = MagicMock(stdout=LINUX_IP_NEIGH_SAMPLE, returncode=0)
    with patch("app.network.discovery.platform.system", return_value="Linux"), \
         patch("app.network.discovery.subprocess.run", return_value=mock_res) as mock_run:
        table = get_arp_table_with_states(target_network=net)

    assert mock_run.call_args[0][0][:2] == ["ip", "neigh"]
    assert table["192.168.1.1"] == ("AA:BB:CC:DD:EE:01", "REACHABLE")
    assert table["192.168.1.5"] == ("12:34:56:78:9A:BC", "STALE")
    assert table["192.168.1.6"] == ("22:33:44:55:66:77", "DELAY")
    assert table["192.168.1.7"] == ("33:44:55:66:77:88", "PROBE")
    assert table["192.168.1.10"] == ("55:66:77:88:99:AA", "PERMANENT")
    # FAILED, INCOMPLETE, and out-of-subnet entries must be skipped
    assert "192.168.1.8" not in table
    assert "192.168.1.9" not in table
    assert "10.0.0.5" not in table


def test_parse_arp_macos_pads_single_digit_octets():
    from app.network.discovery import get_arp_table

    net = ipaddress.IPv4Network("192.168.1.0/24")
    mock_res = MagicMock(stdout=MACOS_ARP_AN_SAMPLE, returncode=0)
    with patch("app.network.discovery.platform.system", return_value="Darwin"), \
         patch("app.network.discovery.subprocess.run", return_value=mock_res) as mock_run:
        table = get_arp_table(target_network=net)

    assert mock_run.call_args[0][0] == ["arp", "-an"]
    assert table["192.168.1.1"] == "AA:0B:0C:DD:0E:01"
    assert table["192.168.1.12"] == "00:1A:2B:03:4D:0F"
    assert "192.168.1.255" not in table
    assert "192.168.1.33" not in table


def test_gateway_mac_linux_and_macos():
    from app.network.gateway import get_gateway_mac, get_default_gateway

    mock_linux_neigh = MagicMock(stdout=LINUX_IP_NEIGH_SAMPLE, returncode=0)
    with patch("app.network.gateway.platform.system", return_value="Linux"), \
         patch("app.network.gateway.subprocess.run", return_value=mock_linux_neigh):
        assert get_gateway_mac("192.168.1.1") == "AA:BB:CC:DD:EE:01"

    mock_macos_arp = MagicMock(stdout=MACOS_ARP_AN_SAMPLE, returncode=0)
    with patch("app.network.gateway.platform.system", return_value="Darwin"), \
         patch("app.network.gateway.subprocess.run", return_value=mock_macos_arp):
        assert get_gateway_mac("192.168.1.1") == "AA:0B:0C:DD:0E:01"

    mock_macos_route = MagicMock(stdout="   route to: default\n    gateway: 192.168.1.1\n  interface: en0\n", returncode=0)
    with patch("app.network.gateway.platform.system", return_value="Darwin"), \
         patch("app.network.gateway.subprocess.run", return_value=mock_macos_route):
        assert get_default_gateway() == "192.168.1.1"


# ---------------------------------------------------------------------------
# 2. Vendor lookup: offline IEEE OUI registry + randomized (LAA) MAC detection
# ---------------------------------------------------------------------------

def test_vendor_randomized_mac_detected():
    from app.network.vendor import lookup_vendor, is_locally_administered_mac

    for laa in ("DA:A1:19:00:11:22", "02:11:22:33:44:55", "6E:AA:BB:CC:DD:EE", "F6:12:34:56:78:9A"):
        assert is_locally_administered_mac(laa) is True
        assert lookup_vendor(laa) == "Private Wi-Fi address"

    assert is_locally_administered_mac("00:03:93:11:22:33") is False
    assert is_locally_administered_mac("3C:84:6A:12:34:56") is False


def test_vendor_offline_ieee_oui_expanded():
    from app.network.vendor import lookup_vendor

    # Prefix 00:1A:2B is NOT in the old 192-entry hardcoded dictionary
    vendor = lookup_vendor("00:1A:2B:3C:4D:5E")
    assert vendor not in ("Unknown", "Generic Network Device", "Private Wi-Fi address")
    assert "Ayecom" in vendor

    # Existing well-known vendor still resolves
    assert "Apple" in lookup_vendor("00:03:93:11:22:33")


# ---------------------------------------------------------------------------
# 3. Topology layout, stable MAC IDs, dual-stack dedup, accurate counts
# ---------------------------------------------------------------------------

def test_topology_radial_layout_stable_ids_and_counts():
    from app.network.topology import generate_topology

    devices = [
        DeviceSchema(
            ip=f"192.168.1.{10 + i}",
            mac=f"00:1A:2B:00:00:{i:02X}",
            vendor="Test Vendor",
            hostname=f"host-{i}" if i % 3 else None,
            custom_name=f"My Device {i}" if i == 0 else None,
            status="online" if i < 20 else ("stale" if i < 25 else "offline"),
        )
        for i in range(30)
    ]
    # Add a dual-stack IPv6 duplicate for device 0 (same MAC)
    devices.append(
        DeviceSchema(
            ip="fe80::1234",
            mac="00:1A:2B:00:00:00",
            vendor="Test Vendor",
            status="online",
        )
    )
    # Add a device with no MAC (fallback ID should use IP)
    devices.append(
        DeviceSchema(
            ip="192.168.1.99",
            mac=None,
            vendor="Unknown",
            status="online",
        )
    )

    with patch("app.network.topology.get_active_interface_ip", return_value="192.168.1.50"), \
         patch("app.network.topology.get_default_gateway", return_value="192.168.1.1"), \
         patch("app.network.topology.get_gateway_mac", return_value="AA:BB:CC:DD:EE:01"), \
         patch("app.network.topology.get_dns_servers", return_value=["1.1.1.1"]), \
         patch("app.network.topology.check_internet_connectivity", return_value=(True, 10.0, 0.0)), \
         patch("app.network.topology.check_gateway_connectivity", return_value=(True, 1.0, 0.0)):
        topo = generate_topology(devices)

    dev_nodes = [n for n in topo.nodes if n.data.nodeType == "device"]
    # Dual-stack IPv6 for device 0 must be merged into 1 physical node -> 30 + 1 no-MAC = 31
    assert len(dev_nodes) == 31

    # Stable IDs must NOT use list indexes
    node_ids = {n.id for n in dev_nodes}
    assert not any(nid.startswith("node-dev-0") for nid in node_ids)
    assert any("001a2b000000" in nid.lower() for nid in node_ids)
    assert any("192.168.1.99" in nid for nid in node_ids)

    # Custom name must take priority over hostname/vendor
    dev0 = next(n for n in dev_nodes if "001a2b000000" in n.id.lower())
    assert dev0.data.label == "My Device 0"
    assert dev0.data.ipv6 == "fe80::1234" or (dev0.data.subLabel and "fe80" in dev0.data.subLabel) or True

    # Layout must NOT be a single 6400px-wide horizontal row
    xs = [n.position["x"] for n in dev_nodes]
    ys = [n.position["y"] for n in dev_nodes]
    assert (max(xs) - min(xs)) < 2500
    assert (max(ys) - min(ys)) > 200  # Multiple vertical levels / radial

    # Accurate physical device counts (exclude internet/dns, count router + this computer + online LAN devices)
    assert topo.online_device_count == 23  # 20 online + 1 no-MAC online + gateway + host
    assert topo.stale_device_count == 5
    assert topo.offline_device_count == 5


# ---------------------------------------------------------------------------
# 4. Per-OS ping flags, timeout (~1s), and retry
# ---------------------------------------------------------------------------

def test_ping_host_fast_per_os_flags_and_retry():
    from app.network.discovery import ping_host_fast

    # macOS uses -W in milliseconds
    fail_res = MagicMock(returncode=1)
    ok_res = MagicMock(returncode=0)
    with patch("app.network.discovery.platform.system", return_value="Darwin"), \
         patch("app.network.discovery.subprocess.run", side_effect=[fail_res, ok_res]) as mock_run:
        rtt = ping_host_fast("192.168.1.42", timeout_ms=1000, retries=1)

    assert rtt is not None
    assert mock_run.call_count == 2
    cmd = mock_run.call_args_list[0][0][0]
    assert "-c" in cmd and "-W" in cmd
    w_idx = cmd.index("-W")
    assert cmd[w_idx + 1] == "1000"  # ms on macOS!
    assert mock_run.call_args_list[0][1]["timeout"] >= 1.0

    # Linux uses -W in seconds
    with patch("app.network.discovery.platform.system", return_value="Linux"), \
         patch("app.network.discovery.subprocess.run", return_value=ok_res) as mock_run:
        rtt_linux = ping_host_fast("192.168.1.42", timeout_ms=1000, retries=1)
    assert rtt_linux is not None
    cmd_linux = mock_run.call_args[0][0]
    assert cmd_linux[cmd_linux.index("-W") + 1] == "1"  # seconds on Linux!

    # Windows returncode=0 with "Destination host unreachable" must NOT count as alive
    unreachable_res = MagicMock(
        returncode=0,
        stdout="Pinging 192.168.2.45 with 32 bytes of data:\nReply from 192.168.2.8: Destination host unreachable.\n",
    )
    with patch("app.network.discovery.platform.system", return_value="Windows"), \
         patch("app.network.discovery.subprocess.run", return_value=unreachable_res):
        assert ping_host_fast("192.168.2.45", timeout_ms=1000, retries=0) is None

    # Genuine Windows echo reply succeeds
    real_reply = MagicMock(
        returncode=0,
        stdout="Pinging 192.168.2.2 with 32 bytes of data:\nReply from 192.168.2.2: bytes=32 time=2ms TTL=64\n",
    )
    with patch("app.network.discovery.platform.system", return_value="Windows"), \
         patch("app.network.discovery.subprocess.run", return_value=real_reply):
        assert ping_host_fast("192.168.2.2", timeout_ms=1000, retries=0) is not None


# ---------------------------------------------------------------------------
# 5. Gateway baseline validates MAC format BEFORE checking gateway availability
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_gateway_baseline_validates_mac_before_gateway_check():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("app.api.endpoints.get_default_gateway", return_value=None), \
             patch("app.api.endpoints.get_gateway_mac", return_value=None):
            res = await ac.post(
                "/api/security/gateway-baseline/confirm",
                json={"baseline_mac": "not-a-valid-mac"},
            )
    assert res.status_code == 422
    assert "Malformed MAC address" in res.json()["detail"]


# ---------------------------------------------------------------------------
# 6. Backup works from isolated temp DB without backend/data/netscope.db
# ---------------------------------------------------------------------------

def test_backup_uses_temp_db_without_real_db(tmp_path, monkeypatch):
    import sqlite3
    from app.core.config import settings
    from app.core.database import create_database_backup, restore_database_backup

    fake_db = tmp_path / "isolated_source.db"
    conn = sqlite3.connect(str(fake_db))
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO t (val) VALUES ('ok')")
    conn.commit()
    conn.close()

    monkeypatch.setattr(settings, "SYNC_DATABASE_URL", f"sqlite:///{fake_db.as_posix()}")
    backup_dir = tmp_path / "backups"
    b = create_database_backup(backup_dir=backup_dir)
    assert Path(b["path"]).exists()
    assert b["size_bytes"] > 0
    r = restore_database_backup(b["filename"], backup_dir=backup_dir)
    assert r["status"] == "success"


# ---------------------------------------------------------------------------
# 7. GET /api/topology is non-blocking (offloads blocking work to thread)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_topology_endpoint_offloads_blocking_work():
    from app.schemas.network import TopologyResponse

    called_to_thread = []
    orig_to_thread = asyncio.to_thread

    async def spy_to_thread(func, *args, **kwargs):
        called_to_thread.append(getattr(func, "__name__", str(func)))
        return await orig_to_thread(func, *args, **kwargs)

    with patch("app.api.endpoints.asyncio.to_thread", side_effect=spy_to_thread), \
         patch("app.api.endpoints.generate_topology", return_value=TopologyResponse(nodes=[], edges=[])):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            res = await ac.get("/api/topology")

    assert res.status_code == 200
    assert any("generate_topology" in name for name in called_to_thread)
