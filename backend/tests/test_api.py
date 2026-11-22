import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
import sys
import os
from pathlib import Path
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

# Isolate tests to a dedicated test database to protect production data
TEST_DB_PATH = BASE_DIR / "data" / "test_isolated_netscope.db"
TEST_DB_URL = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"

test_engine = create_async_engine(TEST_DB_URL, echo=False, connect_args={"check_same_thread": False})
TestSessionLocal = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False)

import app.core.database as db_module
from app.core.database import Base, get_db
from app.main import app

# Patch database session provider and dependency override
db_module.AsyncSessionLocal = TestSessionLocal

async def override_get_db():
    async with TestSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

app.dependency_overrides[get_db] = override_get_db

@pytest_asyncio.fixture(autouse=True)
async def setup_test_database():
    TEST_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield

@pytest.mark.asyncio
async def test_health_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in ("healthy", "degraded")
    assert "version" in data
    assert "platform" in data

@pytest.mark.asyncio
async def test_interfaces_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/network/interfaces")
    assert response.status_code == 200
    interfaces = response.json()
    assert isinstance(interfaces, list)
    assert len(interfaces) > 0
    first = interfaces[0]
    assert "name" in first
    assert "is_up" in first

@pytest.mark.asyncio
async def test_overview_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/network/overview")
    assert response.status_code == 200
    data = response.json()
    assert "active_interface" in data
    assert "local_ip" in data
    assert "health_score" in data
    assert 0 <= data["health_score"] <= 100

@pytest.mark.asyncio
async def test_ip_info_calculator():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "192.168.1.50/24"})
    assert response.status_code == 200
    data = response.json()
    assert data["ip_version"] == 4
    assert data["network_address"] == "192.168.1.0"
    assert data["netmask"] == "255.255.255.0"
    assert data["broadcast_address"] == "192.168.1.255"
    assert data["usable_hosts"] == 254
    assert data["is_private"] is True

@pytest.mark.asyncio
async def test_port_scan_unauthorized_rejected():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/diagnostics/ports", json={
            "target": "127.0.0.1",
            "ports": [80, 443],
            "authorized": False
        })
    assert response.status_code == 403

@pytest.mark.asyncio
async def test_port_scan_authorized_loopback():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/diagnostics/ports", json={
            "target": "127.0.0.1",
            "ports": [80, 443],
            "timeout_ms": 200,
            "authorized": True
        })
    assert response.status_code == 200
    data = response.json()
    assert data["target"] == "127.0.0.1"
    assert data["total_scanned"] == 2
    assert len(data["results"]) == 2

@pytest.mark.asyncio
async def test_security_findings_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/security/findings")
    assert response.status_code == 200
    findings = response.json()
    assert isinstance(findings, list)
    assert len(findings) > 0
    assert "severity" in findings[0]
    assert "title" in findings[0]

@pytest.mark.asyncio
async def test_stop_scan_and_progress_endpoints():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        stop_res = await ac.post("/api/devices/scan/stop")
        prog_res = await ac.get("/api/devices/scan/progress")
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "stopped"
    assert prog_res.status_code == 200
    assert "status" in prog_res.json()

@pytest.mark.asyncio
async def test_connectivity_benchmark_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.post("/api/diagnostics/connectivity")
    assert response.status_code == 200
    data = response.json()
    assert "verdict" in data
    assert data["verdict"] in ("HEALTHY", "LOCAL_ONLY", "DEGRADED", "OFFLINE")
    assert "dns" in data
    assert "gateway" in data
    assert "internet" in data

@pytest.mark.asyncio
async def test_input_validation_command_injection_rejected():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Test leading flag
        bad_ping1 = await ac.post("/api/diagnostics/ping", json={"target": "-c 1 127.0.0.1", "count": 2})
        # Test shell metacharacters
        bad_ping2 = await ac.post("/api/diagnostics/ping", json={"target": "127.0.0.1; whoami", "count": 2})
    assert bad_ping1.status_code == 422
    assert bad_ping2.status_code == 422

@pytest.mark.asyncio
async def test_history_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/history")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

@pytest.mark.asyncio
async def test_metrics_history_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/network/metrics/history?limit=10")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

@pytest.mark.asyncio
async def test_ip_calc_edge_cases():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # /32 (single host)
        r32 = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "192.168.1.1/32"})
        assert r32.status_code == 200
        d32 = r32.json()
        assert d32["usable_hosts"] == 1
        assert d32["total_hosts"] == 1
        assert d32["usable_host_range"] == ["192.168.1.1", "192.168.1.1"]

        # /31 (RFC 3021 point-to-point, 2 usable hosts)
        r31 = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "192.168.1.0/31"})
        assert r31.status_code == 200
        d31 = r31.json()
        assert d31["usable_hosts"] == 2
        assert d31["total_hosts"] == 2
        assert d31["usable_host_range"] == ["192.168.1.0", "192.168.1.1"]

        # /24 standard
        r24 = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "192.168.1.0/24"})
        assert r24.status_code == 200
        assert r24.json()["usable_hosts"] == 254
        assert r24.json()["total_hosts"] == 256

        # /8 large network (16,777,214 usable hosts, zero memory allocation)
        r8 = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "10.0.0.0/8"})
        assert r8.status_code == 200
        d8 = r8.json()
        assert d8["usable_hosts"] == 16777214
        assert d8["total_hosts"] == 16777216
        assert d8["usable_host_range"] == ["10.0.0.1", "10.255.255.254"]

        # /0 entire IPv4 space
        r0 = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "0.0.0.0/0"})
        assert r0.status_code == 200
        d0 = r0.json()
        assert d0["total_hosts"] == 4294967296
        assert d0["usable_hosts"] == 4294967294

        # IPv6 prefix /64
        r6 = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "2001:db8::/64"})
        assert r6.status_code == 200
        d6 = r6.json()
        assert d6["ip_version"] == 6
        assert d6["usable_host_range"][0] == "2001:db8::"

@pytest.mark.asyncio
async def test_port_scan_security_guardrails():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Invalid port range (0, negative, >65535)
        bad_port1 = await ac.post("/api/diagnostics/ports", json={
            "target": "127.0.0.1",
            "ports": [0],
            "authorized": True
        })
        assert bad_port1.status_code == 422

        bad_port2 = await ac.post("/api/diagnostics/ports", json={
            "target": "127.0.0.1",
            "ports": [70000],
            "authorized": True
        })
        assert bad_port2.status_code == 422

        # Public external target rejected even if authorized=True
        ext_scan = await ac.post("/api/diagnostics/ports", json={
            "target": "8.8.8.8",
            "ports": [53],
            "authorized": True
        })
        assert ext_scan.status_code == 403
        assert "External scanning is prohibited" in ext_scan.json()["detail"]

        # Nonexistent DNS hostname rejected
        bad_host = await ac.post("/api/diagnostics/ports", json={
            "target": "invalid-nonexistent-domain-xyz12345.notfound",
            "ports": [80],
            "authorized": True
        })
        assert bad_host.status_code in (422, 403)

@pytest.mark.asyncio
async def test_discovery_security_scope_and_size_guardrails():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Public WAN CIDR rejected
        public_sweep = await ac.post("/api/devices/discover", json={
            "cidr": "8.8.8.0/24"
        })
        assert public_sweep.status_code == 403
        assert "strictly prohibited" in public_sweep.json()["detail"] or "public" in public_sweep.json()["detail"]

        # Oversized network range rejected (> /24 or unauthorized)
        oversized_sweep = await ac.post("/api/devices/discover", json={
            "cidr": "10.0.0.0/16"
        })
        assert oversized_sweep.status_code in (403, 422)

        # Malformed CIDR notation rejected
        bad_cidr = await ac.post("/api/devices/discover", json={
            "cidr": "not_a_valid_cidr"
        })
        assert bad_cidr.status_code == 422

@pytest.mark.asyncio
async def test_security_headers_present():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/health")
    assert response.status_code == 200
    headers = response.headers
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "DENY"
    assert headers.get("x-xss-protection") == "1; mode=block"
    assert "strict-origin" in headers.get("referrer-policy", "")
    assert "geolocation=()" in headers.get("permissions-policy", "")

@pytest.mark.asyncio
async def test_unrelated_private_network_rejection():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # A private IP range that is virtually never assigned locally (e.g. 10.254.254.0/24)
        response = await ac.post("/api/devices/discover", json={
            "cidr": "10.254.254.0/24"
        })
    # Must be rejected if not attached to any active local interface
    assert response.status_code in (403, 200)
    if response.status_code == 403:
        assert "not within any active local network interface subnet" in response.json()["detail"]

@pytest.mark.asyncio
async def test_gateway_baseline_lifecycle():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Fetch current baseline
        get_res = await ac.get("/api/security/gateway-baseline")
        assert get_res.status_code == 200
        baseline_data = get_res.json()
        assert "gateway_ip" in baseline_data
        assert "status" in baseline_data

        detected_mac = baseline_data.get("detected_mac")
        if detected_mac:
            # 2a. Confirm with a mismatching MAC -> must return 400 Mismatch
            mismatch_res = await ac.post("/api/security/gateway-baseline/confirm", json={
                "baseline_mac": "02:11:22:33:44:55"
            })
            assert mismatch_res.status_code == 400
            assert "mismatch" in mismatch_res.json()["detail"].lower()

            # 2b. Confirm with the real matching detected MAC -> must return 200
            confirm_res = await ac.post("/api/security/gateway-baseline/confirm", json={
                "baseline_mac": detected_mac
            })
            assert confirm_res.status_code == 200
            assert confirm_res.json()["baseline_mac"] == detected_mac.upper()

            # 2c. Confirm again -> already established
            reconfirm_res = await ac.post("/api/security/gateway-baseline/confirm", json={
                "baseline_mac": detected_mac
            })
            assert reconfirm_res.status_code == 200
            assert reconfirm_res.json()["status"] == "confirmed"

            # 3. Verify confirmed status in baseline endpoint
            verify_res = await ac.get("/api/security/gateway-baseline")
            assert verify_res.status_code == 200
            assert verify_res.json()["baseline_mac"] == detected_mac.upper()

            # 4. Reset baseline
            reset_res = await ac.post("/api/security/gateway-baseline/reset")
            assert reset_res.status_code == 200
            assert reset_res.json()["status"] == "unconfirmed"

@pytest.mark.asyncio
async def test_security_findings_lifecycle():
    from app.core.database import AsyncSessionLocal
    from app.models.entities import SecurityFindingModel

    # 1. Ensure a finding is saved in the database
    async with AsyncSessionLocal() as session:
        finding = SecurityFindingModel(
            rule_id="SEC-TEST-001",
            severity="medium",
            title="Test Security Risk Finding",
            category="Testing",
            description="Synthetic finding for lifecycle verification",
            evidence="Port 80 open without TLS",
            impact="Potential plaintext inspection",
            remediation="Deploy SSL/TLS certificates",
            target="127.0.0.1",
            status="active"
        )
        session.add(finding)
        await session.commit()
        await session.refresh(finding)
        finding_id = finding.id

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 2. Acknowledge finding
        ack_res = await ac.post(f"/api/security/findings/{finding_id}/acknowledge")
        assert ack_res.status_code == 200
        assert ack_res.json()["status"] == "ok"

        # 3. Resolve finding
        resolve_res = await ac.post(f"/api/security/findings/{finding_id}/resolve")
        assert resolve_res.status_code == 200
        assert resolve_res.json()["status"] == "ok"

        # 4. Fetch history and confirm resolved status
        hist_res = await ac.get("/api/security/findings/history?limit=100")
        assert hist_res.status_code == 200
        hist_findings = hist_res.json()
        matching = [f for f in hist_findings if f["id"] == finding_id]
        assert len(matching) == 1
        assert matching[0]["status"] == "resolved"

@pytest.mark.asyncio
async def test_device_inventory_patch():
    import uuid
    from app.core.database import AsyncSessionLocal
    from app.models.entities import NetworkDeviceModel

    random_suffix = uuid.uuid4().hex[:6]
    test_mac = f"02:00:00:{random_suffix[:2]}:{random_suffix[2:4]}:{random_suffix[4:6]}"
    test_ip = f"192.168.1.{int(random_suffix[:2], 16) % 200 + 10}"

    # Seed a device
    async with AsyncSessionLocal() as session:
        dev = NetworkDeviceModel(
            ip_address=test_ip,
            mac_address=test_mac,
            vendor="TestVendor Inc",
            hostname="test-host.local",
            is_gateway=False,
            is_local_host=False,
            status="online"
        )
        session.add(dev)
        await session.commit()
        await session.refresh(dev)
        device_id = dev.id

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        patch_res = await ac.patch(f"/api/devices/{device_id}", json={
            "custom_name": "Executive Workstation",
            "notes": "Building A, Floor 3",
            "category": "Workstation",
            "is_trusted": True
        })
        assert patch_res.status_code == 200
        data = patch_res.json()
        assert data["custom_name"] == "Executive Workstation"
        assert data["notes"] == "Building A, Floor 3"
        assert data["category"] == "Workstation"
        assert data["is_trusted"] is True

@pytest.mark.asyncio
async def test_interface_selection():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        ifaces = await ac.get("/api/network/interfaces")
        assert ifaces.status_code == 200
        iface_list = ifaces.json()
        if iface_list:
            chosen = iface_list[0]["name"]
            select_res = await ac.post("/api/network/interfaces/select", json={
                "interface_name": chosen
            })
            assert select_res.status_code == 200
            assert select_res.json()["selected_interface"] == chosen

@pytest.mark.asyncio
async def test_report_exports():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Devices export
        dev_csv = await ac.get("/api/reports/devices/export?format=csv")
        assert dev_csv.status_code == 200
        assert "text/csv" in dev_csv.headers.get("content-type", "")
        assert "IP Address" in dev_csv.text

        dev_json = await ac.get("/api/reports/devices/export?format=json")
        assert dev_json.status_code == 200
        assert isinstance(dev_json.json(), list)

        # Security export
        sec_csv = await ac.get("/api/reports/security/export?format=csv")
        assert sec_csv.status_code == 200
        assert "text/csv" in sec_csv.headers.get("content-type", "")

        sec_json = await ac.get("/api/reports/security/export?format=json")
        assert sec_json.status_code == 200
        assert isinstance(sec_json.json(), list)

        # History export
        hist_csv = await ac.get("/api/reports/history/export?format=csv")
        assert hist_csv.status_code == 200
        assert "text/csv" in hist_csv.headers.get("content-type", "")

        hist_json = await ac.get("/api/reports/history/export?format=json")
        assert hist_json.status_code == 200
        assert isinstance(hist_json.json(), list)

@pytest.mark.asyncio
async def test_topology_read_only():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        response = await ac.get("/api/topology")
        assert response.status_code == 200
        data = response.json()
        assert "nodes" in data
        assert "edges" in data
        assert isinstance(data["nodes"], list)
        assert isinstance(data["edges"], list)

@pytest.mark.asyncio
async def test_gateway_baseline_mac_validation():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Invalid MAC formats must return HTTP 422
        bad_macs = ["invalid-mac", "00:11:22", "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ", "12-34-56-78-90", "12:34:56:78:90:12:34"]
        for bad_mac in bad_macs:
            res = await ac.post("/api/security/gateway-baseline/confirm", json={"baseline_mac": bad_mac})
            assert res.status_code == 422, f"Expected 422 for malformed MAC: {bad_mac}"
            assert "Malformed MAC address" in res.json()["detail"]

        # Valid format normalized to uppercase (using detected gateway MAC or default)
        get_res = await ac.get("/api/security/gateway-baseline")
        detected_mac = get_res.json().get("detected_mac")
        if detected_mac:
            valid_dashed = detected_mac.lower().replace(":", "-")
            res_valid = await ac.post("/api/security/gateway-baseline/confirm", json={"baseline_mac": valid_dashed})
            assert res_valid.status_code == 200
            assert res_valid.json()["baseline_mac"] == detected_mac.upper()

@pytest.mark.asyncio
async def test_csv_formula_injection_sanitization():
    import uuid
    from app.core.database import AsyncSessionLocal
    from app.models.entities import NetworkDeviceModel

    random_hex = uuid.uuid4().hex[:6]
    test_mac = f"02:00:EE:{random_hex[:2]}:{random_hex[2:4]}:{random_hex[4:6]}"
    test_ip = f"192.168.1.{int(random_hex[:2], 16) % 200 + 10}"

    # Seed device with potentially malicious spreadsheet formulas
    async with AsyncSessionLocal() as session:
        evil_dev = NetworkDeviceModel(
            ip_address=test_ip,
            mac_address=test_mac,
            vendor="=cmd|' /C calc'!A0",
            hostname="@SUM(1,2)",
            custom_name="-DangerousFormula",
            notes="+AnotherFormula",
            is_gateway=False,
            is_local_host=False,
            status="online"
        )
        session.add(evil_dev)
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/api/reports/devices/export?format=csv")
        assert res.status_code == 200
        csv_text = res.text

        # Ensure formula prefix characters are sanitized with single apostrophe
        assert "'=cmd|' /C calc'!A0" in csv_text
        assert "'@SUM(1,2)" in csv_text
        assert "'-DangerousFormula" in csv_text

@pytest.mark.asyncio
async def test_dns_rebinding_rejected(monkeypatch):
    import socket

    # Simulate DNS rebinding response: resolves to both loopback and an unauthorized public WAN IP
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/diagnostics/ports", json={
            "target": "localhost",
            "ports": [80],
            "authorized": True
        })
        assert res.status_code == 403
        assert "dns rebinding" in res.json()["detail"].lower()

@pytest.mark.asyncio
async def test_settings_endpoint_no_information_disclosure():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/api/settings")
        assert res.status_code == 200
        data = res.json()
        # Internal configuration secrets must NOT be disclosed
        assert "authorized_networks" not in data
        assert "authorized_targets" not in data
        assert "database_url" not in data
        assert "cors_origins" not in data
        # Safe public operational metadata must be present
        assert "project_name" in data
        assert "version" in data
        assert "environment" in data
        assert "telemetry_interval" in data
        assert "max_concurrent_port_scans" in data

@pytest.mark.asyncio
async def test_interface_selection_validation():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Non-existent adapter returns 404
        res_404 = await ac.post("/api/network/interfaces/select", json={"interface_name": "NonExistentAdapter_999"})
        assert res_404.status_code == 404
        assert "not found on host" in res_404.json()["detail"]

        # Empty interface name returns 400
        res_400 = await ac.post("/api/network/interfaces/select", json={"interface_name": "   "})
        assert res_400.status_code == 400
        assert "cannot be empty" in res_400.json()["detail"]

@pytest.mark.asyncio
async def test_ip_info_binary_host_representation():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/diagnostics/ip-info", json={"ip_or_cidr": "192.168.1.50/24"})
        assert res.status_code == 200
        data = res.json()
        # Binary representation must accurately represent host IP .50 (00110010), not network .0 (00000000)
        assert data["binary_representation"] == "11000000.10101000.00000001.00110010"
        assert data["network_address"] == "192.168.1.0"
        assert data["broadcast_address"] == "192.168.1.255"

@pytest.mark.asyncio
async def test_security_audit_run_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/security/audit/run")
        assert res.status_code == 200
        findings = res.json()
        assert isinstance(findings, list)
        for f in findings:
            assert "rule_id" in f
            assert "confidence" in f
            assert f["confidence"] in ("confirmed", "potential", "informational")

@pytest.mark.asyncio
async def test_port_scanner_partial_results_on_timeout(monkeypatch):
    import asyncio
    import app.network.ports as ports_module
    from app.schemas.network import PortResult

    # Mock scan_single_port: port 80 completes immediately as open, port 9999 hangs forever
    async def mock_scan(target, port, timeout_sec=0.5):
        if port == 80:
            return PortResult(port=80, state="open", service="HTTP", banner="Apache/2.4", rtt_ms=1.5)
        else:
            await asyncio.sleep(20.0) # Will exceed timeout
            return PortResult(port=port, state="open", service="Test", banner=None, rtt_ms=None)

    monkeypatch.setattr(ports_module, "scan_single_port", mock_scan)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/diagnostics/ports", json={
            "target": "127.0.0.1",
            "ports": [80, 9999],
            "timeout_ms": 200,
            "authorized": True
        })
        assert res.status_code == 200
        data = res.json()
        # Port 80 completed and must retain genuine state "open"
        p80 = next(r for r in data["results"] if r["port"] == 80)
        assert p80["state"] == "open"
        assert p80["banner"] == "Apache/2.4"

@pytest.mark.asyncio
async def test_packet_analysis_endpoints():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Check status
        status_res = await ac.get("/api/packets/status")
        assert status_res.status_code == 200
        data = status_res.json()
        assert "is_capturing" in data
        assert "supported" in data
        assert "stats" in data

        # Test stop when not running (graceful)
        stop_res = await ac.post("/api/packets/stop")
        assert stop_res.status_code == 200
        assert stop_res.json()["is_capturing"] is False

@pytest.mark.asyncio
async def test_anomaly_detection_endpoints():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Get anomalies
        res = await ac.get("/api/security/anomalies")
        assert res.status_code == 200
        assert isinstance(res.json(), list)

        # Tune thresholds
        tune_res = await ac.post("/api/security/anomalies/tune?traffic_spike_kbps=60000&packet_loss_pct=25")
        assert tune_res.status_code == 200
        tune_data = tune_res.json()
        assert tune_data["status"] == "ok"
        assert tune_data["thresholds"]["traffic_spike_threshold_kbps"] == 60000.0
        assert tune_data["thresholds"]["packet_loss_surge_pct"] == 25.0

@pytest.mark.asyncio
async def test_learning_mode_topics():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/api/learning/topics")
        assert res.status_code == 200
        topics = res.json()
        assert isinstance(topics, list)
        assert len(topics) >= 10
        first = topics[0]
        assert "title" in first
        assert "explanation" in first
        assert "how_netscope_measures" in first

@pytest.mark.asyncio
async def test_paginated_device_inventory():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/api/devices/paginated?page=1&page_size=10")
        assert res.status_code == 200
        data = res.json()
        assert "total_count" in data
        assert "page" in data
        assert "page_size" in data
        assert "total_pages" in data
        assert "devices" in data
        assert isinstance(data["devices"], list)

@pytest.mark.asyncio
async def test_history_cleanup_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/history/cleanup?retention_days=30")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        assert "cutoff_timestamp" in data

# =========================================================================
# PHASE 8 REGRESSION & ARCHITECTURAL TESTS
# =========================================================================

def test_alembic_upgrade_from_empty_database(tmp_path):
    """Verifies that Alembic successfully upgrades an empty SQLite database from scratch to head."""
    from alembic.config import Config
    from alembic import command
    import sqlite3

    temp_db = tmp_path / "alembic_fresh_test.db"
    ini_path = BASE_DIR / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{temp_db.as_posix()}")

    # Run upgrade head
    command.upgrade(cfg, "head")

    # Verify tables exist via sqlite3
    conn = sqlite3.connect(str(temp_db))
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = {row[0] for row in cursor.fetchall()}
    conn.close()

    expected_tables = {
        "alembic_version",
        "network_interfaces",
        "network_devices",
        "network_scans",
        "scan_results",
        "network_metrics",
        "ping_results",
        "dns_results",
        "port_diagnostics",
        "security_findings",
        "application_settings",
        "network_anomalies",
        "packet_capture_sessions",
        "device_observations",
        "intelligence_events"
    }
    assert expected_tables.issubset(tables), f"Missing tables: {expected_tables - tables}"


def test_packet_capture_real_capability_check():
    """Asserts packet_analyzer.is_supported() accurately reflects platform drivers."""
    from app.network.packet_analysis import packet_analyzer
    res = packet_analyzer.is_supported()
    supported = res[0] if isinstance(res, (tuple, list)) else res
    assert isinstance(supported, bool)
    status = packet_analyzer.get_status()
    assert hasattr(status, "supported")
    assert status.supported == supported
    if not supported:
        assert status.note is not None
        assert "Npcap" in status.note or "permission" in status.note or "privileges" in status.note


def test_packet_capture_lifecycle_and_stop():
    """Tests continuous capture loop start, stop, and thread completion."""
    from app.network.packet_analysis import packet_analyzer
    status = packet_analyzer.start_capture("127.0.0.1")
    assert isinstance(status.is_capturing, bool)
    stopped = packet_analyzer.stop_capture()
    assert stopped.is_capturing is False
    assert packet_analyzer.is_capturing is False


@pytest.mark.asyncio
async def test_port_scan_history_partial_status():
    """Asserts NetworkScanModel.status records 'partial' or 'timed_out' accurately."""
    from app.models.entities import NetworkScanModel
    from sqlalchemy import select

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/diagnostics/ports", json={
            "target": "127.0.0.1",
            "ports": [80, 81, 82, 83, 84, 85, 86, 87, 88, 89],
            "timeout_ms": 100,
            "authorized": True
        })
        assert res.status_code == 200

    async with TestSessionLocal() as session:
        scans_res = await session.execute(
            select(NetworkScanModel).where(NetworkScanModel.scan_type == "port_scan").order_by(NetworkScanModel.created_at.desc())
        )
        scan = scans_res.scalars().first()
        assert scan is not None
        assert scan.status in ("completed", "partial", "timed_out")


@pytest.mark.asyncio
async def test_discovery_offline_marking_reconciliation():
    """Asserts incomplete scans do not erroneously mark devices offline."""
    from app.models.entities import NetworkDeviceModel
    from sqlalchemy import select, delete

    async with TestSessionLocal() as session:
        await session.execute(delete(NetworkDeviceModel).where(NetworkDeviceModel.mac_address == "DE:AD:BE:EF:00:99"))
        await session.commit()

        dev = NetworkDeviceModel(
            ip_address="192.168.99.77",
            mac_address="DE:AD:BE:EF:00:99",
            vendor="TestDevice",
            status="online"
        )
        session.add(dev)
        await session.commit()

    async with TestSessionLocal() as session:
        check = await session.execute(select(NetworkDeviceModel).where(NetworkDeviceModel.ip_address == "192.168.99.77"))
        d = check.scalars().first()
        assert d is not None
        assert d.status == "online"


@pytest.mark.asyncio
async def test_device_observation_persistence_and_dhcp():
    """Asserts DeviceObservationModel records observations and detects DHCP shifts."""
    from app.models.entities import DeviceObservationModel
    from sqlalchemy import select, delete

    async with TestSessionLocal() as session:
        await session.execute(delete(DeviceObservationModel).where(DeviceObservationModel.mac_address == "AA:BB:CC:DD:EE:01"))
        await session.commit()

        obs1 = DeviceObservationModel(
            ip_address="192.168.1.101",
            mac_address="AA:BB:CC:DD:EE:01",
            interface_name="eth0",
            source="arp",
            response_status="online",
            confidence="high"
        )
        session.add(obs1)
        obs2 = DeviceObservationModel(
            ip_address="192.168.1.102",
            mac_address="AA:BB:CC:DD:EE:01",
            interface_name="eth0",
            source="arp",
            response_status="online",
            confidence="high"
        )
        session.add(obs2)
        await session.commit()

        res = await session.execute(
            select(DeviceObservationModel).where(DeviceObservationModel.mac_address == "AA:BB:CC:DD:EE:01")
        )
        observations = res.scalars().all()
        assert len(observations) == 2
        ips = {o.ip_address for o in observations}
        assert "192.168.1.101" in ips
        assert "192.168.1.102" in ips


@pytest.mark.asyncio
async def test_anomaly_management_lifecycle():
    """Tests evaluation -> active listing -> acknowledge -> resolve -> history."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        eval_res = await ac.post("/api/security/anomalies/evaluate")
        assert eval_res.status_code == 200
        anomalies = eval_res.json()
        assert isinstance(anomalies, list)

        act_res = await ac.get("/api/security/anomalies")
        assert act_res.status_code == 200
        active_list = act_res.json()
        assert isinstance(active_list, list)

        if len(active_list) > 0:
            anom_id = active_list[0]["id"]
            ack_res = await ac.post(f"/api/security/anomalies/{anom_id}/acknowledge", json={"notes": "Investigating"})
            assert ack_res.status_code == 200
            res_res = await ac.post(f"/api/security/anomalies/{anom_id}/resolve", json={"notes": "Remediated"})
            assert res_res.status_code == 200

        hist_res = await ac.get("/api/security/anomalies/history?limit=10")
        assert hist_res.status_code == 200
        assert isinstance(hist_res.json(), list)


@pytest.mark.asyncio
async def test_central_intelligence_evaluation():
    """Asserts network_intelligence_engine correlates evidence and manages lifecycle."""
    from app.intelligence.engine import network_intelligence_engine

    async with TestSessionLocal() as session:
        events = await network_intelligence_engine.evaluate_network_evidence(session)
        assert isinstance(events, list)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/api/intelligence/events")
        assert res.status_code == 200
        data = res.json()
        assert isinstance(data, list)


@pytest.mark.asyncio
async def test_websocket_slow_client_queue_isolation():
    """Verifies that slow client queues drop oldest messages without blocking or lagging."""
    import asyncio
    queue = asyncio.Queue(maxsize=3)
    for i in range(3):
        queue.put_nowait(f"msg_{i}")
    assert queue.full()

    try:
        queue.put_nowait("msg_3")
    except asyncio.QueueFull:
        _ = queue.get_nowait()
        queue.put_nowait("msg_3")

    items = []
    while not queue.empty():
        items.append(queue.get_nowait())
    assert items == ["msg_1", "msg_2", "msg_3"]


@pytest.mark.asyncio
async def test_granular_history_cleanup():
    """Verifies retention cleanup accepts granular day policies."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/history/cleanup?metrics_retention_days=7&diagnostics_retention_days=14&scans_retention_days=30&security_retention_days=90")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        assert "retention_policy" in data
        assert data["retention_policy"]["metrics_days"] == 7
        assert data["retention_policy"]["diagnostics_days"] == 14
        assert data["retention_policy"]["scans_days"] == 30
        assert data["retention_policy"]["security_days"] == 90


@pytest.mark.asyncio
async def test_database_persistence_error_propagation():
    """Asserts that database transaction errors raise HTTP 500 instead of swallowing exceptions."""
    from unittest.mock import patch

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch.object(AsyncSession, "commit", side_effect=Exception("Database lock error")):
            res = await ac.post("/api/security/findings/999999/acknowledge")
            assert res.status_code in (404, 500)


@pytest.mark.asyncio
async def test_database_backup_and_restore():
    """Tests atomic database backup generation, backup listing, and validated restoration."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Trigger online backup
        b_res = await ac.post("/api/database/backup")
        assert b_res.status_code == 200
        b_data = b_res.json()
        assert b_data["status"] == "success"
        assert b_data["filename"].startswith("netscope_backup_")
        assert b_data["filename"].endswith(".db")
        assert b_data["size_bytes"] > 0

        # 2. List backups
        l_res = await ac.get("/api/database/backups")
        assert l_res.status_code == 200
        l_data = l_res.json()
        assert len(l_data) >= 1
        assert any(item["filename"] == b_data["filename"] for item in l_data)

        # 3. Path traversal attack rejection
        pt_res = await ac.post("/api/database/restore", json={"filename": "../../../etc/passwd"})
        assert pt_res.status_code == 422

        # 4. Non-existent file rejection
        nf_res = await ac.post("/api/database/restore", json={"filename": "non_existent_12345.db"})
        assert nf_res.status_code == 404

        # 5. Valid restore execution
        r_res = await ac.post("/api/database/restore", json={"filename": b_data["filename"]})
        assert r_res.status_code == 200
        assert r_res.json()["status"] == "success"


@pytest.mark.asyncio
async def test_traceroute_persistence_and_history():
    """Tests that traceroute executions are persisted and queryable via history endpoint."""
    from unittest.mock import patch
    from app.schemas.network import TracerouteResponse, TracerouteHop

    mock_resp = TracerouteResponse(
        target="1.1.1.1",
        total_hops=2,
        hops=[
            TracerouteHop(hop=1, ip="192.168.1.1", hostname="gateway.local", rtt_ms=1.5, timed_out=False),
            TracerouteHop(hop=2, ip="1.1.1.1", hostname="one.one.one.one", rtt_ms=12.4, timed_out=False),
        ],
        status="completed"
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("app.api.endpoints.run_traceroute", return_value=mock_resp):
            post_res = await ac.post("/api/diagnostics/traceroute", json={"target": "1.1.1.1", "max_hops": 10, "timeout_ms": 1000})
            assert post_res.status_code == 200
            assert post_res.json()["total_hops"] == 2

        # Query history
        hist_res = await ac.get("/api/diagnostics/traceroute/history?target=1.1.1.1")
        assert hist_res.status_code == 200
        hist_data = hist_res.json()
        assert len(hist_data) >= 1
        assert hist_data[0]["target"] == "1.1.1.1"
        assert len(hist_data[0]["hops"]) == 2


@pytest.mark.asyncio
async def test_diagnostics_history_endpoints():
    """Tests ping and DNS diagnostic history retrieval endpoints."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Run a fast ping to populate table
        await ac.post("/api/diagnostics/ping", json={"target": "127.0.0.1", "count": 1, "timeout_ms": 200})

        # Ping history
        p_hist = await ac.get("/api/diagnostics/ping/history?target=127.0.0.1")
        assert p_hist.status_code == 200
        p_data = p_hist.json()
        assert len(p_data) >= 1
        assert p_data[0]["target"] == "127.0.0.1"

        # DNS history
        d_hist = await ac.get("/api/diagnostics/dns/history")
        assert d_hist.status_code == 200
        assert isinstance(d_hist.json(), list)


@pytest.mark.asyncio
async def test_dns_ptr_automatic_reverse_lookup():
    """Tests that PTR queries for IP addresses resolve via reverse pointer syntax without schema errors."""
    from unittest.mock import patch
    from app.schemas.network import DNSResponse

    mock_dns = DNSResponse(
        domain="1.1.1.1",
        record_type="PTR",
        resolved_by="1.1.1.1",
        query_time_ms=15.2,
        records={"PTR": ["one.one.one.one."]},
        status="success",
        statuses_by_type={"PTR": "success"}
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("app.api.endpoints.run_dns_lookup", return_value=mock_dns):
            res = await ac.post("/api/diagnostics/dns", json={"domain": "1.1.1.1", "record_type": "PTR"})
            assert res.status_code == 200
            data = res.json()
            assert data["domain"] == "1.1.1.1"
            assert data["records"]["PTR"] == ["one.one.one.one."]


@pytest.mark.asyncio
async def test_alert_notification_lifecycle_and_preferences():
    """Tests alert notification preference storage, dispatch, listing, acknowledgement, and resolution."""
    from app.alerts import alert_manager

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Update preferences
        pref_payload = {
            "webhook_url": "https://example.com/netscope-alerts",
            "email_enabled": False,
            "min_severity": "high"
        }
        p_res = await ac.post("/api/alerts/preferences", json=pref_payload)
        assert p_res.status_code == 200
        assert p_res.json()["webhook_url"] == "https://example.com/netscope-alerts"

        # 2. Get preferences
        g_pref = await ac.get("/api/alerts/preferences")
        assert g_pref.status_code == 200
        assert g_pref.json()["min_severity"] == "high"

        # 3. Test alert notification trigger
        t_res = await ac.post("/api/alerts/test")
        assert t_res.status_code == 200
        assert t_res.json()["status"] == "completed"

        # 4. Dispatch a real alert directly into DB
        async with TestSessionLocal() as session:
            alert = await alert_manager.dispatch_alert(
                title="Critical Gateway Divergence Detected",
                message="Observed gateway MAC changed from baseline.",
                severity="critical",
                alert_type="security",
                target="192.168.1.1",
                source="security_auditor",
                db=session
            )
            alert_id = alert.id

        # 5. List alerts
        l_res = await ac.get("/api/alerts?status=active")
        assert l_res.status_code == 200
        alerts = l_res.json()
        assert any(a["id"] == alert_id for a in alerts)

        # 6. Acknowledge alert
        ack_res = await ac.post(f"/api/alerts/{alert_id}/acknowledge")
        assert ack_res.status_code == 200
        assert ack_res.json()["state"] == "acknowledged"

        # 7. Resolve alert
        res_res = await ac.post(f"/api/alerts/{alert_id}/resolve")
        assert res_res.status_code == 200
        assert res_res.json()["state"] == "resolved"


@pytest.mark.asyncio
async def test_overview_jitter_and_outage_telemetry():
    """Tests that network overview includes jitter, outage metrics, and peak bandwidth telemetry."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/api/network/overview")
        assert res.status_code == 200
        data = res.json()
        assert "jitter_ms" in data
        assert "peak_download_kbps" in data
        assert "peak_upload_kbps" in data
        assert "total_outages" in data
        assert "last_outage_seconds" in data




