import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import AsyncClient, ASGITransport

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.main import app


WINDOWS_TRACERT_SAMPLE = """
Tracing route to 1.1.1.1 over a maximum of 15 hops

  1     1 ms    <1 ms     1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3    12 ms    11 ms    13 ms  10.20.30.1
  4    18 ms    17 ms    19 ms  1.1.1.1

Trace complete.
"""

LINUX_TRACEROUTE_SAMPLE = """
traceroute to 1.1.1.1 (1.1.1.1), 15 hops max, 60 byte packets
 1  192.168.1.1  1.124 ms  1.098 ms  1.055 ms
 2  * * *
 3  gateway.isp.net (100.64.0.1)  9.412 ms  9.105 ms  8.998 ms
 4  1.1.1.1  14.231 ms  14.110 ms  14.088 ms
"""

MACOS_TRACEROUTE_SAMPLE = """
traceroute to one.one.one.one (1.1.1.1), 15 hops max, 52 byte packets
 1  192.168.1.1  2.345 ms  1.912 ms  1.877 ms
 2  *  *  *
 3  1.1.1.1  15.678 ms * 16.012 ms
"""

IPV6_TRACERT_SAMPLE = """
Tracing route to 2606:4700:4700::1111 over a maximum of 15 hops

  1     2 ms     1 ms     1 ms  fe80::1
  2     *        *        *     Request timed out.
  3    16 ms    15 ms    17 ms  2606:4700:4700::1111

Trace complete.
"""


def test_parse_traceroute_windows():
    from app.network.diagnostics import parse_traceroute_output

    hops = parse_traceroute_output(WINDOWS_TRACERT_SAMPLE)
    assert len(hops) == 4
    assert hops[0].hop == 1 and hops[0].ip == "192.168.1.1" and hops[0].rtt_ms == 1.0 and not hops[0].timed_out
    assert hops[1].hop == 2 and hops[1].timed_out is True and hops[1].ip is None
    assert hops[2].hop == 3 and hops[2].ip == "10.20.30.1" and hops[2].rtt_ms == 12.0
    assert hops[3].hop == 4 and hops[3].ip == "1.1.1.1" and hops[3].rtt_ms == 18.0


def test_parse_traceroute_linux_with_hostname_and_timeouts():
    from app.network.diagnostics import parse_traceroute_output

    hops = parse_traceroute_output(LINUX_TRACEROUTE_SAMPLE)
    assert len(hops) == 4
    assert hops[0].ip == "192.168.1.1" and hops[0].rtt_ms == pytest.approx(1.124)
    assert hops[1].hop == 2 and hops[1].timed_out is True
    assert hops[2].ip == "100.64.0.1" and hops[2].hostname == "gateway.isp.net"
    assert hops[3].ip == "1.1.1.1" and hops[3].rtt_ms == pytest.approx(14.231)


def test_parse_traceroute_macos_spaced_stars():
    from app.network.diagnostics import parse_traceroute_output

    hops = parse_traceroute_output(MACOS_TRACEROUTE_SAMPLE)
    assert len(hops) == 3
    assert hops[0].ip == "192.168.1.1" and hops[0].rtt_ms == pytest.approx(2.345)
    assert hops[1].hop == 2 and hops[1].timed_out is True
    assert hops[2].ip == "1.1.1.1" and hops[2].timed_out is False and hops[2].rtt_ms == pytest.approx(15.678)


def test_parse_traceroute_ipv6():
    from app.network.diagnostics import parse_traceroute_output

    hops = parse_traceroute_output(IPV6_TRACERT_SAMPLE)
    assert len(hops) == 3
    assert hops[0].ip == "fe80::1" and hops[0].rtt_ms == 2.0
    assert hops[1].timed_out is True
    assert hops[2].ip == "2606:4700:4700::1111" and hops[2].rtt_ms == 16.0


def test_run_ping_macos_uses_milliseconds():
    from app.network.diagnostics import run_ping

    mock_res = MagicMock(
        returncode=0,
        stdout="2 packets transmitted, 2 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 10.1/11.2/12.3/1.1 ms\n",
    )
    with patch("app.network.diagnostics.platform.system", return_value="Darwin"), \
         patch("app.network.diagnostics.subprocess.run", return_value=mock_res) as mock_run:
        res = run_ping("1.1.1.1", count=2, timeout_ms=1000)

    cmd = mock_run.call_args[0][0]
    assert cmd[cmd.index("-W") + 1] == "1000"  # macOS uses ms!
    assert res.packets_received == 2
    assert res.avg_rtt_ms == pytest.approx(11.2)


def test_run_traceroute_rejects_malicious_targets():
    from app.network.diagnostics import run_traceroute

    bad_targets = [
        "",
        "1.1.1.1; whoami",
        "1.1.1.1 && calc",
        "-h",
        "$(id)",
        "1.1.1.1 | cat /etc/passwd",
        "host\nname",
    ]
    for bad in bad_targets:
        with pytest.raises(ValueError):
            run_traceroute(bad)


@pytest.mark.asyncio
async def test_traceroute_endpoint_rejects_malicious_input():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/diagnostics/traceroute", json={"target": "1.1.1.1; rm -rf /"})
    assert res.status_code == 422


def test_packet_direction_classification_and_clear_buffer():
    from app.network.packet_analysis import PacketAnalyzer
    import scapy.all as scapy

    pa = PacketAnalyzer()
    assert pa._classify_direction("192.168.1.50", "1.1.1.1", "192.168.1.50") == "outbound"
    assert pa._classify_direction("1.1.1.1", "192.168.1.50", "192.168.1.50") == "inbound"
    assert pa._classify_direction("192.168.1.50", "192.168.1.1", "192.168.1.50") == "local"
    assert pa._classify_direction("8.8.8.8", "1.1.1.1", "192.168.1.50") == "external"

    # DNS response with answer populates dns_answers and passive hostname cache
    dns_resp = (
        scapy.Ether(src="00:03:93:11:22:33", dst="3c:84:6a:12:34:56")
        / scapy.IP(src="1.1.1.1", dst="192.168.1.50")
        / scapy.UDP(sport=53, dport=54321)
        / scapy.DNS(
            id=42,
            qr=1,
            qd=scapy.DNSQR(qname="example.com."),
            an=scapy.DNSRR(rrname="example.com.", type="A", rdata="93.184.216.34"),
        )
    )
    with patch.object(pa, "_get_local_ip_cached", return_value="192.168.1.50"):
        pa.process_packet(dns_resp, bypass_stop=True)

    status = pa.get_status(include_interfaces=False)
    assert status.stats.total_packets == 1
    pkt = status.recent_packets[0]
    assert pkt.protocol == "DNS"
    assert pkt.direction == "inbound"
    assert pkt.dns_qname == "example.com"
    assert "93.184.216.34" in pkt.dns_answers
    assert pkt.src_vendor is not None and "Apple" in pkt.src_vendor
    assert pkt.dst_vendor is not None and "TP-Link" in pkt.dst_vendor

    # Subsequent packet to resolved IP inherits passive hostname without blocking reverse DNS
    http_pkt = (
        scapy.IP(src="192.168.1.50", dst="93.184.216.34")
        / scapy.TCP(sport=55000, dport=443, flags="S")
    )
    with patch.object(pa, "_get_local_ip_cached", return_value="192.168.1.50"):
        pa.process_packet(http_pkt, bypass_stop=True)

    status2 = pa.get_status(include_interfaces=False)
    assert status2.stats.total_packets == 2
    assert status2.recent_packets[0].dst_hostname == "example.com"
    assert status2.recent_packets[0].direction == "outbound"

    # Malformed / empty raw frame must not raise
    assert pa.process_packet(scapy.Raw(load=b"\xff\xfe"), bypass_stop=True) is True

    # Clear resets counters and ring buffer cleanly
    cleared = pa.clear_capture()
    assert cleared.stats.total_packets == 0
    assert cleared.recent_packets == []
    assert cleared.session_status == "idle"


@pytest.mark.asyncio
async def test_packet_clear_endpoint():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post("/api/packets/clear")
    assert res.status_code == 200
    body = res.json()
    assert body["stats"]["total_packets"] == 0
    assert body["recent_packets"] == []


def test_topology_explicit_router_dns_internet_chain():
    from app.network.topology import generate_topology
    from app.schemas.network import DeviceSchema

    devices = [
        DeviceSchema(ip="192.168.1.25", mac="00:1A:2B:AA:BB:CC", vendor="Phone", status="online"),
        DeviceSchema(ip="192.168.1.30", mac="00:1A:2B:DD:EE:FF", vendor="TV", status="offline"),
    ]
    with patch("app.network.topology.get_active_interface_ip", return_value="192.168.1.50"), \
         patch("app.network.topology.get_default_gateway", return_value="192.168.1.1"), \
         patch("app.network.topology.get_gateway_mac", return_value="AA:BB:CC:DD:EE:01"), \
         patch("app.network.topology.get_dns_servers", return_value=["1.1.1.1", "8.8.8.8"]), \
         patch("app.network.topology.check_internet_connectivity", return_value=(True, 18.0, 0.0)), \
         patch("app.network.topology.measure_tcp_connect_latency", return_value=20.5), \
         patch("app.network.topology.check_gateway_connectivity", return_value=(True, 2.0, 0.0)), \
         patch(
             "app.network.topology.probe_dns_server",
             side_effect=lambda ip, **_: {"ip": ip, "status": "online", "latency_ms": 14.2, "error": None},
         ):
        topo = generate_topology(devices)

    edge_pairs = {(e.source, e.target) for e in topo.edges}
    # Explicit hierarchical upstream path: Host/Devices -> Gateway -> DNS -> Internet
    assert ("node-host", "node-gateway") in edge_pairs
    assert ("node-gateway", "node-dns") in edge_pairs
    assert ("node-dns", "node-internet") in edge_pairs
    assert ("node-gateway", "node-internet") not in edge_pairs

    assert topo.connected_devices_to_router == 3  # 2 LAN devices + This Computer
    assert topo.online_device_count == 3  # gateway + host + 1 online LAN device
    assert topo.offline_device_count == 1
    assert len(topo.dns_probes) == 2
    assert topo.internet_connected is True
    assert topo.internet_latency_ms == 18.0
    assert topo.internet_tcp_latency_ms == 20.5

    dns_node = next(n for n in topo.nodes if n.id == "node-dns")
    assert dns_node.data.latency_ms == 14.2
    assert dns_node.data.health_status == "healthy"
    assert dns_node.data.dns_servers == ["1.1.1.1", "8.8.8.8"]


def test_topology_degraded_and_offline_upstream_states():
    from app.network.topology import generate_topology

    with patch("app.network.topology.get_active_interface_ip", return_value="192.168.1.50"), \
         patch("app.network.topology.get_default_gateway", return_value="192.168.1.1"), \
         patch("app.network.topology.get_gateway_mac", return_value="AA:BB:CC:DD:EE:01"), \
         patch("app.network.topology.get_dns_servers", return_value=["1.1.1.1"]), \
         patch("app.network.topology.check_internet_connectivity", return_value=(False, None, 100.0)), \
         patch("app.network.topology.measure_tcp_connect_latency", return_value=None), \
         patch("app.network.topology.check_gateway_connectivity", return_value=(True, 220.0, 25.0)), \
         patch(
             "app.network.topology.probe_dns_server",
             return_value={"ip": "1.1.1.1", "status": "offline", "latency_ms": None, "error": "timeout"},
         ):
        topo = generate_topology([])

    assert topo.gateway_status == "degraded"
    assert topo.internet_connected is False
    inet_node = next(n for n in topo.nodes if n.id == "node-internet")
    assert inet_node.data.health_status == "offline"
    dns_inet_edge = next(e for e in topo.edges if e.id == "e-dns-internet")
    assert dns_inet_edge.animated is False
    assert dns_inet_edge.style["stroke"] == "#ef4444"
