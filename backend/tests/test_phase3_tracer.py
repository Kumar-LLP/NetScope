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
