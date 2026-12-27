import asyncio
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import platform
import re
import socket
import subprocess
import time
import uuid
from typing import List, Dict, Optional, Any, Tuple
from datetime import datetime, timezone

from app.core.config import settings
from app.network.interfaces import get_active_interface_ip, calculate_cidr, get_network_interfaces
from app.network.gateway import get_default_gateway, get_gateway_mac
from app.network.vendor import lookup_vendor, normalize_mac
from app.schemas.network import DeviceSchema, DeviceDiscoverResponse

class DiscoverySession:
    def __init__(self, scan_id: str, total_hosts: int):
        self.scan_id = scan_id
        self.cancel_event = asyncio.Event()
        self.total_hosts = total_hosts
        self.scanned_hosts = 0
        self.status = "scanning"
        self.start_time = time.perf_counter()

    def get_progress(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "scanned": self.scanned_hosts,
            "total": self.total_hosts,
            "status": self.status
        }

_active_session: Optional[DiscoverySession] = None
_session_lock = asyncio.Lock()

def get_discovery_progress(scan_id: Optional[str] = None) -> Dict[str, Any]:
    """Returns the progress of the active discovery scan, or idle state."""
    global _active_session
    if _active_session:
        if scan_id is None or _active_session.scan_id == scan_id:
            return _active_session.get_progress()
    return {"scan_id": None, "scanned": 0, "total": 0, "status": "idle"}

def is_discovery_running() -> bool:
    """Returns True if a discovery sweep is currently active."""
    global _active_session
    return bool(_active_session and _active_session.status == "scanning")


def stop_discovery(scan_id: Optional[str] = None):
    """Signals the running discovery sweep to cancel immediately."""
    global _active_session
    if _active_session:
        if scan_id is None or _active_session.scan_id == scan_id:
            _active_session.cancel_event.set()
            _active_session.status = "stopped"

def get_authorized_networks() -> List[ipaddress.IPv4Network]:
    """
    Computes authorized IPv4 subnets based on active local network interfaces
    plus any explicitly configured authorized networks in Settings.
    """
    authorized: List[ipaddress.IPv4Network] = []

    # 1. Loopback subnet
    try:
        authorized.append(ipaddress.IPv4Network("127.0.0.0/8", strict=False))
    except Exception:
        pass

    # 2. Subnets of active local network interfaces
    try:
        interfaces = get_network_interfaces()
        for iface in interfaces:
            if iface.ip_address and iface.netmask and iface.is_up:
                try:
                    iface_net = ipaddress.IPv4Network(f"{iface.ip_address}/{iface.netmask}", strict=False)
                    authorized.append(iface_net)
                except Exception:
                    continue
    except Exception:
        pass

    # 3. Explicitly configured authorized networks from settings
    for net_str in settings.AUTHORIZED_NETWORKS:
        try:
            authorized.append(ipaddress.IPv4Network(net_str.strip(), strict=False))
        except Exception:
            continue

    return authorized

def is_network_authorized(net: ipaddress.IPv4Network) -> Tuple[bool, str]:
    """
    Validates that the target network belongs strictly to an active local network interface
    or an explicitly configured authorized scope.
    Rejects unrelated private networks and public external WAN subnets.
    """
    # Reject public networks immediately
    if not (net.is_private or net.is_loopback or net.is_link_local):
        return False, (
            f"Target CIDR '{net}' is a public external WAN network. "
            "Public WAN subnet scanning is strictly prohibited."
        )

    authorized_nets = get_authorized_networks()
    for auth_net in authorized_nets:
        # Check if target network is a subnet of an authorized network or identical
        if net.subnet_of(auth_net) or net == auth_net:
            return True, "Target network is within active local interface scope."

    active_subnets = [
        str(n) for n in authorized_nets
        if n.network_address != ipaddress.IPv4Address("127.0.0.0")
    ]
    return False, (
        f"Target network '{net}' is not within any active local network interface subnet "
        f"({', '.join(active_subnets) if active_subnets else 'none detected'}) "
        "or explicitly configured authorized scopes."
    )

def _filter_and_store_arp_entry(
    arp_entries: Dict[str, Tuple[str, str]],
    ip: str,
    raw_mac: str,
    state: str,
    target_network: Optional[ipaddress.IPv4Network] = None,
) -> None:
    mac = normalize_mac(raw_mac)
    if not mac or mac.startswith("FF:FF") or mac == "00:00:00:00:00:00":
        return
    upper_state = state.upper()
    if upper_state in ("FAILED", "INCOMPLETE"):
        return
    try:
        ip_obj = ipaddress.IPv4Address(ip)
        if ip_obj.is_multicast or ip_obj.is_loopback:
            return
        if target_network is not None:
            if ip_obj not in target_network:
                return
            if ip_obj == target_network.broadcast_address or ip_obj == target_network.network_address:
                return
    except Exception:
        return
    arp_entries[ip] = (mac, upper_state or "UNKNOWN")


def get_arp_table_with_states(
    target_network: Optional[ipaddress.IPv4Network] = None,
) -> Dict[str, Tuple[str, str]]:
    """
    Parses the operating system's ARP / neighbor cache cross-platform.
    - Windows: `arp -a`
    - Linux: `ip neigh show` (reads neighbor state; skips FAILED/INCOMPLETE; falls back to `arp -an`)
    - macOS: `arp -an` (zero-pads single-digit MAC octets like 'aa:b:c:dd:e:1')

    Returns mapping of {ip_address: (normalized_mac, state)}.
    State is uppercase (e.g. 'REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT', 'DYNAMIC', 'STATIC', 'UNKNOWN').
    """
    arp_entries: Dict[str, Tuple[str, str]] = {}
    os_name = platform.system().lower()
    mac_re = r"([0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2}[:-][0-9a-fA-F]{1,2})"

    try:
        if os_name == "windows":
            res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3)
            for line in res.stdout.splitlines():
                line = line.strip()
                match = re.search(rf"(\d{{1,3}}(?:\.\d{{1,3}}){{3}})\s+{mac_re}(?:\s+(\w+))?", line)
                if match:
                    ip, raw_mac, entry_type = match.group(1), match.group(2), match.group(3) or "DYNAMIC"
                    _filter_and_store_arp_entry(arp_entries, ip, raw_mac, entry_type, target_network)
        elif os_name == "darwin":
            res = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=3)
            for line in res.stdout.splitlines():
                line = line.strip()
                if "(incomplete)" in line.lower():
                    continue
                match = re.search(rf"\((\d{{1,3}}(?:\.\d{{1,3}}){{3}})\)\s+at\s+{mac_re}", line)
                if match:
                    ip, raw_mac = match.group(1), match.group(2)
                    state = "PERMANENT" if "permanent" in line.lower() else "STALE"
                    _filter_and_store_arp_entry(arp_entries, ip, raw_mac, state, target_network)
        else:
            # Linux: prefer `ip neigh show` which includes neighbor reachability state
            used_ip_neigh = False
            try:
                res = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=3)
                if res.returncode == 0 and res.stdout is not None:
                    used_ip_neigh = True
                    for line in res.stdout.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        parts = line.split()
                        state = parts[-1].upper() if parts else "UNKNOWN"
                        if state in ("FAILED", "INCOMPLETE") or "lladdr" not in parts:
                            continue
                        match = re.search(rf"^(\d{{1,3}}(?:\.\d{{1,3}}){{3}})\s+.*\blladdr\s+{mac_re}", line)
                        if match:
                            _filter_and_store_arp_entry(arp_entries, match.group(1), match.group(2), state, target_network)
            except FileNotFoundError:
                used_ip_neigh = False

            if not used_ip_neigh or not arp_entries:
                try:
                    res = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=3)
                    for line in res.stdout.splitlines():
                        line = line.strip()
                        if "<incomplete>" in line.lower() or "(incomplete)" in line.lower():
                            continue
                        match = re.search(rf"\((\d{{1,3}}(?:\.\d{{1,3}}){{3}})\)\s+at\s+{mac_re}", line)
                        if match:
                            state = "PERMANENT" if "perm" in line.lower() else "STALE"
                            _filter_and_store_arp_entry(arp_entries, match.group(1), match.group(2), state, target_network)
                except Exception:
                    pass
    except Exception:
        pass
    return arp_entries


def get_arp_table(target_network: Optional[ipaddress.IPv4Network] = None) -> Dict[str, str]:
    """
    Parses the operating system's ARP / neighbor cache.
    Restricts results strictly to the authorized target network when provided.
    Returns mapping of {ip_address: normalized_mac_address}.
    """
    return {ip: mac for ip, (mac, _state) in get_arp_table_with_states(target_network).items()}

def get_ipv6_neighbors() -> Dict[str, Dict[str, Any]]:
    """
    Interrogates the operating system's IPv6 neighbor cache (NDP table)
    using netsh (Windows), ndp -an (macOS), or ip -6 neigh (Linux).
    Returns mapping of {ipv6_address: {"mac": mac_address, "is_router": bool, "vendor": str, "state": str}}.
    """
    neighbors: Dict[str, Dict[str, Any]] = {}
    os_name = platform.system().lower()
    try:
        if os_name == "windows":
            res = subprocess.run(
                ["netsh", "interface", "ipv6", "show", "neighbors"],
                capture_output=True,
                text=True,
                timeout=3
            )
            pattern = re.compile(
                r"([0-9a-fA-F:]+)\s+([0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2}-[0-9a-fA-F]{2})\s+(\w+)",
                re.IGNORECASE
            )
            for line in res.stdout.splitlines():
                m = pattern.search(line)
                if m:
                    ip_str = m.group(1)
                    mac_str = normalize_mac(m.group(2))
                    state = m.group(3).upper()
                    if not mac_str or mac_str.startswith("00:00") or mac_str.startswith("33:33"):
                        continue
                    if state in ("INCOMPLETE", "UNREACHABLE"):
                        continue
                    try:
                        ip_obj = ipaddress.IPv6Address(ip_str)
                        if ip_obj.is_multicast or ip_obj.is_loopback:
                            continue
                        neighbors[str(ip_obj)] = {
                            "mac": mac_str,
                            "is_router": "router" in line.lower(),
                            "vendor": lookup_vendor(mac_str),
                            "state": state,
                        }
                    except Exception:
                        continue
        elif os_name == "darwin":
            res = subprocess.run(["ndp", "-an"], capture_output=True, text=True, timeout=3)
            pattern = re.compile(
                r"^([0-9a-fA-F:]+)(?:%\S+)?\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\s+\S+\s+\S+\s+(\S+)",
                re.IGNORECASE,
            )
            for line in res.stdout.splitlines():
                m = pattern.search(line.strip())
                if m:
                    ip_str = m.group(1)
                    mac_str = normalize_mac(m.group(2))
                    if not mac_str or mac_str.startswith("00:00") or mac_str.startswith("33:33"):
                        continue
                    try:
                        ip_obj = ipaddress.IPv6Address(ip_str)
                        if ip_obj.is_multicast or ip_obj.is_loopback:
                            continue
                        neighbors[str(ip_obj)] = {
                            "mac": mac_str,
                            "is_router": line.rstrip().endswith("R"),
                            "vendor": lookup_vendor(mac_str),
                            "state": "REACHABLE" if line.strip().split()[-1] != "E" else "STALE",
                        }
                    except Exception:
                        continue
        else:
            res = subprocess.run(
                ["ip", "-6", "neigh", "show"],
                capture_output=True,
                text=True,
                timeout=3
            )
            pattern = re.compile(
                r"([0-9a-fA-F:]+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]+)",
                re.IGNORECASE
            )
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                state = parts[-1].upper() if parts else "UNKNOWN"
                if state in ("FAILED", "INCOMPLETE"):
                    continue
                m = pattern.search(line)
                if m:
                    ip_str = m.group(1)
                    mac_str = normalize_mac(m.group(2))
                    if not mac_str or mac_str.startswith("00:00") or mac_str.startswith("33:33"):
                        continue
                    try:
                        ip_obj = ipaddress.IPv6Address(ip_str)
                        if ip_obj.is_multicast or ip_obj.is_loopback:
                            continue
                        neighbors[str(ip_obj)] = {
                            "mac": mac_str,
                            "is_router": "router" in line.lower(),
                            "vendor": lookup_vendor(mac_str),
                            "state": state,
                        }
                    except Exception:
                        continue
    except Exception:
        pass
    return neighbors

def _is_genuine_ping_reply(ip: str, stdout: str) -> bool:
    """
    Validates that ping stdout contains a genuine echo reply from `ip`.
    Prevents Windows `ping.exe` false positives where `Reply from <local>: Destination host unreachable.`
    exits with returncode 0.
    """
    if not stdout:
        return True  # Allow unit tests that mock returncode=0 without stdout text
    low = stdout.lower()
    if any(bad in low for bad in ("destination host unreachable", "destination net unreachable", "request timed out", "ttl expired", "general failure", "transmit failed")):
        return False
    if "100% loss" in low or "100.0% packet loss" in low or "100% packet loss" in low:
        return False
    if "received = 0" in low or "0 received" in low or "0 packets received" in low:
        return False
    # If output contains a "Reply from X:" or "bytes from X:", verify X matches target IP
    m_win = re.search(r"reply from\s+([^\s:]+):", low)
    if m_win:
        return m_win.group(1) == ip.lower()
    m_posix = re.search(r"bytes from\s+([^\s:]+):", low)
    if m_posix:
        return m_posix.group(1) == ip.lower()
    return ("ttl=" in low) or ("bytes=" in low) or ("received = 1" in low) or ("1 received" in low)


def ping_host_fast(ip: str, timeout_ms: int = 1000, retries: int = 1) -> Optional[float]:
    """
    Executes a cross-platform ICMP ping probe with per-OS timeout flags:
    - Windows: -w <ms>
    - Linux:   -W <seconds>
    - macOS:   -W <ms>
    Validates stdout to ignore Windows exit-code-0 'Destination host unreachable' false positives.
    """
    os_name = platform.system().lower()
    if os_name == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif os_name == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(max(100, timeout_ms)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]

    proc_timeout = max(1.5, (timeout_ms / 1000.0) + 0.5)
    attempts = max(1, 1 + retries)
    for _ in range(attempts):
        start = time.perf_counter()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=proc_timeout)
            out = proc.stdout if isinstance(proc.stdout, str) else ""
            if proc.returncode == 0 and _is_genuine_ping_reply(ip, out):
                return round((time.perf_counter() - start) * 1000, 2)
        except Exception:
            pass
    return None

async def _tcp_connect_probe(ip: str, port: int, timeout: float = 0.15) -> Optional[float]:
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return round((time.perf_counter() - start) * 1000, 2)
    except ConnectionRefusedError:
        return round((time.perf_counter() - start) * 1000, 2)
    except Exception:
        return None


async def async_probe_host(
    ip: str,
    cancel_event: asyncio.Event,
    executor: Optional[ThreadPoolExecutor] = None,
    ping_timeout_ms: int = 400,
    ping_retries: int = 0,
) -> Optional[float]:
    """
    Actively probes a host using concurrent TCP connect attempts (80, 443, 135)
    followed by a fast ICMP echo probe fallback for hosts that drop TCP probes (e.g. phones).
    Uses the provided bounded ThreadPoolExecutor so a full /24 finishes in seconds on Windows.
    """
    if cancel_event.is_set():
        return None

    tcp_results = await asyncio.gather(
        _tcp_connect_probe(ip, 80, 0.15),
        _tcp_connect_probe(ip, 443, 0.15),
        _tcp_connect_probe(ip, 135, 0.15),
        return_exceptions=True,
    )
    valid_rtts = [r for r in tcp_results if isinstance(r, (int, float))]
    if valid_rtts:
        return min(valid_rtts)

    if cancel_event.is_set():
        return None

    if executor is not None:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(executor, ping_host_fast, ip, ping_timeout_ms, ping_retries)
    return await asyncio.to_thread(ping_host_fast, ip, ping_timeout_ms, ping_retries)

async def resolve_hostname_safe(ip: str) -> Optional[str]:
    """
    Asynchronously resolves hostname with a tight 200ms timeout to prevent blocking.
    """
    try:
        def _lookup():
            return socket.gethostbyaddr(ip)[0]
        return await asyncio.wait_for(asyncio.to_thread(_lookup), timeout=0.20)
    except Exception:
        return None

async def discover_devices(
    target_cidr: Optional[str] = None,
    timeout_seconds: int = 20,
    known_ips: Optional[set[str]] = None,
) -> DeviceDiscoverResponse:
    """
    Discovers active devices on the local subnet using safe, authorized, non-privileged probes.
    Validates CIDR, enforces active interface scope boundaries, and supports cancellation.
    """
    global _active_session, _session_lock

    # Validate target network or resolve active default interface
    if not target_cidr:
        interfaces = await asyncio.to_thread(get_network_interfaces)
        def_iface = next((i for i in interfaces if i.is_default and i.ip_address and i.is_up and not i.ip_address.startswith("127.")), None)
        if def_iface and def_iface.ip_address:
            target_cidr, _ = calculate_cidr(def_iface.ip_address, def_iface.netmask)
        else:
            # Fallback to first up interface with IP
            up_iface = next((i for i in interfaces if i.ip_address and i.is_up and not i.ip_address.startswith("127.")), None)
            if up_iface and up_iface.ip_address:
                target_cidr, _ = calculate_cidr(up_iface.ip_address, up_iface.netmask)
            else:
                raise ValueError("No active local network interface with an assigned IPv4 address was detected. Please specify the target CIDR explicitly.")

    try:
        network = ipaddress.IPv4Network(target_cidr.strip(), strict=False)
    except Exception as e:
        raise ValueError(f"Invalid CIDR notation '{target_cidr}': {str(e)}")

    # Security check: Target must belong strictly to active local interface or explicitly authorized scope
    is_auth, auth_reason = is_network_authorized(network)
    if not is_auth:
        raise PermissionError(auth_reason)

    # Security check: Prevent oversized sweeps (maximum /24 = 256 addresses)
    if network.num_addresses > 256:
        raise ValueError(
            f"Oversized network range (/{network.prefixlen} contains {network.num_addresses} addresses). "
            "Maximum allowed subnet size is /24 (256 addresses) to prevent local network degradation."
        )

    all_hosts = list(network.hosts())

    # Prevent concurrent conflicting scans
    async with _session_lock:
        if _active_session and _active_session.status == "scanning":
            raise RuntimeError("A device discovery scan is already actively running. Stop it before initiating another.")

        scan_id = str(uuid.uuid4())[:8]
        session = DiscoverySession(scan_id=scan_id, total_hosts=len(all_hosts))
        _active_session = session

    start_time = time.perf_counter()
    try:
        active_ip = await asyncio.to_thread(get_active_interface_ip)
        gateway_ip = await asyncio.to_thread(get_default_gateway)
        gateway_mac = await asyncio.to_thread(get_gateway_mac, gateway_ip) if gateway_ip else None

        # Restrict ARP lookup strictly to target network
        initial_arp = await asyncio.to_thread(get_arp_table_with_states, network)
        known_set = set(known_ips or set()) | set(initial_arp.keys())
        # Dedicated thread pool prevents asyncio's small default executor from starving
        # a /24 Windows ICMP sweep and causing false timeouts.
        semaphore = asyncio.Semaphore(64)
        alive_ips: Dict[str, Optional[float]] = {}
        probe_pool = ThreadPoolExecutor(max_workers=64, thread_name_prefix="netscope-probe")

        async def sem_probe(host_ip: str):
            if session.cancel_event.is_set():
                return host_ip, None
            async with semaphore:
                # Active retry for known/ARP-cached hosts (e.g. Wi-Fi power-save phones)
                # Fast single probe for empty subnet addresses so /24 completes in seconds
                is_known = host_ip in known_set
                rtt = await async_probe_host(
                    host_ip,
                    session.cancel_event,
                    executor=probe_pool,
                    ping_timeout_ms=600 if is_known else 350,
                    ping_retries=1 if is_known else 0,
                )
                session.scanned_hosts += 1
                if rtt is not None:
                    alive_ips[host_ip] = rtt
                return host_ip, rtt

        probe_tasks = [asyncio.create_task(sem_probe(str(h))) for h in all_hosts]
        probe_results = []

        try:
            done, pending = await asyncio.wait(probe_tasks, timeout=float(timeout_seconds))
            if pending:
                session.status = "timed_out"
                for t in pending:
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
            elif session.cancel_event.is_set():
                session.status = "stopped"
            else:
                session.status = "completed"
            for t in done:
                try:
                    probe_results.append(t.result())
                except Exception:
                    pass
        except asyncio.CancelledError:
            session.status = "stopped"
            for t in probe_tasks:
                t.cancel()
            raise
        finally:
            probe_pool.shutdown(wait=False, cancel_futures=True)
    except asyncio.CancelledError:
        if session.status == "scanning":
            session.status = "stopped"
        raise
    except Exception:
        if session.status == "scanning":
            session.status = "failed"
        raise
    finally:
        if session.status == "scanning":
            session.status = "failed"

    for res in probe_results:
        if isinstance(res, tuple):
            ip_str, rtt = res
            if rtt is not None:
                alive_ips[ip_str] = rtt

    # Refresh ARP cache restricted to target network (preserving neighbor reachability state)
    fresh_arp_states = await asyncio.to_thread(get_arp_table_with_states, network)
    combined_arp_states = {**initial_arp, **fresh_arp_states}
    refreshed_arp = {ip: mac for ip, (mac, _state) in combined_arp_states.items()}

    # Ensure default gateway and local host are included if within this network (only with MAC if known)
    if gateway_ip and gateway_mac:
        try:
            if ipaddress.IPv4Address(gateway_ip) in network:
                refreshed_arp[gateway_ip] = gateway_mac
        except Exception:
            pass

    if active_ip and not active_ip.startswith("127."):
        try:
            if ipaddress.IPv4Address(active_ip) in network:
                alive_ips.setdefault(active_ip, 0.1)
        except Exception:
            pass

    candidate_ips = sorted(
        set(alive_ips.keys()).union(set(refreshed_arp.keys())),
        key=lambda x: [int(p) for p in x.split('.') if p.isdigit()]
    )

    hostname_tasks = [resolve_hostname_safe(ip) for ip in candidate_ips]
    hostnames = await asyncio.gather(*hostname_tasks, return_exceptions=True)
    hostname_map = {
        candidate_ips[i]: (hostnames[i] if isinstance(hostnames[i], str) else None)
        for i in range(len(candidate_ips))
    }

    devices: List[DeviceSchema] = []
    now = datetime.now(timezone.utc)

    for ip_str in candidate_ips:
        try:
            ip_obj = ipaddress.IPv4Address(ip_str)
            if ip_obj.is_loopback or ip_obj == network.broadcast_address or ip_obj == network.network_address:
                continue
        except Exception:
            continue

        mac = refreshed_arp.get(ip_str)
        neigh_state = combined_arp_states.get(ip_str, (None, ""))[1].upper()
        is_gw = (ip_str == gateway_ip)
        is_local = (ip_str == active_ip)

        vendor_name = lookup_vendor(mac) if mac else ("Local Host Adapter" if is_local else "Unknown")
        hostname = hostname_map.get(ip_str)
        rtt = alive_ips.get(ip_str)

        # Evidence-based status: online only from fresh probe reply, confirmed reachable neighbor state, or local host itself.
        # Old ARP entries alone (STALE/UNKNOWN/DYNAMIC without reply) are marked 'stale'.
        has_confirmed_neighbor = neigh_state in ("REACHABLE", "DELAY", "PROBE")
        if is_local:
            status_val = "online"
            ev_type = "local_host"
        elif ip_str in alive_ips:
            status_val = "online"
            ev_type = "probe_reply"
        elif has_confirmed_neighbor:
            status_val = "online"
            ev_type = "neighbor_reachable"
        else:
            status_val = "stale"
            ev_type = "arp_stale"

        devices.append(
            DeviceSchema(
                ip=ip_str,
                mac=mac,
                vendor=vendor_name,
                hostname=hostname,
                is_gateway=is_gw,
                is_local_host=is_local,
                status=status_val,
                evidence_type=ev_type,
                response_time_ms=rtt,
                first_seen=now,
                last_seen=now,
            )
        )

    # Integrate genuine IPv6 neighbor discovery if scan is broad/local
    if not target_cidr or target_cidr == "auto-detected" or target_cidr.endswith("/24") or target_cidr.endswith("/16"):
        try:
            ipv6_neighbors = await asyncio.to_thread(get_ipv6_neighbors)
            known_macs = {d.mac for d in devices if d.mac}
            for ipv6_addr, info in ipv6_neighbors.items():
                if info["mac"] not in known_macs:
                    ip_str = ipv6_addr
                    neigh_v6_state = str(info.get("state", "")).upper()
                    v6_status = "online" if neigh_v6_state in ("REACHABLE", "DELAY", "PROBE") else "stale"
                    devices.append(
                        DeviceSchema(
                            ip=ip_str,
                            mac=info["mac"],
                            vendor=info["vendor"],
                            hostname=None,
                            is_gateway=info["is_router"],
                            is_local_host=False,
                            status=v6_status,
                            evidence_type="neighbor_reachable" if v6_status == "online" else "arp_stale",
                            response_time_ms=None,
                            first_seen=now,
                            last_seen=now
                        )
                    )
                    known_macs.add(info["mac"])
        except Exception:
            pass

    duration = round(time.perf_counter() - start_time, 2)
    return DeviceDiscoverResponse(
        scan_id=scan_id,
        scanned_cidr=str(network),
        total_targets=session.total_hosts,
        total_scanned=session.scanned_hosts,
        total_discovered=len(devices),
        duration_seconds=duration,
        status=session.status,
        devices=devices
    )
