import asyncio
import ipaddress
import logging
import os
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from app.network.interfaces import get_active_interface_ip, get_network_interfaces
from app.network.vendor import lookup_vendor
from app.schemas.network import (
    ConversationSummary,
    PacketCaptureStatusResponse,
    PacketHeaderRecord,
    PacketStats,
    SupportedCaptureInterface,
)

logger = logging.getLogger("netscope.packet_analysis")

ALLOWED_PROTOCOL_FILTERS: Dict[str, Optional[str]] = {
    "ALL": None,
    "TCP": "tcp",
    "UDP": "udp",
    "ICMP": "icmp",
    "DNS": "port 53",
    "ARP": "arp",
    "HTTP": "tcp port 80 or tcp port 8080 or tcp port 8000",
    "HTTPS": "tcp port 443",
}

ALLOWED_BPF_TOKENS = {
    "tcp", "udp", "icmp", "icmp6", "arp", "ip", "ip6",
    "port", "portrange", "host", "net", "src", "dst",
    "and", "or", "not", "&&", "||", "!",
}

SAFE_BPF_CHAR_RE = re.compile(r"^[a-zA-Z0-9\s.:/_()-]+$")
SAFE_BPF_LITERAL_RE = re.compile(r"^[a-zA-Z0-9.:/-]+$")
SAFE_QNAME_RE = re.compile(r"[^a-zA-Z0-9._-]")
IFACE_CTRL_RE = re.compile(r"[;&|`$\n\r<>]")

ETHERTYPE_NAMES: Dict[int, str] = {
    0x0800: "0x0800 (IPv4)",
    0x0806: "0x0806 (ARP)",
    0x86DD: "0x86DD (IPv6)",
    0x8100: "0x8100 (802.1Q VLAN)",
}

IP_PROTO_NAMES: Dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
}

WELL_KNOWN_TCP_SERVICES: Dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "TLS/HTTPS",
    445: "SMB",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRES",
    8000: "HTTP",
    8080: "HTTP",
}

WELL_KNOWN_UDP_SERVICES: Dict[int, str] = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    161: "SNMP",
    443: "QUIC/HTTPS",
    5353: "MDNS",
    1900: "SSDP",
}

PCAP_MAGIC_HEADERS = (
    b"\xd4\xc3\xb2\xa1",  # pcap little-endian us
    b"\xa1\xb2\xc3\xd4",  # pcap big-endian us
    b"\x4d\x3c\xb2\xa1",  # pcap little-endian ns
    b"\xa1\xb2\x3c\x4d",  # pcap big-endian ns
    b"\x0a\x0d\x0d\x0a",  # pcapng
)


def _sanitize_qname(raw_qname: Any) -> Optional[str]:
    """Sanitizes DNS QNAME or TLS SNI metadata strictly as safe ASCII hostname characters."""
    try:
        text = raw_qname.decode("utf-8", errors="ignore") if isinstance(raw_qname, bytes) else str(raw_qname)
        text = text.rstrip(".").strip()
        text = SAFE_QNAME_RE.sub("", text)
        return text[:120] if text else None
    except Exception:
        return None


def _format_payload_dumps(raw_bytes: bytes, max_bytes: int = 256) -> Tuple[int, Optional[str], Optional[str]]:
    """
    Formats raw application-layer payload bytes into bounded ASCII and classic offset/hex/ASCII dump strings.
    """
    total_len = len(raw_bytes)
    if total_len == 0:
        return 0, None, None

    sliced = raw_bytes[:max_bytes]
    ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in sliced)
    if total_len > max_bytes:
        ascii_str += f"... (+{total_len - max_bytes} bytes)"

    hex_lines: List[str] = []
    for offset in range(0, len(sliced), 16):
        chunk = sliced[offset:offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        hex_lines.append(f"{offset:04x}  {hex_part:<47}  |{asc_part}|")
    if total_len > max_bytes:
        hex_lines.append(f"... ({total_len - max_bytes} more payload bytes omitted)")

    return total_len, ascii_str, "\n".join(hex_lines)


def _extract_tls_sni(raw_bytes: bytes) -> Optional[str]:
    """
    Safely extracts Server Name Indication (SNI) from a TLS ClientHello handshake payload
    without attempting decryption. Returns None if not a valid TLS ClientHello.
    """
    try:
        if len(raw_bytes) < 43 or raw_bytes[0] != 0x16 or raw_bytes[5] != 0x01:
            return None
        # Record header (5B) + Handshake header (4B) + ClientVersion (2B) + Random (32B) = offset 43
        pos = 43
        if pos >= len(raw_bytes):
            return None
        sess_id_len = raw_bytes[pos]
        pos += 1 + sess_id_len
        if pos + 2 > len(raw_bytes):
            return None
        cipher_suites_len = struct.unpack("!H", raw_bytes[pos:pos + 2])[0]
        pos += 2 + cipher_suites_len
        if pos + 1 > len(raw_bytes):
            return None
        comp_methods_len = raw_bytes[pos]
        pos += 1 + comp_methods_len
        if pos + 2 > len(raw_bytes):
            return None
        ext_total_len = struct.unpack("!H", raw_bytes[pos:pos + 2])[0]
        pos += 2
        ext_end = min(len(raw_bytes), pos + ext_total_len)

        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", raw_bytes[pos:pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + ext_len <= ext_end:
                # server_name extension: list_len (2B), name_type (1B == 0), name_len (2B), name
                if ext_len >= 5 and raw_bytes[pos + 2] == 0x00:
                    name_len = struct.unpack("!H", raw_bytes[pos + 3:pos + 5])[0]
                    sni_bytes = raw_bytes[pos + 5:pos + 5 + name_len]
                    return _sanitize_qname(sni_bytes)
            pos += ext_len
    except Exception:
        return None
    return None


def _extract_http_info(raw_bytes: bytes) -> Optional[str]:
    """Extracts sanitized HTTP request/status line and Host header when plaintext HTTP is detected."""
    try:
        if len(raw_bytes) < 8:
            return None
        sample = raw_bytes[:512].decode("ascii", errors="ignore")
        lines = [ln.strip() for ln in sample.splitlines() if ln.strip()]
        if not lines:
            return None
        first = lines[0]
        http_prefixes = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.")
        if not any(first.startswith(p) for p in http_prefixes):
            return None
        host_hdr = next((ln for ln in lines[1:8] if ln.lower().startswith("host:")), None)
        info = f"{first} ({host_hdr})" if host_hdr else first
        return re.sub(r"[\x00-\x1f\x7f]", "", info)[:160]
    except Exception:
        return None


def _increment_top_port(port_map: Dict[int, int], port: Optional[int], max_entries: int = 25) -> None:
    """Tracks port frequency while keeping the dictionary bounded."""
    if port is None or port < 0 or port > 65535:
        return
    port_map[port] = port_map.get(port, 0) + 1
    if len(port_map) > max_entries * 2:
        sorted_ports = sorted(port_map.items(), key=lambda kv: kv[1], reverse=True)[:max_entries]
        port_map.clear()
        port_map.update(sorted_ports)


class PacketAnalyzer:
    """
    Production-grade, privacy-aware Python Network Packet Analyzer powered by Scapy
    with genuine raw socket fallback and offline .pcap file inspection.
    Extracts layered headers (L2 Ethernet/ARP, L3 IPv4/IPv6, L4 TCP/UDP/ICMP, L7 HTTP/DNS/TLS SNI)
    and bounded Hex/ASCII payload views strictly in memory (zero plaintext payload database storage).
    """

    MAX_RECENT_PACKETS = 500
    MAX_RAW_PCAP_PACKETS = 1000
    MAX_CONVERSATIONS = 200
    MAX_RECENT_QNAMES = 25
    WS_MIN_EMIT_INTERVAL_SEC = 0.05  # Rate limit WebSocket pushes to ~20 msg/s max

    def __init__(self) -> None:
        self.is_capturing: bool = False
        self.stop_pending: bool = False
        self.session_status: str = "idle"
        self.capture_backend: str = "none"  # 'scapy', 'raw_socket', 'pcap_file', 'none'
        self.session_id: Optional[str] = None
        self.interface_name: Optional[str] = None
        self.max_packets: Optional[int] = None
        self.protocol_filter: str = "ALL"
        self.bpf_filter: Optional[str] = None
        self.start_time: Optional[float] = None
        self.stats = PacketStats()
        self.last_error: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._recent_packets: Deque[PacketHeaderRecord] = deque(maxlen=self.MAX_RECENT_PACKETS)
        self._raw_packets: Deque[Any] = deque(maxlen=self.MAX_RAW_PCAP_PACKETS)
        self._conversations: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self._db_synced_final: bool = True
        self._packet_seq: int = 0

        # Bounded passive enrichment caches (zero blocking network calls on hot path)
        self._vendor_cache: Dict[str, str] = {}
        self._dns_ip_host_cache: Dict[str, str] = {}
        self._cached_local_ip: Optional[str] = None
        self._cached_local_ip_ts: float = 0.0

        # Rate-limited WebSocket streaming infrastructure
        self._ws_queues: Dict[Any, asyncio.Queue] = {}
        self._ws_tasks: Dict[Any, asyncio.Task] = {}
        self._ws_loop: Optional[asyncio.AbstractEventLoop] = None
        self._last_ws_emit: float = 0.0

    def detect_capture_capabilities(self) -> Tuple[bool, str, str]:
        """
        Probes live packet capture capabilities cleanly:
        1. Checks Scapy + Npcap (Windows) or raw socket (Linux/POSIX).
        2. Falls back to raw IP socket probing if Scapy L2 driver is unavailable.
        Returns (supported, backend_name, detailed_reason).
        """
        scapy_available = False
        try:
            import scapy.all as scapy
            scapy_available = True
        except ImportError:
            return False, "none", "Scapy library is not installed in the Python environment."
        except Exception as e:
            return False, "none", f"Failed to initialize Scapy: {str(e)}"

        if sys.platform == "win32":
            use_pcap = getattr(scapy.conf, "use_pcap", False)
            l2_name = getattr(scapy.conf.L2listen, "__name__", str(scapy.conf.L2listen))
            if scapy_available and use_pcap and "NotAvailableSocket" not in l2_name and "missing" not in str(scapy.conf.L2listen).lower():
                return True, "scapy", "Npcap packet capture driver available (Scapy L2)."

            # Windows raw socket fallback check (requires Administrator privileges)
            try:
                test_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                test_sock.close()
                return True, "raw_socket", "Raw IP socket fallback available (Administrator mode without Npcap)."
            except PermissionError:
                return False, "none", (
                    "Npcap driver is not installed and process lacks Administrator raw-socket privileges. "
                    "Install Npcap (WinPcap API-compatible mode) or upload a .pcap file for offline analysis."
                )
            except Exception:
                return False, "none", (
                    "Npcap driver is not installed on Windows. Install Npcap in WinPcap API-compatible mode "
                    "to enable live packet capture, or use offline .pcap inspection."
                )

        # POSIX / Linux capability verification
        try:
            if hasattr(socket, "AF_PACKET"):
                test_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
                test_sock.close()
                return True, "scapy", "Linux AF_PACKET raw capture capability confirmed."
        except PermissionError:
            pass
        except Exception:
            pass

        try:
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            test_sock.close()
            return True, "raw_socket", "POSIX SOCK_RAW fallback capability confirmed."
        except PermissionError:
            return False, "none", (
                "Raw packet capture requires root or CAP_NET_RAW privileges (e.g., sudo or setcap cap_net_raw=eip). "
                "Offline .pcap inspection remains available."
            )
        except Exception as e:
            return False, "none", f"Raw socket capability unavailable: {str(e)}"

    def is_supported(self) -> Tuple[bool, str]:
        """Returns (supported, reason) for backward compatibility and health diagnostics."""
        supported, _backend, reason = self.detect_capture_capabilities()
        return supported, reason

    def get_supported_interfaces(self) -> List[SupportedCaptureInterface]:
        """Enumerates host network adapters annotated with real packet capture capability."""
        supported, backend, reason = self.detect_capture_capabilities()
        driver_label = (
            "Npcap / Scapy" if (sys.platform == "win32" and backend == "scapy")
            else ("Raw IP Socket" if backend == "raw_socket" else ("AF_PACKET / Scapy" if supported else reason))
        )

        scapy_names: Set[str] = set()
        if supported and backend == "scapy":
            try:
                import scapy.all as scapy
                for iface_obj in scapy.conf.ifaces.values():
                    for attr in ("name", "description", "network_name", "ip"):
                        val = getattr(iface_obj, attr, None)
                        if isinstance(val, str) and val:
                            scapy_names.add(val.lower())
            except Exception:
                pass

        result: List[SupportedCaptureInterface] = []
        for iface in get_network_interfaces():
            capable = False
            if supported and iface.is_up:
                if backend == "raw_socket" and iface.ip_address:
                    capable = True
                elif not scapy_names:
                    capable = True
                else:
                    capable = (
                        iface.name.lower() in scapy_names
                        or (iface.ip_address is not None and iface.ip_address.lower() in scapy_names)
                    )
            result.append(
                SupportedCaptureInterface(
                    name=iface.name,
                    ip_address=iface.ip_address,
                    interface_type=iface.interface_type or "ethernet",
                    is_up=iface.is_up,
                    capture_capable=capable,
                    driver_name=driver_label if capable else None,
                )
            )
        return result

    @staticmethod
    def validate_protocol_filter(
        protocol_filter: Optional[str] = None,
        bpf_filter: Optional[str] = None,
    ) -> Tuple[str, Optional[str]]:
        """
        Validates either a high-level protocol preset (ALL, TCP, UDP, ICMP, DNS, ARP, HTTP, HTTPS)
        or a strict allowlisted BPF filter expression (e.g., 'tcp port 80', 'host 192.168.1.1').
        Prevents shell or command injection.
        """
        raw_bpf = (bpf_filter or "").strip()
        if raw_bpf:
            if len(raw_bpf) > 200:
                raise ValueError("BPF filter exceeds maximum length (200 characters).")
            if not SAFE_BPF_CHAR_RE.match(raw_bpf):
                raise ValueError("BPF filter contains forbidden characters.")
            # Token validation
            normalized = raw_bpf.replace("(", " ( ").replace(")", " ) ")
            tokens = [t for t in normalized.split() if t not in ("(", ")")]
            if not tokens:
                raise ValueError("BPF filter cannot be empty whitespace.")
            for tok in tokens:
                lower = tok.lower()
                if lower in ALLOWED_BPF_TOKENS:
                    continue
                if tok.isdigit() and 0 <= int(tok) <= 65535:
                    continue
                if SAFE_BPF_LITERAL_RE.match(tok):
                    continue
                raise ValueError(f"Unsupported BPF token '{tok}'.")
            return raw_bpf.upper()[:32], raw_bpf

        if not protocol_filter:
            return "ALL", None
        clean = protocol_filter.strip().upper()
        if clean not in ALLOWED_PROTOCOL_FILTERS:
            allowed = ", ".join(ALLOWED_PROTOCOL_FILTERS.keys())
            raise ValueError(f"Unsupported protocol filter '{protocol_filter}'. Allowed values: {allowed}.")
        return clean, ALLOWED_PROTOCOL_FILTERS[clean]

    @staticmethod
    def validate_interface_name(iface_name: str) -> str:
        """Sanitizes and validates interface identifier before binding."""
        clean = iface_name.strip()
        if not clean or len(clean) > 128 or IFACE_CTRL_RE.search(clean):
            raise ValueError("Invalid network interface identifier.")
        return clean

    def _resolve_scapy_iface(self, iface_name: str) -> Any:
        """Resolves OS friendly name or IP address to Scapy's native interface handle when possible."""
        try:
            import scapy.all as scapy
            if hasattr(scapy.conf, "ifaces"):
                try:
                    return scapy.conf.ifaces.dev_from_name(iface_name)
                except Exception:
                    pass
                lower_target = iface_name.lower()
                for dev in scapy.conf.ifaces.values():
                    for attr in ("name", "description", "network_name", "ip"):
                        val = getattr(dev, attr, None)
                        if isinstance(val, str) and val.lower() == lower_target:
                            return dev
        except Exception:
            pass
        return iface_name

    def _resolve_interface_ip(self, iface_name: str) -> Optional[str]:
        """Resolves interface name to an IPv4 address for raw socket binding fallback."""
        try:
            # If user already passed an IP address
            socket.inet_aton(iface_name)
            return iface_name
        except OSError:
            pass
        for iface in get_network_interfaces():
            if iface.name.lower() == iface_name.lower() and iface.ip_address:
                return iface.ip_address
        return None

    def _update_rates_locked(self) -> None:
        """Updates session duration and throughput rates. Must be called under self._lock."""
        if self.start_time is None:
            return
        elapsed = round(max(0.0, time.perf_counter() - self.start_time), 2)
        self.stats.duration_seconds = elapsed
        if elapsed > 0.05:
            self.stats.packets_per_sec = round(self.stats.total_packets / elapsed, 2)
            self.stats.bytes_per_sec = round(self.stats.total_bytes / elapsed, 2)

    @staticmethod
    def _decode_tcp_flags_dict(flags_str: Optional[str]) -> Dict[str, bool]:
        """Produces structured boolean map for TCP control flags."""
        f = flags_str or ""
        return {
            "SYN": "S" in f,
            "ACK": "A" in f,
            "FIN": "F" in f,
            "RST": "R" in f,
            "PSH": "P" in f,
            "URG": "U" in f,
        }

    def _lookup_vendor_cached(self, mac: Optional[str]) -> Optional[str]:
        if not mac:
            return None
        key = mac.upper()
        if key in self._vendor_cache:
            return self._vendor_cache[key]
        vendor = lookup_vendor(key)
        if len(self._vendor_cache) >= 512:
            self._vendor_cache.clear()
        self._vendor_cache[key] = vendor
        return vendor

    def _get_local_ip_cached(self) -> Optional[str]:
        now = time.monotonic()
        if self._cached_local_ip is not None and (now - self._cached_local_ip_ts) < 15.0:
            return self._cached_local_ip
        try:
            self._cached_local_ip = get_active_interface_ip()
        except Exception:
            self._cached_local_ip = None
        self._cached_local_ip_ts = now
        return self._cached_local_ip

    @staticmethod
    def _classify_direction(src_ip: str, dst_ip: str, local_ip: Optional[str]) -> str:
        """Determines packet direction relative to local host & private LAN subnets."""
        try:
            s_obj = ipaddress.ip_address(src_ip)
            d_obj = ipaddress.ip_address(dst_ip)
            s_local = s_obj.is_private or s_obj.is_loopback or s_obj.is_link_local
            d_local = d_obj.is_private or d_obj.is_loopback or d_obj.is_link_local
            if s_local and d_local:
                return "local"
            if s_local and not d_local:
                return "outbound"
            if not s_local and d_local:
                return "inbound"
        except ValueError:
            pass
        if local_ip and local_ip not in ("0.0.0.0", "127.0.0.1"):
            if src_ip == local_ip and dst_ip != local_ip:
                return "outbound"
            if dst_ip == local_ip and src_ip != local_ip:
                return "inbound"
        return "external"

    def _extract_dns_metadata(self, dns_l: Any) -> Tuple[Optional[bool], Optional[str], List[str]]:
        """Safely extracts QR flag, sanitized QNAME, and answer strings from a Scapy DNS layer."""
        dns_is_response: Optional[bool] = None
        dns_qname: Optional[str] = None
        dns_answers: List[str] = []
        try:
            dns_is_response = bool(getattr(dns_l, "qr", 0))
            qd_list = dns_l.fields.get("qd")
            qd_item = qd_list[0] if isinstance(qd_list, list) and qd_list else qd_list
            if qd_item is not None:
                dns_qname = _sanitize_qname(getattr(qd_item, "qname", None))
            if dns_is_response:
                an_count = int(getattr(dns_l, "ancount", 0) or 0)
                an_raw = getattr(dns_l, "an", None)
                items: List[Any] = []
                if isinstance(an_raw, list):
                    items = an_raw[:8]
                elif an_raw is not None:
                    curr = an_raw
                    for _ in range(min(an_count or 8, 8)):
                        if curr is None:
                            break
                        items.append(curr)
                        curr = getattr(curr, "payload", None)
                        if curr is not None and type(curr).__name__ in ("NoPayload", "Raw", "Padding"):
                            break
                for rr in items:
                    rdata = getattr(rr, "rdata", None)
                    if rdata is None:
                        continue
                    r_text = rdata.decode("utf-8", errors="ignore") if isinstance(rdata, bytes) else str(rdata)
                    r_text = r_text.strip().rstrip(".")
                    if not r_text:
                        continue
                    dns_answers.append(r_text[:80])
                    if dns_qname:
                        try:
                            ipaddress.ip_address(r_text)
                            if len(self._dns_ip_host_cache) >= 512:
                                self._dns_ip_host_cache.clear()
                            self._dns_ip_host_cache[r_text] = dns_qname
                        except ValueError:
                            pass
        except Exception:
            pass
        return dns_is_response, dns_qname, dns_answers

    def _safe_packet_length(self, pkt: Any) -> int:
        """Computes packet length safely even if Scapy lazy MAC resolution lacks Npcap interfaces."""
        try:
            return len(pkt)
        except Exception:
            try:
                if getattr(pkt, "payload", None) is not None:
                    return 14 + len(pkt.payload)
            except Exception:
                pass
            return 0

    def _dissect_packet(self, pkt: Any, iface_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Performs complete multi-layer protocol dissection (L2 Ethernet/ARP, L3 IP/IPv6,
        L4 TCP/UDP/ICMP, L7 HTTP/DNS/TLS SNI + bounded Hex/ASCII payload dump).
        """
        import scapy.all as scapy

        pkt_len = self._safe_packet_length(pkt)
        src_mac: Optional[str] = None
        dst_mac: Optional[str] = None
        ethertype: Optional[str] = None

        if pkt.haslayer(scapy.Ether):
            eth = pkt.getlayer(scapy.Ether)
            raw_src_mac = eth.fields.get("src")
            raw_dst_mac = eth.fields.get("dst")
            if raw_src_mac is None:
                try:
                    raw_src_mac = getattr(eth, "src", None)
                except Exception:
                    raw_src_mac = None
            if raw_dst_mac is None:
                try:
                    raw_dst_mac = getattr(eth, "dst", None)
                except Exception:
                    raw_dst_mac = None
            src_mac = str(raw_src_mac).upper() if raw_src_mac else None
            dst_mac = str(raw_dst_mac).upper() if raw_dst_mac else None
            etype_val = eth.fields.get("type") or getattr(eth, "type", None)
            if isinstance(etype_val, int):
                ethertype = ETHERTYPE_NAMES.get(etype_val, f"0x{etype_val:04X}")

        src_ip = "0.0.0.0"
        dst_ip = "0.0.0.0"
        ip_version: Optional[int] = None
        ttl: Optional[int] = None
        proto_num: Optional[int] = None
        proto_name: Optional[str] = None
        has_ipv6 = False

        if pkt.haslayer(scapy.IP):
            ip_l = pkt.getlayer(scapy.IP)
            src_ip = str(getattr(ip_l, "src", "0.0.0.0"))
            dst_ip = str(getattr(ip_l, "dst", "0.0.0.0"))
            ip_version = 4
            ttl = getattr(ip_l, "ttl", None)
            proto_num = getattr(ip_l, "proto", None)
            if isinstance(proto_num, int):
                proto_name = IP_PROTO_NAMES.get(proto_num, str(proto_num))
            ethertype = ethertype or "0x0800 (IPv4)"
        elif pkt.haslayer(scapy.IPv6):
            ip6_l = pkt.getlayer(scapy.IPv6)
            src_ip = str(getattr(ip6_l, "src", "::"))
            dst_ip = str(getattr(ip6_l, "dst", "::"))
            ip_version = 6
            has_ipv6 = True
            ttl = getattr(ip6_l, "hlim", None)
            proto_num = getattr(ip6_l, "nh", None)
            if isinstance(proto_num, int):
                proto_name = IP_PROTO_NAMES.get(proto_num, str(proto_num))
            ethertype = ethertype or "0x86DD (IPv6)"
        elif pkt.haslayer(scapy.ARP):
            arp_l = pkt.getlayer(scapy.ARP)
            src_ip = str(getattr(arp_l, "psrc", "0.0.0.0"))
            dst_ip = str(getattr(arp_l, "pdst", "0.0.0.0"))
            src_mac = src_mac or (str(getattr(arp_l, "hwsrc", "")).upper() or None)
            dst_mac = dst_mac or (str(getattr(arp_l, "hwdst", "")).upper() or None)
            ethertype = ethertype or "0x0806 (ARP)"
            op_code = int(getattr(arp_l, "op", 0) or 0)
            op_label = "who-has" if op_code == 1 else ("is-at" if op_code == 2 else f"op={op_code}")
            return {
                "transport": "ARP",
                "app_proto": "ARP",
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "ethertype": ethertype,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "ip_version": None,
                "ttl": None,
                "protocol_number": None,
                "protocol_name": "ARP",
                "has_ipv6": False,
                "src_port": None,
                "dst_port": None,
                "tcp_flags": None,
                "tcp_flags_detail": {},
                "seq_num": None,
                "ack_num": None,
                "icmp_type": None,
                "dns_is_response": None,
                "dns_qname": None,
                "tls_sni": None,
                "http_info": None,
                "payload_size": 0,
                "payload_ascii": None,
                "payload_hex": None,
                "length": pkt_len,
                "summary": f"ARP {op_label} {src_ip} -> {dst_ip}",
                "interface_name": iface_name,
            }

        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        tcp_flags: Optional[str] = None
        tcp_flags_detail: Dict[str, bool] = {}
        seq_num: Optional[int] = None
        ack_num: Optional[int] = None
        icmp_type: Optional[int] = None
        dns_is_response: Optional[bool] = None
        dns_qname: Optional[str] = None
        dns_answers: List[str] = []
        tls_sni: Optional[str] = None
        http_info: Optional[str] = None

        raw_payload = bytes(pkt.getlayer(scapy.Raw).load) if pkt.haslayer(scapy.Raw) else b""

        if pkt.haslayer(scapy.TCP):
            tcp_l = pkt.getlayer(scapy.TCP)
            src_port = int(getattr(tcp_l, "sport", 0) or 0)
            dst_port = int(getattr(tcp_l, "dport", 0) or 0)
            tcp_flags = str(getattr(tcp_l, "flags", "")) or None
            tcp_flags_detail = self._decode_tcp_flags_dict(tcp_flags)
            seq_val = getattr(tcp_l, "seq", None)
            ack_val = getattr(tcp_l, "ack", None)
            seq_num = int(seq_val) if seq_val is not None else None
            ack_num = int(ack_val) if ack_val is not None else None

            if not raw_payload and getattr(tcp_l, "payload", None) is not None and not pkt.haslayer(scapy.DNS):
                try:
                    raw_payload = bytes(tcp_l.payload)
                except Exception:
                    raw_payload = b""

            if pkt.haslayer(scapy.DNS) or src_port == 53 or dst_port == 53:
                app_proto = "DNS"
                if pkt.haslayer(scapy.DNS):
                    dns_l = pkt.getlayer(scapy.DNS)
                    dns_is_response, dns_qname, dns_answers = self._extract_dns_metadata(dns_l)
                    try:
                        raw_payload = bytes(dns_l)
                    except Exception:
                        raw_payload = b""
            else:
                if raw_payload:
                    tls_sni = _extract_tls_sni(raw_payload)
                    http_info = _extract_http_info(raw_payload)
                if tls_sni:
                    app_proto = "TLS/HTTPS"
                elif http_info:
                    app_proto = "HTTP"
                else:
                    app_proto = WELL_KNOWN_TCP_SERVICES.get(dst_port) or WELL_KNOWN_TCP_SERVICES.get(src_port) or "TCP"

            p_size, p_ascii, p_hex = _format_payload_dumps(raw_payload)
            extra = f" SNI={tls_sni}" if tls_sni else (f" {http_info}" if http_info else (f" {dns_qname}" if dns_qname else ""))
            flag_txt = f" [{tcp_flags}]" if tcp_flags else ""
            summary = f"{app_proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port}{flag_txt}{extra}"
            return {
                "transport": "TCP",
                "app_proto": app_proto,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "ethertype": ethertype,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "ip_version": ip_version,
                "ttl": ttl,
                "protocol_number": proto_num or 6,
                "protocol_name": proto_name or "TCP",
                "has_ipv6": has_ipv6,
                "src_port": src_port,
                "dst_port": dst_port,
                "tcp_flags": tcp_flags,
                "tcp_flags_detail": tcp_flags_detail,
                "seq_num": seq_num,
                "ack_num": ack_num,
                "icmp_type": None,
                "dns_is_response": dns_is_response,
                "dns_qname": dns_qname,
                "dns_answers": dns_answers,
                "tls_sni": tls_sni,
                "http_info": http_info,
                "payload_size": p_size,
                "payload_ascii": p_ascii,
                "payload_hex": p_hex,
                "length": pkt_len,
                "summary": summary,
                "interface_name": iface_name,
            }

        if pkt.haslayer(scapy.UDP):
            udp_l = pkt.getlayer(scapy.UDP)
            src_port = int(getattr(udp_l, "sport", 0) or 0)
            dst_port = int(getattr(udp_l, "dport", 0) or 0)

            if pkt.haslayer(scapy.DNS) or src_port == 53 or dst_port == 53:
                app_proto = "DNS"
                if pkt.haslayer(scapy.DNS):
                    dns_l = pkt.getlayer(scapy.DNS)
                    dns_is_response, dns_qname, dns_answers = self._extract_dns_metadata(dns_l)
                    try:
                        raw_payload = bytes(dns_l)
                    except Exception:
                        raw_payload = b""
                q_tag = f" {'resp' if dns_is_response else 'query'}" if dns_is_response is not None else ""
                qname_tag = f" {dns_qname}" if dns_qname else ""
                ans_tag = f" -> {', '.join(dns_answers[:2])}" if dns_answers else ""
                summary = f"DNS{q_tag}{qname_tag}{ans_tag} ({src_ip}:{src_port} -> {dst_ip}:{dst_port})"
            else:
                if not raw_payload and getattr(udp_l, "payload", None) is not None:
                    try:
                        raw_payload = bytes(udp_l.payload)
                    except Exception:
                        raw_payload = b""
                app_proto = WELL_KNOWN_UDP_SERVICES.get(dst_port) or WELL_KNOWN_UDP_SERVICES.get(src_port) or "UDP"
                summary = f"{app_proto} {src_ip}:{src_port} -> {dst_ip}:{dst_port}"

            p_size, p_ascii, p_hex = _format_payload_dumps(raw_payload)
            return {
                "transport": "UDP",
                "app_proto": app_proto,
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "ethertype": ethertype,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "ip_version": ip_version,
                "ttl": ttl,
                "protocol_number": proto_num or 17,
                "protocol_name": proto_name or "UDP",
                "has_ipv6": has_ipv6,
                "src_port": src_port,
                "dst_port": dst_port,
                "tcp_flags": None,
                "tcp_flags_detail": {},
                "seq_num": None,
                "ack_num": None,
                "icmp_type": None,
                "dns_is_response": dns_is_response,
                "dns_qname": dns_qname,
                "dns_answers": dns_answers,
                "tls_sni": None,
                "http_info": None,
                "payload_size": p_size,
                "payload_ascii": p_ascii,
                "payload_hex": p_hex,
                "length": pkt_len,
                "summary": summary,
                "interface_name": iface_name,
            }

        if pkt.haslayer(scapy.ICMP):
            icmp_l = pkt.getlayer(scapy.ICMP)
            icmp_type = getattr(icmp_l, "type", None)
            icmp_label = "echo-request" if icmp_type == 8 else ("echo-reply" if icmp_type == 0 else f"type={icmp_type}")
            if not raw_payload and getattr(icmp_l, "payload", None) is not None:
                try:
                    raw_payload = bytes(icmp_l.payload)
                except Exception:
                    raw_payload = b""
            p_size, p_ascii, p_hex = _format_payload_dumps(raw_payload)
            return {
                "transport": "ICMP",
                "app_proto": "ICMP",
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "ethertype": ethertype,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "ip_version": ip_version,
                "ttl": ttl,
                "protocol_number": proto_num or 1,
                "protocol_name": proto_name or "ICMP",
                "has_ipv6": has_ipv6,
                "src_port": None,
                "dst_port": None,
                "tcp_flags": None,
                "tcp_flags_detail": {},
                "seq_num": None,
                "ack_num": None,
                "icmp_type": icmp_type,
                "dns_is_response": None,
                "dns_qname": None,
                "tls_sni": None,
                "http_info": None,
                "payload_size": p_size,
                "payload_ascii": p_ascii,
                "payload_hex": p_hex,
                "length": pkt_len,
                "summary": f"ICMP {icmp_label} {src_ip} -> {dst_ip}",
                "interface_name": iface_name,
            }

        if any(type(l).__name__.startswith("ICMPv6") for l in pkt.layers()):
            p_size, p_ascii, p_hex = _format_payload_dumps(raw_payload)
            return {
                "transport": "ICMP",
                "app_proto": "ICMPv6",
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "ethertype": ethertype,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "ip_version": 6,
                "ttl": ttl,
                "protocol_number": proto_num or 58,
                "protocol_name": "ICMPv6",
                "has_ipv6": True,
                "src_port": None,
                "dst_port": None,
                "tcp_flags": None,
                "tcp_flags_detail": {},
                "seq_num": None,
                "ack_num": None,
                "icmp_type": None,
                "dns_is_response": None,
                "dns_qname": None,
                "tls_sni": None,
                "http_info": None,
                "payload_size": p_size,
                "payload_ascii": p_ascii,
                "payload_hex": p_hex,
                "length": pkt_len,
                "summary": f"ICMPv6 {src_ip} -> {dst_ip}",
                "interface_name": iface_name,
            }

        p_size, p_ascii, p_hex = _format_payload_dumps(raw_payload)
        other_name = proto_name or (type(pkt.payload).__name__ if getattr(pkt, "payload", None) else "OTHER")
        return {
            "transport": "OTHER",
            "app_proto": other_name,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "ethertype": ethertype,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ip_version": ip_version,
            "ttl": ttl,
            "protocol_number": proto_num,
            "protocol_name": other_name,
            "has_ipv6": has_ipv6,
            "src_port": None,
            "dst_port": None,
            "tcp_flags": None,
            "tcp_flags_detail": {},
            "seq_num": None,
            "ack_num": None,
            "icmp_type": None,
            "dns_is_response": None,
            "dns_qname": None,
            "tls_sni": None,
            "http_info": None,
            "payload_size": p_size,
            "payload_ascii": p_ascii,
            "payload_hex": p_hex,
            "length": pkt_len,
            "summary": f"{other_name} {src_ip} -> {dst_ip}",
            "interface_name": iface_name,
        }

    @staticmethod
    def _matches_bpf_clause(clause: str, dissected: Dict[str, Any]) -> bool:
        """Evaluates a single AND-conjunction BPF clause against dissected packet metadata."""
        tokens = clause.replace("(", " ").replace(")", " ").split()
        if not tokens:
            return True
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            negated = False
            if tok in ("not", "!"):
                negated = True
                i += 1
                if i >= len(tokens):
                    break
                tok = tokens[i]
            if tok in ("and", "&&"):
                i += 1
                continue

            matched = True
            if tok in ("tcp", "udp", "icmp", "icmp6", "arp"):
                expected = "ICMP" if tok == "icmp6" else tok.upper()
                matched = dissected["transport"] == expected
            elif tok == "ip":
                matched = dissected.get("ip_version") == 4
            elif tok == "ip6":
                matched = dissected.get("ip_version") == 6
            elif tok in ("src", "dst") and i + 2 < len(tokens):
                direction = tok
                kind = tokens[i + 1]
                val = tokens[i + 2]
                i += 2
                if kind == "port" and val.isdigit():
                    port_num = int(val)
                    matched = (dissected["src_port"] if direction == "src" else dissected["dst_port"]) == port_num
                elif kind == "host":
                    ip_val = dissected["src_ip"] if direction == "src" else dissected["dst_ip"]
                    matched = ip_val.lower() == val.lower()
            elif tok == "port" and i + 1 < len(tokens) and tokens[i + 1].isdigit():
                target_port = int(tokens[i + 1])
                i += 1
                matched = dissected["src_port"] == target_port or dissected["dst_port"] == target_port
            elif tok == "host" and i + 1 < len(tokens):
                target_host = tokens[i + 1].lower()
                i += 1
                matched = dissected["src_ip"].lower() == target_host or dissected["dst_ip"].lower() == target_host

            if negated:
                matched = not matched
            if not matched:
                return False
            i += 1
        return True

    def _matches_filter(self, dissected: Dict[str, Any]) -> bool:
        """Evaluates parsed packet metadata against active protocol/BPF filter expression."""
        bpf = (self.bpf_filter or "").strip().lower()
        if bpf:
            # Split top-level OR branches (supports 'or' and '||')
            branches = [b.strip() for b in re.split(r"\s+(?:or|\|\|)\s+", bpf) if b.strip()]
            return any(self._matches_bpf_clause(branch, dissected) for branch in branches)

        active_filter = (self.protocol_filter or "ALL").upper()
        if active_filter == "ALL":
            return True
        if active_filter == "DNS":
            return dissected["app_proto"] == "DNS"
        if active_filter == "HTTP":
            return dissected["app_proto"] == "HTTP"
        if active_filter == "HTTPS":
            return "TLS" in dissected["app_proto"] or "HTTPS" in dissected["app_proto"]
        if active_filter == "ARP":
            return dissected["transport"] == "ARP"
        if active_filter in ("TCP", "UDP", "ICMP"):
            return dissected["transport"] == active_filter
        return True

    def process_packet(self, pkt: Any, bypass_stop: bool = False, preserve_pkt_time: bool = False) -> bool:
        """
        Thread-safely dissects a Scapy packet, updates counters/flows/ring-buffers,
        and emits rate-limited live updates to connected WebSocket clients.
        """
        if not bypass_stop and self._stop_event.is_set():
            return False

        try:
            dissected = self._dissect_packet(pkt, iface_name=self.interface_name)
        except Exception:
            return True

        if not self._matches_filter(dissected):
            return True

        pkt_epoch: Optional[float] = None
        if preserve_pkt_time:
            raw_t = getattr(pkt, "time", None)
            if raw_t is not None:
                try:
                    pkt_epoch = float(raw_t)
                except (TypeError, ValueError):
                    pkt_epoch = None
        now_epoch = pkt_epoch if pkt_epoch is not None else time.time()
        now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
        now_iso = now_dt.isoformat()
        pkt_len = dissected["length"]
        transport = dissected["transport"]
        app_proto = dissected["app_proto"]

        header_rec: Optional[PacketHeaderRecord] = None
        should_continue = True
        local_ip = self._get_local_ip_cached()
        direction = self._classify_direction(dissected["src_ip"], dissected["dst_ip"], local_ip)
        src_vendor = self._lookup_vendor_cached(dissected["src_mac"])
        dst_vendor = self._lookup_vendor_cached(dissected["dst_mac"])

        with self._lock:
            if not bypass_stop and self.max_packets is not None and self.stats.total_packets >= self.max_packets:
                self._stop_event.set()
                self.session_status = "completed"
                return False

            self._packet_seq += 1
            self.stats.total_packets += 1
            self.stats.total_bytes += pkt_len
            if dissected["has_ipv6"]:
                self.stats.ipv6_packets += 1

            if transport == "TCP":
                self.stats.tcp_packets += 1
                self.stats.tcp_stats.packets += 1
                self.stats.tcp_stats.bytes += pkt_len
                flags_detail = dissected["tcp_flags_detail"]
                if flags_detail.get("SYN"):
                    self.stats.tcp_stats.syn_count += 1
                if flags_detail.get("ACK"):
                    self.stats.tcp_stats.ack_count += 1
                if flags_detail.get("FIN"):
                    self.stats.tcp_stats.fin_count += 1
                if flags_detail.get("RST"):
                    self.stats.tcp_stats.rst_count += 1
                _increment_top_port(self.stats.tcp_stats.top_ports, dissected["dst_port"])
            elif transport == "UDP":
                self.stats.udp_packets += 1
                self.stats.udp_stats.packets += 1
                self.stats.udp_stats.bytes += pkt_len
                _increment_top_port(self.stats.udp_stats.top_ports, dissected["dst_port"])
            elif transport == "ICMP":
                self.stats.icmp_packets += 1
                self.stats.icmp_stats.packets += 1
                self.stats.icmp_stats.bytes += pkt_len
                icmp_type = dissected["icmp_type"]
                if icmp_type == 8:
                    self.stats.icmp_stats.echo_request_count += 1
                elif icmp_type == 0:
                    self.stats.icmp_stats.echo_reply_count += 1
                else:
                    self.stats.icmp_stats.other_icmp_count += 1
            else:
                self.stats.other_packets += 1
                if transport == "ARP":
                    self.stats.arp_packets += 1

            if app_proto == "DNS":
                self.stats.dns_packets += 1
                self.stats.dns_stats.packets += 1
                self.stats.dns_stats.bytes += pkt_len
                if dissected["dns_is_response"] is True:
                    self.stats.dns_stats.responses += 1
                elif dissected["dns_is_response"] is False:
                    self.stats.dns_stats.queries += 1
                qname = dissected["dns_qname"]
                if qname and qname not in self.stats.dns_stats.recent_qnames:
                    self.stats.dns_stats.recent_qnames.insert(0, qname)
                    if len(self.stats.dns_stats.recent_qnames) > self.MAX_RECENT_QNAMES:
                        self.stats.dns_stats.recent_qnames.pop()

            self.stats.protocols[app_proto] = self.stats.protocols.get(app_proto, 0) + 1

            header_rec = PacketHeaderRecord(
                id=self._packet_seq,
                timestamp=now_iso,
                epoch_ts=now_epoch,
                interface_name=dissected["interface_name"],
                protocol=app_proto,
                transport=transport,
                src_mac=dissected["src_mac"],
                dst_mac=dissected["dst_mac"],
                ethertype=dissected["ethertype"],
                src_ip=dissected["src_ip"],
                dst_ip=dissected["dst_ip"],
                ip_version=dissected["ip_version"],
                ttl=dissected["ttl"],
                protocol_number=dissected["protocol_number"],
                protocol_name=dissected["protocol_name"],
                src_port=dissected["src_port"],
                dst_port=dissected["dst_port"],
                tcp_flags=dissected["tcp_flags"],
                tcp_flags_detail=dissected["tcp_flags_detail"],
                seq_num=dissected["seq_num"],
                ack_num=dissected["ack_num"],
                length=pkt_len,
                payload_size=dissected["payload_size"],
                tls_sni=dissected["tls_sni"],
                http_info=dissected["http_info"],
                dns_qname=dissected["dns_qname"],
                dns_answers=dissected.get("dns_answers") or [],
                direction=direction,
                src_hostname=self._dns_ip_host_cache.get(dissected["src_ip"]),
                dst_hostname=self._dns_ip_host_cache.get(dissected["dst_ip"]),
                src_vendor=src_vendor,
                dst_vendor=dst_vendor,
                payload_ascii=dissected["payload_ascii"],
                payload_hex=dissected["payload_hex"],
                summary=dissected["summary"],
            )
            self._recent_packets.appendleft(header_rec)
            self._raw_packets.append(pkt)

            conv_key = (dissected["src_ip"], dissected["dst_ip"], app_proto)
            if conv_key in self._conversations:
                conv = self._conversations[conv_key]
                conv["packets"] += 1
                conv["bytes"] += pkt_len
                conv["last_seen"] = now_iso
            else:
                if len(self._conversations) >= self.MAX_CONVERSATIONS:
                    oldest_key = min(self._conversations, key=lambda k: self._conversations[k]["packets"])
                    del self._conversations[oldest_key]
                self._conversations[conv_key] = {
                    "src": dissected["src_ip"],
                    "dst": dissected["dst_ip"],
                    "protocol": app_proto,
                    "packets": 1,
                    "bytes": pkt_len,
                    "last_seen": now_iso,
                }

            self._update_rates_locked()

            if not bypass_stop and self.max_packets is not None and self.stats.total_packets >= self.max_packets:
                self._stop_event.set()
                self.session_status = "completed"
                self.is_capturing = False
                self._db_synced_final = False
                should_continue = False

        if header_rec is not None:
            self._emit_ws_packet_rate_limited(header_rec)

        return should_continue

    # ------------------------------------------------------------------
    # WebSocket Rate-Limited Live Packet Stream (/ws/packets)
    # ------------------------------------------------------------------

    async def _ws_sender(self, websocket: Any, queue: asyncio.Queue) -> None:
        try:
            while True:
                payload = await queue.get()
                await websocket.send_text(payload)
                queue.task_done()
        except (asyncio.CancelledError, Exception):
            pass
        finally:
            self.disconnect_ws_client(websocket)

    async def connect_ws_client(self, websocket: Any) -> None:
        """Accepts /ws/packets client with isolated bounded ring-buffer queue (maxsize=50)."""
        await websocket.accept()
        self._ws_loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=50)
        task = asyncio.create_task(self._ws_sender(websocket, q))
        self._ws_queues[websocket] = q
        self._ws_tasks[websocket] = task

        # Send initial snapshot packet batch (latest 15 packets)
        snapshot = self.get_status(include_interfaces=False)
        try:
            import json
            q.put_nowait(json.dumps({
                "type": "packet_snapshot",
                "is_capturing": snapshot.is_capturing,
                "session_status": snapshot.session_status,
                "packets": [p.model_dump() for p in snapshot.recent_packets[:20]],
                "stats": snapshot.stats.model_dump(),
            }))
        except Exception:
            pass

    def disconnect_ws_client(self, websocket: Any) -> None:
        if websocket in self._ws_tasks:
            t = self._ws_tasks.pop(websocket)
            if not t.done():
                t.cancel()
        self._ws_queues.pop(websocket, None)

    def _enqueue_ws_payload(self, payload: str) -> None:
        dead: List[Any] = []
        for ws, q in list(self._ws_queues.items()):
            try:
                if q.full():
                    try:
                        q.get_nowait()
                        q.task_done()
                    except asyncio.QueueEmpty:
                        pass
                q.put_nowait(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect_ws_client(ws)

    def _emit_ws_packet_rate_limited(self, record: PacketHeaderRecord) -> None:
        if not self._ws_queues or self._ws_loop is None:
            return
        now = time.perf_counter()
        if (now - self._last_ws_emit) < self.WS_MIN_EMIT_INTERVAL_SEC:
            return
        self._last_ws_emit = now
        try:
            import json
            payload = json.dumps({
                "type": "packet_frame",
                "packet": record.model_dump(),
                "total_packets": self.stats.total_packets,
                "is_capturing": self.is_capturing,
            })
            self._ws_loop.call_soon_threadsafe(self._enqueue_ws_payload, payload)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Capture Lifecycle (Scapy + Raw Socket Fallback)
    # ------------------------------------------------------------------

    def _raw_socket_capture_loop(self, iface_name: str) -> None:
        """Genuine OS raw IP socket fallback loop when Scapy L2/Npcap driver is absent."""
        import scapy.all as scapy

        bind_ip = self._resolve_interface_ip(iface_name) or "0.0.0.0"
        if sys.platform == "win32":
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            raw_sock.bind((bind_ip, 0))
            raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            raw_sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        else:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)

        raw_sock.settimeout(0.5)
        try:
            while not self._stop_event.is_set():
                try:
                    raw_bytes, _ = raw_sock.recvfrom(65535)
                    pkt = scapy.IP(raw_bytes)
                    if not self.process_packet(pkt):
                        break
                except socket.timeout:
                    continue
        finally:
            if sys.platform == "win32":
                try:
                    raw_sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except Exception:
                    pass
            raw_sock.close()

    def start_capture(
        self,
        iface_name: str,
        max_packets: Optional[int] = 500,
        protocol_filter: Optional[str] = "ALL",
        bpf_filter: Optional[str] = None,
    ) -> PacketCaptureStatusResponse:
        """
        Starts an opt-in continuous packet header capture session on the specified interface.
        Uses Scapy L2 sniffing primarily, with genuine raw IP socket fallback if permitted.
        """
        clean_iface = self.validate_interface_name(iface_name)
        clean_label, resolved_bpf = self.validate_protocol_filter(protocol_filter, bpf_filter)
        if max_packets is not None and (max_packets < 1 or max_packets > 5000):
            raise ValueError("max_packets must be between 1 and 5000.")

        with self._lock:
            if self.is_capturing or (self._thread is not None and self._thread.is_alive()):
                return self._build_status_locked(self.detect_capture_capabilities())

            supported, backend, reason = self.detect_capture_capabilities()
            if not supported:
                self.last_error = reason
                if self.capture_backend != "pcap_file":
                    self.capture_backend = "none"
                    self.session_status = "idle"
                return self._build_status_locked((False, "none", reason), override_iface=clean_iface)

            self.session_id = str(uuid.uuid4())[:8]
            self.interface_name = clean_iface
            self.max_packets = max_packets
            self.protocol_filter = clean_label
            self.bpf_filter = resolved_bpf
            self.capture_backend = backend
            self.start_time = time.perf_counter()
            self.stats = PacketStats()
            self._packet_seq = 0
            self._recent_packets.clear()
            self._raw_packets.clear()
            self._conversations.clear()
            self.last_error = None
            self.is_capturing = True
            self.stop_pending = False
            self.session_status = "running"
            self._db_synced_final = False
            self._stop_event.clear()

        resolved_iface = self._resolve_scapy_iface(clean_iface)

        def _capture_worker() -> None:
            try:
                if backend == "raw_socket":
                    self._raw_socket_capture_loop(clean_iface)
                else:
                    import scapy.all as scapy
                    while not self._stop_event.is_set():
                        sniff_kwargs: Dict[str, Any] = {
                            "iface": resolved_iface,
                            "prn": self.process_packet,
                            "stop_filter": lambda p: self._stop_event.is_set(),
                            "store": False,
                            "timeout": 0.5,
                        }
                        if resolved_bpf:
                            sniff_kwargs["filter"] = resolved_bpf
                        scapy.sniff(**sniff_kwargs)
            except Exception as e:
                logger.error(f"Packet capture worker error on '{clean_iface}': {e}")
                with self._lock:
                    self.last_error = str(e)
                    self.session_status = "error"
            finally:
                with self._lock:
                    self.is_capturing = False
                    self.stop_pending = False
                    self._update_rates_locked()
                    if self.session_status in ("running", "stopping"):
                        self.session_status = (
                            "completed"
                            if (self.max_packets and self.stats.total_packets >= self.max_packets)
                            else "stopped"
                        )
                    self._db_synced_final = False

        self._thread = threading.Thread(target=_capture_worker, name=f"netscope-pkt-{self.session_id}", daemon=True)
        self._thread.start()

        return self.get_status()

    def stop_capture(self) -> PacketCaptureStatusResponse:
        """
        Signals the active capture worker to stop and waits for clean termination.
        CRITICAL: Never reports is_capturing=False while the worker thread is still alive.
        """
        with self._lock:
            if not self.is_capturing and not (self._thread and self._thread.is_alive()):
                self.stop_pending = False
                return self._build_status_locked(self.detect_capture_capabilities())
            self.stop_pending = True
            if self.session_status == "running":
                self.session_status = "stopping"
            self._stop_event.set()
            worker_thread = self._thread

        if worker_thread and worker_thread.is_alive():
            worker_thread.join(timeout=3.0)

        with self._lock:
            still_alive = worker_thread is not None and worker_thread.is_alive()
            if still_alive:
                self.is_capturing = True
                self.stop_pending = True
                self.session_status = "stopping"
                self.last_error = self.last_error or "Capture worker is still shutting down cleanly."
            else:
                self.is_capturing = False
                self.stop_pending = False
                self._update_rates_locked()
                if self.session_status in ("running", "stopping"):
                    self.session_status = "stopped"
                self._db_synced_final = False

            return self._build_status_locked(self.detect_capture_capabilities())

    # ------------------------------------------------------------------
    # Offline .PCAP Export & Inspection
    # ------------------------------------------------------------------

    def export_pcap_bytes(self) -> bytes:
        """Serializes retained captured Scapy packets to valid .pcap binary format via wrpcap."""
        import scapy.utils as scapy_utils

        with self._lock:
            packets_to_write = list(self._raw_packets)

        if not packets_to_write:
            raise ValueError("No captured packets available to export.")

        fd, tmp_path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            scapy_utils.wrpcap(tmp_path, packets_to_write)
            with open(tmp_path, "rb") as f:
                return f.read()
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    def inspect_pcap_bytes(self, data: bytes, filename: str = "uploaded.pcap", max_packets: int = 1000) -> PacketCaptureStatusResponse:
        """
        Parses an uploaded .pcap / .pcapng binary safely into layered NetScope inspection structures.
        Works cleanly even without Npcap or Administrator/root privileges.
        """
        import scapy.utils as scapy_utils

        if not data or len(data) < 24:
            raise ValueError("Uploaded file is empty or too small to be a valid .pcap capture.")
        if not any(data.startswith(m) for m in PCAP_MAGIC_HEADERS):
            raise ValueError("Invalid capture file format: missing standard PCAP / PCAPNG magic header.")

        with self._lock:
            if self.is_capturing:
                raise RuntimeError("Stop the live packet capture before inspecting an offline .pcap file.")

        fd, tmp_path = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
            loaded_pkts = scapy_utils.rdpcap(tmp_path, count=max_packets)
        except Exception as e:
            raise ValueError(f"Failed to parse .pcap file: {str(e)}") from e
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

        clean_fname = os.path.basename(filename)[:64] or "uploaded.pcap"
        with self._lock:
            self._stop_event.clear()
            self.session_id = f"pcap_{str(uuid.uuid4())[:6]}"
            self.interface_name = f"offline:{clean_fname}"
            self.max_packets = max_packets
            self.protocol_filter = "ALL"
            self.bpf_filter = None
            self.capture_backend = "pcap_file"
            self.start_time = time.perf_counter()
            self.stats = PacketStats()
            self._packet_seq = 0
            self._recent_packets.clear()
            self._raw_packets.clear()
            self._conversations.clear()
            self.last_error = None
            self.is_capturing = False
            self.stop_pending = False
            self.session_status = "completed"
            self._db_synced_final = True

        for pkt in loaded_pkts:
            self.process_packet(pkt, bypass_stop=True, preserve_pkt_time=True)

        return self.get_status(include_interfaces=False)

    def clear_capture(self) -> PacketCaptureStatusResponse:
        """Clears bounded packet buffers, conversation aggregates, and counters."""
        cap_tuple = self.detect_capture_capabilities()
        with self._lock:
            self._recent_packets.clear()
            self._raw_packets.clear()
            self._conversations.clear()
            self._packet_seq = 0
            self.stats = PacketStats()
            self.last_error = None
            if self.is_capturing:
                self.start_time = time.perf_counter()
            else:
                self.start_time = None
                self.session_status = "idle"
                self.session_id = None
                if self.capture_backend == "pcap_file":
                    self.capture_backend = "none"
            return self._build_status_locked(cap_tuple)

    def mark_db_synced(self) -> None:
        with self._lock:
            self._db_synced_final = True

    def needs_db_sync(self) -> bool:
        with self._lock:
            return bool(
                self.session_id
                and self.capture_backend != "pcap_file"
                and not self.is_capturing
                and not self._db_synced_final
            )

    def _build_status_locked(
        self,
        cap_tuple: Tuple[bool, str, str],
        window_seconds: Optional[int] = None,
        override_iface: Optional[str] = None,
    ) -> PacketCaptureStatusResponse:
        supported, detected_backend, reason = cap_tuple
        if self.start_time and self.is_capturing:
            self._update_rates_locked()

        note_msg = None
        if not supported:
            note_msg = reason

        all_recent = list(self._recent_packets)
        stats_copy = self.stats.model_copy(deep=True)
        if window_seconds is not None and window_seconds > 0:
            cutoff = time.time() - float(window_seconds)
            filtered_packets = [p for p in all_recent if p.epoch_ts >= cutoff]
            proto_dist: Dict[str, int] = {}
            conv_agg: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
            w_tcp = w_udp = w_icmp = w_dns = w_arp = w_other = w_bytes = 0
            for p in filtered_packets:
                proto_dist[p.protocol] = proto_dist.get(p.protocol, 0) + 1
                w_bytes += p.length
                if p.transport == "TCP":
                    w_tcp += 1
                elif p.transport == "UDP":
                    w_udp += 1
                elif p.transport == "ICMP":
                    w_icmp += 1
                else:
                    w_other += 1
                    if p.transport == "ARP":
                        w_arp += 1
                if p.protocol == "DNS":
                    w_dns += 1
                ck = (p.src_ip, p.dst_ip, p.protocol)
                if ck in conv_agg:
                    conv_agg[ck]["packets"] += 1
                    conv_agg[ck]["bytes"] += p.length
                    if p.timestamp > conv_agg[ck]["last_seen"]:
                        conv_agg[ck]["last_seen"] = p.timestamp
                else:
                    conv_agg[ck] = {
                        "src": p.src_ip,
                        "dst": p.dst_ip,
                        "protocol": p.protocol,
                        "packets": 1,
                        "bytes": p.length,
                        "last_seen": p.timestamp,
                    }
            top_convs = sorted(conv_agg.values(), key=lambda c: c["packets"], reverse=True)[:15]
            total_captured = len(filtered_packets)
            stats_copy.total_packets = total_captured
            stats_copy.total_bytes = w_bytes
            stats_copy.tcp_packets = w_tcp
            stats_copy.udp_packets = w_udp
            stats_copy.icmp_packets = w_icmp
            stats_copy.dns_packets = w_dns
            stats_copy.arp_packets = w_arp
            stats_copy.other_packets = w_other
            stats_copy.protocols = proto_dist
        else:
            filtered_packets = all_recent[:150]
            proto_dist = dict(self.stats.protocols)
            top_convs = sorted(self._conversations.values(), key=lambda c: c["packets"], reverse=True)[:15]
            total_captured = self.stats.total_packets

        active_backend = self.capture_backend if self.capture_backend != "none" else detected_backend

        return PacketCaptureStatusResponse(
            is_capturing=self.is_capturing,
            stop_pending=self.stop_pending,
            session_status=self.session_status,
            supported=supported,
            capture_backend=active_backend,
            has_pcap_data=len(self._raw_packets) > 0,
            session_id=self.session_id,
            interface_name=override_iface or self.interface_name,
            max_packets=self.max_packets,
            protocol_filter=self.protocol_filter,
            bpf_filter=self.bpf_filter,
            window_seconds=window_seconds,
            total_captured=total_captured,
            stats=stats_copy,
            protocol_distribution=proto_dist,
            top_conversations=[ConversationSummary(**c) for c in top_convs],
            recent_packets=filtered_packets[:150],
            supported_interfaces=[],
            finalized=bool(self.session_id and not self.is_capturing),
            note=note_msg,
            error_message=self.last_error,
        )

    def get_status(self, window_seconds: Optional[int] = None, include_interfaces: bool = False) -> PacketCaptureStatusResponse:
        """Returns live capture status, protocol breakdown, top conversations, and optional windowed headers."""
        cap_tuple = self.detect_capture_capabilities()
        ifaces = self.get_supported_interfaces() if include_interfaces else []
        with self._lock:
            resp = self._build_status_locked(cap_tuple, window_seconds=window_seconds)
        resp.supported_interfaces = ifaces
        return resp


packet_analyzer = PacketAnalyzer()
