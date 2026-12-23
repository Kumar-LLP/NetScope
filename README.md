<div align="center">

<img src="frontend/public/overview-header.jpg" alt="Earth at night" width="100%" />

# NetScope

**Live Home-Network Monitor & Cybersecurity Diagnostics Platform**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://typescriptlang.org)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_CSS-3-06B6D4?style=flat-square&logo=tailwindcss&logoColor=white)](https://tailwindcss.com)
[![Platforms](https://img.shields.io/badge/OS-Windows%2011%20%7C%20Linux%20%7C%20macOS-475569?style=flat-square)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)

See which devices are on your Wi-Fi in real time, explore a live network topology, trace how packets travel hop-by-hop, and run local diagnostics — with **real measurements only** and **no admin rights required** for discovery or traceroute.

[Features](#features) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Security](#security--privacy) · [Testing](#testing) · [Limitations](#known-limitations) · [Docs](#documentation)

</div>

---

> **Important:** Real LAN device discovery requires running the NetScope **backend** directly on a computer connected to your Wi-Fi or Ethernet network. A cloud host (such as Vercel) cannot see your home LAN, and Docker's default bridge network sees only the container network.

---

## Features

| Module | What it does |
| :--- | :--- |
| **Network Overview** | Live health score, default gateway & MAC, local/public IP, DNS servers, real-time throughput chart, RFC 3550 jitter, outage counters, and deduplicated physical device counts (`online` / `stale` / `offline`). |
| **Live Network Topology** | Interactive React Flow graph centered on your gateway router with radial rings, stable MAC-based node IDs, dual-stack (IPv4 + IPv6) deduplication, preserved dragged positions, search/status filtering, inline rename & trust actions, live `"last scanned Xs ago"`, and Pause/Resume controls. |
| **Real-Time Device Presence** | Background monitor rescans your active subnet every 20 seconds (configurable) using a shared lock with manual scans. Pushes `device_joined`, `device_left`, `device_updated`, and `presence_status` events over `/ws/network` with reconnect resync and toast notifications. |
| **Packet Tracer** | Visualizes real `tracert` / `traceroute` hops (`This Computer → Gateway → Hops → Destination`) with Play / Pause / Step / Replay controls, honest `"no reply"` labels for silent hops, IPv6 parsing, `prefers-reduced-motion` support, and an **Educational** side panel (DNS, ARP/next hop, TTL, ICMP) separated from measured data. |
| **Device Discovery** | Safe, bounded (max `/24`) IPv4/IPv6 discovery with cross-platform neighbor parsing (`arp -a` on Windows, `ip neigh show` on Linux, `arp -an` on macOS), per-OS ping timeouts/retries, pagination, custom naming, trust tagging, notes, and CSV/JSON export. |
| **Offline Vendor & Privacy MAC Detection** | Uses Scapy's bundled offline IEEE/Wireshark `manuf` database (50,000+ prefixes; zero online lookups per device). Randomized / locally administered unicast MACs are labeled **`Private Wi-Fi address`**. |
| **Diagnostic Suite** | ICMP Ping with per-OS timeout flags, multi-record DNS lookup (`A`, `AAAA`, `MX`, `NS`, `CNAME`, `TXT`, `SOA`, automatic `PTR`), hop-by-hop Traceroute with history, IPv4/IPv6 CIDR calculator, and 4-tier connectivity benchmark. |
| **Port Diagnostics** | Controlled, authorized TCP connect scanner with target ownership confirmation, DNS rebinding protection with resolved-IP pinning, service banners, partial-result preservation on timeout, and accurate scan status persistence. |
| **Traffic & Packet Analytics** | Real-time bandwidth charts from `psutil` plus opt-in Scapy/raw-socket packet inspection (L2/L3/L4/L7 metadata, BPF allowlist filtering, `/ws/packets` stream, `.pcap` export/upload, and offline `.pcap` inspection when unprivileged). |
| **Security Insights & Anomalies** | Evidence-based heuristics for gateway MAC changes (with strict MAC validation & baseline confirmation), IP conflicts, exposed cleartext ports, dynamic anomaly thresholds, lifecycle tracking (`active` / `acknowledged` / `resolved`), and multi-domain intelligence correlation. |
| **CLI Companion (`cli_sniffer.py`)** | Standalone terminal packet analyzer using `scapy` and `rich` with `--interface`, `--filter`, `--count`, `--output`, and offline `--read-pcap` support. |
| **Backups & Persistence** | SQLite in WAL mode managed authoritatively by **Alembic** migrations, online hot backups (`sqlite3.backup()`), integrity-checked restore with path traversal protection, and configurable retention cleanup. |

### Evidence-Based Presence Rules
Both manual scans and the 20-second background presence monitor share the same reconciliation logic:
- **`online`**: Confirmed by fresh evidence (probe reply, neighbor entry in `REACHABLE`/`DELAY`/`PROBE` state, or the local host itself).
- **`stale`**: Present only in an old ARP/neighbor cache entry without a fresh reply.
- **`offline`**: Marked offline **only after 3 consecutive completed scans** without evidence. Partial, stopped, timed-out, or failed scans never increment missed counts or mark devices offline.

---

## Architecture

```text
+-------------------------------------------------------------------+
|         Frontend — React 18 · TypeScript · Vite · Tailwind        |
|  Overview · Discovery · Topology · Packet Tracer · Diagnostics    |
|  Ports · Traffic Analytics · Security · Scan History · Settings   |
+---------------------+-------------------------+-------------------+
                      | REST (/api/*)           | WebSocket
                      |                         | /ws/network
                      v                         | /ws/packets
+-------------------------------------------------------------------+
|               Backend — Python · FastAPI · asyncio                |
|  - Traffic Monitor (psutil delta loop + bounded client queues)    |
|  - Presence Monitor (20s subnet loop + shared scan_lock)          |
|  - Cross-Platform Discovery (ARP / ip neigh / NDP + TCP/ICMP)     |
|  - Offline OUI Vendor Resolver (Scapy MANUFDB + LAA detection)    |
|  - Diagnostics (Ping, DNS, Traceroute, CIDR, Connectivity)        |
|  - Authorized Port Scanner (DNS-pinned TCP connect)               |
|  - Security Auditor, Anomaly Detector & Intelligence Engine       |
|  - Opt-In Packet Analyzer (Scapy / raw socket / offline .pcap)    |
+-------------------------------------------------------------------+
                                  |
                                  v
              SQLite (WAL mode) + Alembic Migrations
```

---

## Quick Start

### Prerequisites
- **Python 3.10+**
- **Node.js 18+** with `npm`
- **Windows 11**, **Linux**, or **macOS** (no admin/root required for discovery, topology, or traceroute)

### Windows 11 (One-Command Startup)
```powershell
.\scripts\start-netscope.ps1
```

### Manual Setup (All Platforms)

#### 1. Backend
```powershell
cd backend
python -m venv .venv
# Windows:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
API docs are available at `http://127.0.0.1:8000/docs`. Database migrations apply automatically via Alembic on startup.

#### 2. Frontend
```powershell
cd frontend
npm install
npm run dev
```
Open **`http://localhost:5173`**.

*(On Windows PowerShell, use `npm.cmd` if script execution policy blocks `npm`.)*

#### 3. Standalone CLI Packet Sniffer
```powershell
cd backend
# Offline .pcap inspection (no elevated privileges needed)
.\.venv\Scripts\python.exe cli_sniffer.py --read-pcap capture.pcap

# Live capture (requires Npcap on Windows, or sudo / CAP_NET_RAW on Linux/macOS)
.\.venv\Scripts\python.exe cli_sniffer.py --interface "Wi-Fi" --filter "tcp port 443" --count 50 --output capture.pcap
```

---

## Security & Privacy

- **Loopback-only by default**: Backend binds to `127.0.0.1:8000` with explicit CORS allowlists, methods, and headers.
- **Authorized local scope only**: Discovery rejects public WAN ranges and oversized subnets (`> /24`). Port scanning enforces server-side scope validation, target confirmation, and **DNS rebinding protection** (validates resolved A/AAAA records and pins the numeric IP for connection).
- **No shell injection**: OS commands (`ping`, `tracert`, `traceroute`, `arp`, `ip`, `route`, `ndp`, `netsh`) always execute with tokenized argument lists and strict target sanitization.
- **Safe exports & backups**: CSV exports neutralize spreadsheet formula injection (CWE-1236). Database restores validate filenames against path traversal, verify SQLite magic headers, and run `PRAGMA integrity_check`.
- **Packet capture privacy**: Capture is strictly opt-in, exposes privilege/driver status via `/api/health`, keeps packet header/Hex/ASCII inspection in a bounded in-memory ring buffer, and never persists packet payloads into SQLite session tables.
- **Standard response headers**: Sets `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.

---

## Testing

Backend tests use isolated temporary SQLite databases upgraded through Alembic (never touching `backend/data/netscope.db`):

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -q
```

Frontend type-check and production build:

```powershell
cd frontend
npm run build
```

### Latest Verified Results
- **Backend tests**: `87 passed in 34.49s` (`test_api.py`, `test_phase1_regressions.py`, `test_phase2_presence.py`, `test_phase3_tracer.py`)
- **Frontend build**: `tsc && vite build` passed (`✓ 2131 modules transformed`)
- **Live Windows 11 traceroute**: Verified against `1.1.1.1` (6 hops, real RTTs) and unreachable `192.0.2.1` (stops without fabricating a destination reply)
- **Live Windows 11 Overview UI**: Verified against live backend (`1280×820`) with real Wi-Fi metrics and NASA header overlay

---

## Known Limitations

- **OS runtime coverage**: Linux (`ip neigh`, `traceroute`) and macOS (`arp -an`, `route -n get default`, `ndp -an`, `ping -W` ms) parsing is verified with unit tests against sample outputs, **not yet tested on physical Linux or macOS hardware**.
- **Network visibility**: Guest networks, AP client isolation, sleeping phones in Wi-Fi power-save mode, and VPNs can hide devices from local scans. Your router's admin page is the authoritative reference.
- **Live packet capture**: Requires Npcap (WinPcap-compatible mode) on Windows or `CAP_NET_RAW`/root on Linux/macOS. Without it, live capture is honestly marked unavailable while discovery, topology, diagnostics, traceroute, and offline `.pcap` inspection continue working normally.
- **Untested live scenarios**: End-to-end physical phone join/leave timing, real Npcap live sniffing, and pixel-level 360px/390px mobile emulation across every secondary page have not yet been executed in this environment.
- **Dependencies**: Recharts v2 emits a deprecation warning on build; kept as-is to avoid unrequested major upgrades.

---

## Documentation

| Document | Description |
| :--- | :--- |
| [INSTALLATION.md](INSTALLATION.md) | Detailed setup instructions |
| [USER_GUIDE.md](USER_GUIDE.md) | Feature walkthrough and workflows |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System and module design |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | REST and WebSocket endpoint reference |
| [DATABASE.md](DATABASE.md) | SQLite schema, Alembic migrations, and backups |
| [SECURITY.md](SECURITY.md) / [SECURITY_AUDIT.md](SECURITY_AUDIT.md) | Security model and audit history |
| [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | Known platform and scope boundaries |
| [TESTING.md](TESTING.md) | Testing guide |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contribution guidelines |

---

## Credits & License

- **Overview header photo**: *Earth at night* by **NASA** on [Unsplash](https://unsplash.com/photos/photo-of-outer-space-Q1p7bh3SHj8) ([Unsplash License](https://unsplash.com/license)).
- **License**: Released under the [MIT License](LICENSE).
