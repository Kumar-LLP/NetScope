# 📝 NetScope Changelog

All notable changes to the NetScope platform are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.1.0] - 2026-12-27

### 🐛 Fixed
- **SQLite Concurrency & Session Hygiene**: Enabled `PRAGMA busy_timeout=5000` in `database.py` to prevent write-lock errors under concurrent background monitoring; removed redundant session close and ensured DB rollback on port scan failures.
- **Socket & Discovery Lock Leak Fixes**: Closed UDP/TCP probe sockets reliably via context managers in `interfaces.py` and `gateway.py`; wrapped port-scan banner grabbing in `try/finally`; guarded `discover_devices()` in `try/finally` so `_active_session.status` can never stay stuck at `scanning`.
- **Presence & Device Schema Consistency**: Preserved `is_local_host` on IPv6 neighbor merges, updated `last_seen` only on fresh online evidence, added `category` filtering to `/api/devices/paginated`, and exposed `missed_scans`, `evidence_type`, and `ipv6_address` consistently across API responses.
- **Async Event Loop & WebSocket Fixes**: Offloaded blocking packet capability/status calls to worker threads in `endpoints.py`, populated `gateway_connected` in `/ws/network` telemetry, tracked background DB metric tasks safely, and removed the duplicate WebSocket connection in `TrafficAnalyticsPage.tsx`.
- **Windows Startup Script**: Updated `scripts/start-netscope.ps1` to auto-install missing frontend dependencies and terminate full child process trees via `taskkill /T /F /PID`.

### 🚀 Enhanced
- **Packet Tracker End-to-End**:
  - Added passive DNS response answer extraction (`dns_answers`) with bounded IP-to-hostname cache, offline IEEE OUI vendor enrichment (`src_vendor`/`dst_vendor`), and packet direction classification (`outbound`/`inbound`/`local`/`external`).
  - Added `POST /api/packets/clear` endpoint and frontend Clear, Pause/Resume live view, Direction filter, DNS query filter, and filtered CSV/JSON export controls.
  - Upgraded `PacketDetailDrawer.tsx` with direction badge, hostnames, vendors, DNS answers, and Copy/Export JSON actions.
- **Real-Time Network Topology (`Router <-> DNS <-> Internet`)**:
  - Upgraded `topology.py` to render the explicit hierarchical upstream path: `[Connected Devices] <-> [Local Router / Gateway] <-> [DNS Server(s)] <-> [Internet / WAN]`.
  - Added active DNS server probing (`probe_dns_server`) with per-server status/latency and WAN ICMP/TCP latency + packet loss indicators.
  - Upgraded `TopologyFlow.tsx` and `CustomNodes.tsx` with healthy/degraded/offline visual states, live `"X Connected to Router"` badge, upstream health summary bar, Reset Layout button, full `DeviceDetailDrawer.tsx` integration on device click, and dedicated Infrastructure Diagnostics panel on Router/DNS/Internet click.
- **Frontend API & Type Alignment**: Added shared `parseErrorMessage` helper in `api.ts` and synchronized TypeScript interfaces in `network.ts`.

---

## [2.0.0] - 2026-11-22

### 🚀 Added
- **Database Online Backup & Restore API (Part 2.2 & 14.9)**:
  - Atomic online snapshot creation using SQLite's native `sqlite3.Connection.backup()` to `backend/data/backups/`.
  - Non-blocking online snapshot creation without transaction locks while SQLite WAL mode is active.
  - Validated restore endpoint (`POST /api/database/restore`) with SQLite header verification (`SQLite format 3\x00`), `PRAGMA integrity_check` validation, and path traversal rejection.
  - Interactive backup management in Settings page with one-click snapshot creation, file size metadata, and restore controls.
- **Advanced Network Monitoring & Telemetry (Part 3)**:
  - **Network Jitter Calculation**: RFC 3550 statistical smoothing algorithm tracking variance in round-trip-time latency across consecutive telemetry cycles.
  - **Network Outage Detection & Duration Tracking**: Stateful tracking of connection drops, active outage state, total outage incidents, and last outage duration in seconds.
  - **Peak Bandwidth Detection**: Continuous capture of highest observed download and upload rates.
  - **Mathematical Health Scoring**: Refined 0-100 score algorithm factoring packet loss %, round-trip latency, jitter, and connection status.
- **Diagnostics Persistence & PTR Reverse Lookup (Part 6)**:
  - Introduced `TracerouteResultModel` to persist hop-by-hop traceroute execution records in the database.
  - Added dedicated historical query endpoints: `GET /api/diagnostics/ping/history`, `GET /api/diagnostics/dns/history`, and `GET /api/diagnostics/traceroute/history`.
  - Automatic PTR reverse pointer formatting (`dns.reversename.from_address`) when querying IP addresses against DNS resolvers.
- **Centralized Alert & Notification Dispatch Engine (Part 10)**:
  - Dedicated `AlertManager` service supporting Webhook dispatch (HTTP POST) and optional SMTP email dispatch.
  - Configurable operator notification preferences (Webhook URL, minimum severity filter, SMTP host/port) stored in `application_settings`.
  - Full alert management endpoints: `GET /api/alerts`, `POST /api/alerts/{id}/acknowledge`, `POST /api/alerts/{id}/resolve`, `GET /api/alerts/preferences`, `POST /api/alerts/preferences`, `POST /api/alerts/test`.
- **Real Hardware IPv6 Neighbor Discovery (Part 4)**:
  - Interrogates operating system IPv6 neighbor cache (`netsh interface ipv6 show neighbors` on Windows / `ip -6 neigh` on Linux).
  - Automatically identifies IPv6 link-local and global unicast addresses and routers on the local link.
- **Frontend NOC Polish & Resilience (Part 11)**:
  - Animated connection-loss banner displayed prominently across the main viewport on WebSocket disconnection.
  - Animated CSS loading skeletons for KPI metric cards to eliminate Cumulative Layout Shift (CLS).
  - Live Jitter, Peak Throughput, and Outage telemetry displayed in Overview dashboard.
  - New Backup Management and Notification Dispatch controls in Settings page.
- **Expanded Test Suite (53 Automated Tests - 100% Pass Rate)**:
  - Added test cases covering online backup/restore, traceroute persistence, diagnostic history endpoints, PTR reverse lookup, alert lifecycle/preferences, and overview jitter telemetry.
  - Verified 100% pass rate in ~32s on Windows 11 Enterprise.

---

## [1.4.0] - 2026-11-10

### 🚀 Added
- **Central Network Intelligence Correlation Engine**:
  - Implemented multi-domain correlation engine in `backend/app/intelligence/engine.py` consuming evidence from ARP discovery, traffic throughput, packet analysis, port diagnostics, DNS responses, and gateway state.
  - Generates strictly evidence-backed, explainable security events (`IntelligenceEventModel`) with categories, severity, confidence, affected hosts, explanations, and remediation recommendations.
  - Endpoints: `POST /api/intelligence/evaluate`, `GET /api/intelligence/events`, and `POST /api/intelligence/events/{event_id}/status`.
- **Persistent Device Observation & DHCP Tracking Model**:
  - Introduced `DeviceObservationModel` tracking device IP, MAC, interface, timestamp, discovery source, response status, and confidence.
  - Maintains complete observation history enabling IP conflict detection and seamless DHCP lease reassignment tracking.
- **Enterprise Anomaly Management Lifecycle**:
  - Separated evaluation (`POST /api/security/anomalies/evaluate`) from listing (`GET /api/security/anomalies` active vs `GET /api/security/anomalies/history`).
  - Added operational lifecycle management: `POST /api/security/anomalies/{id}/acknowledge` and `POST /api/security/anomalies/{id}/resolve` with optional audit notes.
  - Sliding-window baseline derivation from database metrics, alert suppression for duplicate occurrences, and persistent threshold tuning via `application_settings`.
- **Packet Capture Driver Inspection & Session History**:
  - Genuine driver validation detecting Npcap on Windows (WinPcap API) and raw socket privileges on Linux; graceful degradation to zero-admin layer-3 mode with user-friendly notices.
  - Continuous loop packet capture with thread-safe atomic counters and graceful thread termination.
  - Persistent capture session tracking in `packet_capture_sessions` table with duration, protocol distributions, and bytes.
  - UI displays live driver capability notices and searchable session history table.
- **Granular Multi-Tier Data Retention Cleanup**:
  - Enhanced `POST /api/history/cleanup` supporting distinct retention periods: time-series metrics (7 days default), ping/DNS diagnostics (14 days), discovery scans and observations (30 days), and resolved security records (90 days).
- **Client-Isolated High-Performance WebSocket Streaming**:
  - Isolated WebSocket client queues bounded to `maxsize=10` with dedicated async sender tasks in `TrafficMonitor`, guaranteeing slow UI clients never block or lag other subscribers.
- **Expanded Regression Test Suite (47 Automated Tests - 100% Pass Rate)**:
  - Added programmatic Alembic upgrade test verifying 15 tables from an empty database.
  - Added regression tests for packet capture driver checks, port scan status persistence, offline device reconciliation, observation model DHCP tracking, anomaly lifecycle, central intelligence evaluation, and queue isolation.

### 🛡️ Security Hardened
- **Authoritative Alembic Migrations**:
  - Replaced empty migration with a real, idempotent initial base migration (`577e827427ad`) and incremental migration (`2ca1594d866b`).
  - Programmatic migrations executed on application startup via `run_alembic_migrations()`, removing conflicting runtime table creation.
- **Port Scan History Status Integrity**:
  - Accurately persists actual scan outcomes (`completed`, `partial`, `timed_out`) into `network_scans.status`.
- **Security Auditor & Heuristic Accuracy**:
  - Corrected Rule SEC-001 (Gateway MAC divergence) confidence to `high`, explicitly documenting the distinction between MAC divergence observation and underlying cause (ARP poisoning vs legitimate AP roaming/router replacement).
  - Corrected Rule SEC-003 (DNS Transport Security): Resolver IP address (e.g., 1.1.1.1) is no longer claimed as proof of transport encryption; explicitly warns of standard OS UDP port 53 plaintext transport exposure.
- **Throughput Unit Mathematical Precision**:
  - Standardized all bandwidth formulas across anomaly detection: explicit calculations for Kilobytes per second (`KB/s`), Megabytes per second (`MB/s`), and Megabits per second (`Mbps`).
- **Discovery Offline Reconciliation**:
  - Enforced that existing inventory hosts are only reconciled offline if a discovery sweep completes cleanly with status `completed`, preventing aborted or partial scans from causing false offline alerts.
- **Database Persistence Error Propagation**:
  - Removed swallowed exceptions across security auditing, anomaly detection, and packet capture persistence, raising explicit HTTP 500 errors on database failure.

---

## [1.3.0] - 2026-11-10

### 🚀 Added
- **Packet & Protocol Inspection Engine**:
  - Non-invasive network layer telemetry with opt-in capture.
  - Zero payload capture policy guaranteeing user privacy.
  - Real-time protocol distribution breakdown (TCP, UDP, ICMP, DNS, Other) and recent flows stream.
  - Graceful fallback for non-elevated user mode on Windows 11.
- **Rule-Based Network Anomaly Detection**:
  - Heuristic detection for sudden bandwidth spikes, gateway MAC alterations, packet loss surges, and unknown device bursts.
  - Tunable detection thresholds endpoint (`POST /api/security/anomalies/tune`).
- **Interactive Beginner Learning Center**:
  - Structured educational modules covering IP addressing, MAC/OUI, default gateway, DNS, subnets, latency, and TCP ports.
  - Integrated into slide-out drawer linked to live NetScope telemetry metrics.
- **Server-Side Device Inventory Pagination**:
  - `GET /api/devices/paginated` supporting server-side filtering by search query, status, vendor, category, and sorting.
- **Automated Database History Retention Pruning**:
  - `POST /api/history/cleanup` endpoint to prune metrics and diagnostics older than configurable retention threshold.
- **Extended Test Suite**:
  - Expanded automated test suite to 36 test cases with 100% pass rate.

### 🛡️ Security Hardened
- **Gateway Baseline Correspondence Enforcement**:
  - Enforced strict correspondence between supplied baseline MAC and detected gateway MAC, preventing arbitrary baseline confirmation.
  - Added explicit HTTP 503 and 502 handling for gateway reachability failures.
- **Port Scanner Partial Results Preservation**:
  - Preserved genuine completed port states (`open`, `closed`) upon timeout expiration, eliminating synthetic overwriting.
- **Subnet Mathematical Boundary Calculation**:
  - Replaced naive string `.endswith(".255")` filtering with exact mathematical network/broadcast address evaluation.
- **Database Transaction Exception Handling**:
  - Eliminated silent transaction rollback masking, returning explicit HTTP 500 on database write failure.
- **Authoritative Alembic Migrations**:
  - Bound Alembic configuration to absolute database paths, enabling headless migrations from any working directory.
  - Eliminated silent exception suppressing in database startup migrations.

---

## [1.2.0] - 2026-11-09

### 🚀 Added
- Dynamic code splitting using `React.lazy()` and `Suspense` for sub-second dashboard rendering.
- Offline IEEE OUI MAC vendor database with thousands of manufacturer prefixes.
- Interactive React Flow topology graph with custom node types and draggable layout.
- Real-time WebSocket streaming at 1Hz (`/ws/network`).

### 🛡️ Security Hardened
- Implemented Spreadsheet Formula Injection (CWE-1236) sanitization across CSV exports.
- Enforced strict localhost binding (`127.0.0.1`) and origin CORS policy.
- Added DNS rebinding protection and target IP pinning in TCP port scanner.

---

## [1.0.0] - 2026-11-08

### 🚀 Initial Release
- Hardware bandwidth telemetry and ICMP latency monitoring via `psutil`.
- Non-elevated subnet device discovery via ARP cache and TCP socket probes.
- Diagnostic ping, DNS resolver, traceroute, and IPv4 subnet calculator.
- SQLite WAL mode persistence with SQLAlchemy ORM.
