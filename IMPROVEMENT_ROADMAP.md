# NetScope — Phased Engineering & Capability Improvement Roadmap

**Document Version**: 2.0.0  
**Project**: NetScope – Network Intelligence & Cybersecurity Monitoring Platform  
**Target Environment**: Windows 11 Enterprise (64-bit) / Linux Ubuntu 22.04+  
**Classification**: Engineering Roadmap & Implementation Plan  

---

## 1. Executive Summary

Following the comprehensive source code and security audit of NetScope, this roadmap defines a prioritized, multi-phase engineering plan. The objective is to elevate NetScope from a capable diagnostic tool into an enterprise-grade Network Intelligence, Protocol Analysis, and Cybersecurity Monitoring Platform.

All improvements adhere strictly to NetScope's core engineering constraints:
1. **Zero Mock Data**: 100% of metrics must originate from genuine hardware adapters, OS sockets, or ICMP echoes.
2. **Strict Authorization**: Never scan unauthorized networks or external WAN.
3. **Loopback First**: Safe default binding to `127.0.0.1`.
4. **Backward Compatibility**: Preserve existing tables, API contracts, and user data.

---

## 2. Phased Engineering Plan

### Phase 1: Core Technical Enhancements & Gaps Remediation
**Target Horizon**: Immediate (Current Sprint)  
**Focus Areas**: Database Resilience, Telemetry Accuracy, Diagnostic Persistence, Notification Engine.

1. **Database Online Backup & Restore API (Part 2.2 & 14.9)**:
   - Implement `POST /api/database/backup`: triggers non-blocking online SQLite backup via `sqlite3.Connection.backup()` to `backend/data/backups/`.
   - Implement `POST /api/database/restore`: restores from a validated backup file with SQLite header verification.
   - Implement `GET /api/database/backups`: lists available backup archives with file size and timestamp metadata.
2. **Advanced Network Monitoring & Telemetry (Part 3)**:
   - Implement **Network Jitter Calculation** (RFC 3550 statistical latency variance) in `TrafficMonitor`.
   - Implement **Outage Detection & Duration Tracking**: track connectivity drop timestamps, duration of last outage, and total outage occurrences.
   - Implement **Peak Bandwidth Detection**: capture peak download and peak upload throughput records.
   - Refine **Network Performance Scoring Algorithm** incorporating latency, packet loss, and jitter.
   - Expose jitter, outage stats, and peak bandwidth in `OverviewResponse` and `TelemetryMessage`.
3. **Diagnostics Persistence & PTR Reverse Lookup (Part 6)**:
   - Add `TracerouteResultModel` to `backend/app/models/entities.py` to persist traceroute test audits.
   - Create Alembic migration or automated table schema sync for traceroute history.
   - Implement `GET /api/diagnostics/ping/history`, `GET /api/diagnostics/dns/history`, and `GET /api/diagnostics/traceroute/history`.
   - Enhance `run_dns_lookup()`: automatically convert raw IP addresses to reverse pointer notation (`dns.reversename.from_address`) when querying PTR records.
4. **Centralized Alert & Notification Dispatcher (Part 10)**:
   - Build `backend/app/alerts/manager.py` supporting Webhook dispatch (HTTP POST) and optional SMTP notification dispatch.
   - Expose alert preferences management under `/api/alerts/preferences` and `/api/alerts/test`.

---

### Phase 2: Device Intelligence & IPv6 Neighbor Discovery
**Target Horizon**: Immediate (Current Sprint)  
**Focus Areas**: Protocol Expansion, Subnet Mapping.

1. **IPv6 Neighbor Discovery (Part 4)**:
   - Interrogate OS IPv6 neighbor cache (`Get-NetNeighbor -AddressFamily IPv6` on Windows / `ip -6 neigh` on Linux).
   - Ingest IPv6 link-local and global unicast addresses into device inventory and observation history.
2. **Duplicate IP Conflict Telemetry**:
   - Explicitly correlate multiple distinct MAC addresses claiming identical IP addresses and trigger `NETINT-IPCONF-01` intelligence events.
3. **Device Inventory CSV/JSON Export**:
   - Ensure comprehensive export endpoints for inventory and historical audits.

---

### Phase 3: Interactive Topology Evolution & State Comparison
**Target Horizon**: Current Sprint  
**Focus Areas**: Visualization, Node Movements.

1. **Topology State Comparison (Part 5)**:
   - Calculate historical status indicators: `new` (discovered in last 24h), `stable`, `offline`, or `departed`.
   - Distinguish gateway, local host, switches, and edge workstations with dedicated visual badges.
2. **Device Drawer Details**:
   - Ensure clicking a node displays comprehensive diagnostic details, observed open ports, and security findings.

---

### Phase 4: Frontend UI/UX Refinement & Reliability
**Target Horizon**: Current Sprint  
**Focus Areas**: Resilience, Responsive Feedback.

1. **Connection-Loss Warning Banner (Part 11)**:
   - Render an animated warning banner in `Layout.tsx` whenever `!isConnected`, alerting the operator that telemetry is attempting to reconnect.
2. **Loading Skeletons & Empty States**:
   - Add CSS animated skeletons for metrics cards and tables during initial data fetching.
   - Provide informative empty states for search queries and filter results.
3. **Keyboard Accessibility**:
   - Retain and verify global `Ctrl+K` search modal and tab focus order.

---

### Phase 5: Verification, Quality Assurance & GitHub Release
**Target Horizon**: Final Sprint Deliverable  
**Focus Areas**: Regression Testing, Documentation, Release.

1. **Comprehensive Regression Test Suite**:
   - Add automated test cases for all new endpoints (`/api/database/backup`, `/api/database/restore`, `/api/diagnostics/ping/history`, `/api/alerts/preferences`, jitter telemetry, IPv6 discovery).
   - Validate 100% test pass rate.
2. **Documentation Modernization**:
   - Update `README.md`, `INSTALLATION.md`, `API_DOCUMENTATION.md`, `ARCHITECTURE.md`, `DATABASE.md`, `SECURITY.md`, `TESTING.md`, `USER_GUIDE.md`, `CHANGELOG.md`, `KNOWN_LIMITATIONS.md`.
3. **Final Engineering Report**:
   - Author `NETSCOPE_FINAL_ENGINEERING_REPORT.md` providing exact test outputs and deployment verification.
