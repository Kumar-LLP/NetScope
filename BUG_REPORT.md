# NetScope — Bug and Defect Catalog

**Document Version**: 2.0.0  
**Project**: NetScope – Network Intelligence & Cybersecurity Monitoring Platform  
**Target Environment**: Windows 11 Enterprise (64-bit) / Linux Ubuntu 22.04+  
**Classification**: Software Quality Assurance & Bug Register  

---

## 1. Overview

This document maintains a complete catalog of identified bugs, functional gaps, and their remediations across NetScope backend, database, network monitoring, and user interface modules. Each finding includes a unique Finding ID, file location, component, problem description, severity, reproduction steps, root cause, recommended fix, verification method, and current status.

---

## 2. Active Bug Register & Remediations

### BUG-01: Missing Database Persistence for Traceroute Diagnostics
- **Finding ID**: `BUG-01`
- **File Location**: `backend/app/api/endpoints.py`, `backend/app/models/entities.py`
- **Function / Component**: `traceroute_endpoint()` / `TracerouteResponse`
- **Severity**: Medium
- **Problem Description**: Unlike Ping (`PingResultModel`) and DNS (`DNSResultModel`), traceroute executions via `POST /api/diagnostics/traceroute` were not persisted to the relational database. As a result, network engineers could not audit historical routing paths or track route flapping over time.
- **Reproduction Steps**:
  1. Send `POST /api/diagnostics/traceroute` with target `1.1.1.1`.
  2. Inspect database tables. No table or records exist for traceroute execution history.
- **Root Cause**: `TracerouteResultModel` was omitted from `entities.py`, and `traceroute_endpoint` simply returned the Pydantic schema without adding an entity to the SQLAlchemy `AsyncSession`.
- **Recommended Fix**:
  1. Define `TracerouteResultModel` in `entities.py` with columns for target, total hops, status, hop JSON, and timestamp.
  2. Create an Alembic migration or table initialization.
  3. Update `traceroute_endpoint` in `endpoints.py` to persist `TracerouteResultModel`.
- **Verification Method**: Execute traceroute test in `test_api.py` and query database to confirm row insertion.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-02: Missing History Query Endpoints for Network Diagnostics
- **Finding ID**: `BUG-02`
- **File Location**: `backend/app/api/endpoints.py`
- **Function / Component**: `GET /api/diagnostics/{tool}/history`
- **Severity**: Low
- **Problem Description**: Although Ping and DNS executions are logged into `ping_results` and `dns_results`, there were no REST endpoints to query these historical diagnostic runs.
- **Reproduction Steps**:
  1. Query `GET /api/diagnostics/ping/history` or `GET /api/diagnostics/dns/history`.
  2. Backend returns `404 Not Found`.
- **Root Cause**: Endpoints were not implemented in the API router.
- **Recommended Fix**: Implement `GET /diagnostics/ping/history`, `GET /diagnostics/dns/history`, and `GET /diagnostics/traceroute/history` with pagination and target filtering.
- **Verification Method**: Automated integration test querying historical diagnostic logs.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-03: Lack of Jitter Calculation in Traffic Monitoring Telemetry
- **Finding ID**: `BUG-03`
- **File Location**: `backend/app/monitoring/traffic.py`
- **Function / Component**: `TrafficMonitor.start_loop()`
- **Severity**: Medium
- **Problem Description**: Real-time telemetry provided latency (ms) and packet loss (%), but omitted Network Jitter (statistical variance in latency). Jitter is essential for diagnosing VoIP, streaming, and gaming link degradation.
- **Reproduction Steps**:
  1. Connect to WebSocket `/ws/network`.
  2. Inspect emitted telemetry frames. Jitter field is absent.
- **Root Cause**: Latency measurement logic recorded individual ICMP RTTs but did not calculate statistical variance between successive samples.
- **Recommended Fix**: Implement RFC 3550 standard jitter calculation ($J = J_{prev} + (|D| - J_{prev}) / 16$) maintaining a rolling buffer of consecutive latency samples, and include `jitter_ms` in `TelemetryMessage` and `OverviewResponse`.
- **Verification Method**: Verify WebSocket telemetry emissions include positive floating-point `jitter_ms`.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-04: Network Outage Duration Tracking Absent from Telemetry State
- **Finding ID**: `BUG-04`
- **File Location**: `backend/app/monitoring/traffic.py`
- **Function / Component**: `TrafficMonitor`
- **Severity**: Medium
- **Problem Description**: When connectivity dropped (`is_connected = False`), the system reported offline status but did not calculate or track the duration of the outage or cumulative outage occurrences.
- **Reproduction Steps**:
  1. Disconnect network cable or block DNS/gateway traffic.
  2. Observe `traffic_monitor.history`. Only instant boolean status is captured; outage start time and elapsed outage seconds are not computed.
- **Root Cause**: Lack of stateful outage tracking variables in `TrafficMonitor.__init__`.
- **Recommended Fix**: Add `is_in_outage`, `outage_start_time`, `total_outage_events`, and `last_outage_duration_seconds` to `TrafficMonitor`. Emit outage stats in overview and telemetry payloads.
- **Verification Method**: Unit test simulating connectivity drop and verifying calculated outage duration.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-05: DNS PTR Reverse Lookup Fails on Raw IP Input
- **Finding ID**: `BUG-05`
- **File Location**: `backend/app/network/diagnostics.py`
- **Function / Component**: `run_dns_lookup()`
- **Severity**: Low
- **Problem Description**: Performing a PTR lookup with an IP address (e.g. `8.8.8.8`) fails with `nxdomain` because `dnspython` expects the reverse pointer zone name format (e.g. `8.8.8.8.in-addr.arpa`).
- **Reproduction Steps**:
  1. Execute `run_dns_lookup("8.8.8.8", "PTR")`.
  2. Resolver returns `nxdomain` because `8.8.8.8` is not a valid FQDN domain name.
- **Root Cause**: Lack of automatic reverse name conversion (`dns.reversename.from_address`) for PTR queries.
- **Recommended Fix**: In `run_dns_lookup`, if `r_type_clean == "PTR"` and target is an IP address, automatically format target using `dns.reversename.from_address(domain)`.
- **Verification Method**: Test `run_dns_lookup("1.1.1.1", "PTR")` and verify `one.one.one.one` is returned.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-06: Missing Database Online Backup and Restore API
- **Finding ID**: `BUG-06`
- **File Location**: `backend/app/core/database.py`, `backend/app/api/endpoints.py`
- **Function / Component**: Database Management API
- **Severity**: High
- **Problem Description**: Administrators had no programmatic or automated mechanism to create atomic snapshots of the SQLite database or restore from backups without shutting down the application.
- **Reproduction Steps**:
  1. Attempt to trigger backup via API. No endpoint exists.
- **Root Cause**: Omission of backup/restore management endpoints.
- **Recommended Fix**: Implement `POST /api/database/backup` using SQLite's native `sqlite3.Connection.backup()` API to write non-blocking atomic snapshots to `backend/data/backups/`, and `POST /api/database/restore` with strict SQLite header validation.
- **Verification Method**: Trigger backup endpoint, verify generated `.db` file integrity with `sqlite3` PRAGMA integrity check, and test restore.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-07: Centralized Alert Notification Dispatcher Missing
- **Finding ID**: `BUG-07`
- **File Location**: `backend/app/alerts/manager.py` (new module)
- **Function / Component**: Alert & Notification Engine
- **Severity**: High
- **Problem Description**: High-severity cybersecurity anomalies and intelligence events were recorded in the database, but operators had no mechanism to configure webhook or email notifications.
- **Reproduction Steps**:
  1. Trigger critical security event (e.g. Gateway MAC divergence).
  2. Event is logged, but external operators are not alerted.
- **Root Cause**: Alert notification dispatch service had not been implemented.
- **Recommended Fix**: Create `backend/app/alerts/manager.py` with Webhook dispatch (HTTP POST) and optional SMTP notification dispatch, backed by configurable notification preferences in `application_settings`.
- **Verification Method**: Trigger test alert and verify mock webhook receipt.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

### BUG-08: Frontend Lacks Main Viewport Connection-Loss Banner
- **Finding ID**: `BUG-08`
- **File Location**: `frontend/src/components/layout/Layout.tsx`
- **Function / Component**: `Layout`
- **Severity**: Medium
- **Problem Description**: When the backend server is stopped or WebSocket connection drops, only a small badge in the topbar changes color. The user receives no clear banner indicating that displayed live data is stale.
- **Reproduction Steps**:
  1. Stop backend uvicorn process.
  2. Dashboard displays stale telemetry without a prominent banner.
- **Root Cause**: Topbar badge had indicator, but layout lacked an alert banner over the main content area.
- **Recommended Fix**: Insert an animated warning banner at the top of the main content container in `Layout.tsx` whenever `!isConnected`.
- **Verification Method**: Simulate WebSocket drop and verify alert banner visibility.
- **Status**: Identified (Scheduled for Implementation in Phase 2).

---

## 3. Previously Resolved Bugs (Archived Register)

| Bug ID | Component | Summary | Resolution | Verified |
| :--- | :--- | :--- | :--- | :---: |
| **PREV-01** | `alembic/env.py` | Alembic empty initial migration | Replaced with full 14-table schema migration; sync URL dynamically loaded | Yes |
| **PREV-02** | `network/packet_analysis.py` | Scapy capability crash without Npcap | Implemented hardware driver probe (`wpcap.dll`); graceful fallback | Yes |
| **PREV-03** | `network/ports.py` | Port scan history partial status | Persisted `partial`, `timed_out`, and `completed` status flags in DB | Yes |
| **PREV-04** | `security/auditor.py` | Swallowed database persistence exceptions | Removed silent exception suppression; logged errors with stack trace | Yes |
| **PREV-05** | `network/discovery.py` | Discovery offline marking reconciliation | Subnet-aware reconciliation: only marks offline if 100% of target subnet completed | Yes |
| **PREV-06** | `monitoring/traffic.py` | WebSocket slow client backpressure | Added client-isolated bounded queues (`asyncio.Queue(maxsize=10)`) | Yes |
| **PREV-07** | `network/ports.py` | Port scan DNS rebinding vulnerability | Resolved-IP pinning; validated target against local interface subnets | Yes |
| **PREV-08** | `api/endpoints.py` | CSV Formula injection risk | Sanitized values starting with `=`, `+`, `-`, `@` with single-quote prefix | Yes |

---

## 4. Verification & Testing Strategy

Each newly registered bug will have a dedicated regression test added to `backend/tests/test_api.py`. No bug is marked as closed until verified by automated tests and confirmed via manual execution on Windows 11.
