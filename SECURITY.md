# Security Policy

## Supported Versions
NetScope actively maintains security patches for the following versions:

| Version | Supported |
| :--- | :--- |
| 2.0.x | :white_check_mark: Yes (Current Production Release) |
| 1.4.x | :white_check_mark: Yes |
| < 1.4 | :x: No |

---

## Defensive Engineering Architecture
NetScope is strictly designed as an observability, diagnostic, and cybersecurity auditing tool. It is engineered with defense-in-depth principles:

1. **Non-Elevated Privilege Safe Operations**: Standard dashboard operations run with ordinary user permissions on Windows 11 and Linux without requiring administrative or root rights.
2. **Strict Loopback Binding**: Binds strictly to `127.0.0.1` by default, preventing unauthorized external access.
3. **Explicit Port Scan Authorization & IP Pinning**: The backend enforces server-side authorization confirmation and pins resolved target IPs to prevent DNS rebinding attacks.
4. **Zero Shell Interpolation**: All external process invocations (`ping`, `tracert`, `traceroute`, `arp`, `netsh`) use tokenized argument arrays via Python's `subprocess.run(["cmd", "arg"])` with `shell=True` strictly forbidden.
5. **Zero Traffic Payload Capture**: NetScope only inspects performance counters and protocol headers. It never captures, inspects, or stores private plaintext application payload packets or credentials.
6. **CWE-1236 Spreadsheet Formula Injection Defense**: All exported CSV files neutralize formula trigger characters (`=`, `+`, `-`, `@`) with safe quote escaping.
7. **Path Traversal Protection**: Database backup and restore operations strictly validate filenames, preventing directory traversal attacks.

---

## Reporting a Vulnerability
If you discover a potential security vulnerability within NetScope, please do not file a public issue on GitHub. Instead, report it privately to the maintainers at `security@netscope-project.org`. We strive to acknowledge reports within 48 hours and provide a coordinated disclosure timeline.
