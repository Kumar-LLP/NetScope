import ipaddress
import math
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.schemas.network import (
    TopologyNode,
    TopologyEdge,
    TopologyResponse,
    TopologyNodeData,
    DNSServerProbe,
    DeviceSchema,
)
from app.network.interfaces import get_active_interface_ip, get_active_subnet
from app.network.gateway import (
    get_default_gateway,
    get_gateway_mac,
    get_dns_servers,
    check_internet_connectivity,
    check_gateway_connectivity,
    measure_tcp_connect_latency,
    probe_dns_server,
)


def _stable_device_node_id(dev: DeviceSchema) -> str:
    """Stable React Flow node ID derived from normalized MAC, falling back to IP."""
    if dev.mac:
        hex_mac = re.sub(r"[^0-9a-fA-F]", "", dev.mac).lower()
        if len(hex_mac) == 12:
            return f"node-mac-{hex_mac}"
    safe_ip = re.sub(r"[^0-9a-fA-F.:_-]", "_", dev.ip)
    return f"node-ip-{safe_ip}"


def _edge_style_for_status(status: str) -> Dict[str, Any]:
    s = (status or "offline").lower()
    if s == "online":
        return {"stroke": "#22d3ee", "strokeWidth": 1.6}
    if s == "degraded":
        return {"stroke": "#f59e0b", "strokeWidth": 1.8, "strokeDasharray": "6,4"}
    if s == "stale":
        return {"stroke": "#f59e0b", "strokeWidth": 1.4, "strokeDasharray": "5,4"}
    return {"stroke": "#475569", "strokeWidth": 1.2, "strokeDasharray": "3,4", "opacity": 0.6}


def _upstream_health(connected: bool, latency_ms: Optional[float], loss_pct: float = 0.0) -> str:
    if not connected:
        return "offline"
    if loss_pct > 0.0 or (latency_ms is not None and latency_ms > 120.0):
        return "degraded"
    return "healthy"


def _upstream_edge_style(health: str, primary_color: str = "#22d3ee") -> Dict[str, Any]:
    if health == "healthy":
        return {"stroke": primary_color, "strokeWidth": 2.4}
    if health == "degraded":
        return {"stroke": "#f59e0b", "strokeWidth": 2.2, "strokeDasharray": "6,4"}
    return {"stroke": "#ef4444", "strokeWidth": 2.0, "strokeDasharray": "5,5"}


def _format_edge_label(health: str, latency_ms: Optional[float], loss_pct: Optional[float] = None) -> str:
    if health == "offline":
        return "Unreachable"
    parts: List[str] = []
    if latency_ms is not None:
        parts.append(f"{latency_ms:.0f} ms" if latency_ms >= 1 else f"{latency_ms:.1f} ms")
    if loss_pct is not None and loss_pct > 0:
        parts.append(f"{loss_pct:.0f}% loss")
    if not parts:
        return "Active" if health == "healthy" else "Degraded"
    return " · ".join(parts)


def generate_topology(devices: List[DeviceSchema]) -> TopologyResponse:
    """
    Transforms network discovery, DNS resolver probes, and WAN reachability into an
    explicit hierarchical React Flow topology:
        [Connected Devices] <---> [Local Router / Gateway] <---> [DNS Server(s)] <---> [Internet / WAN]
    - Stable node IDs derived from normalized MAC (falling back to IP).
    - Dual-stack (IPv4 + IPv6) entries sharing a MAC are merged into a single node.
    - Accurate physical device counts (excluding Internet and DNS nodes).
    """
    nodes: List[TopologyNode] = []
    edges: List[TopologyEdge] = []

    active_ip = get_active_interface_ip()
    gateway_ip = get_default_gateway()
    gateway_mac = get_gateway_mac(gateway_ip) if gateway_ip else None
    active_subnet = get_active_subnet(active_ip, gateway_ip)
    dns_servers = get_dns_servers()

    has_internet, inet_latency, inet_loss = check_internet_connectivity()
    inet_tcp_latency = measure_tcp_connect_latency("1.1.1.1", 53, 0.4) if has_internet else None
    is_gw_online, gw_latency, gw_loss = (
        check_gateway_connectivity(gateway_ip) if gateway_ip else (False, None, 100.0)
    )

    # Probe active DNS servers (capped at 3 to keep graph responsive)
    dns_probes: List[DNSServerProbe] = []
    for srv in dns_servers[:3]:
        raw = probe_dns_server(srv, timeout_sec=0.6)
        dns_probes.append(DNSServerProbe(**raw))

    dns_online_probes = [p for p in dns_probes if p.status in ("online", "degraded")]
    dns_latencies = [p.latency_ms for p in dns_online_probes if p.latency_ms is not None]
    best_dns_latency = round(min(dns_latencies), 2) if dns_latencies else None
    dns_reachable = len(dns_online_probes) > 0
    dns_all_degraded = dns_reachable and all(p.status == "degraded" for p in dns_online_probes)
    dns_health = (
        "offline"
        if not dns_reachable
        else ("degraded" if (dns_all_degraded or (best_dns_latency is not None and best_dns_latency > 120.0)) else "healthy")
    )
    dns_status = "online" if dns_health == "healthy" else ("degraded" if dns_health == "degraded" else "offline")

    gw_health = _upstream_health(is_gw_online, gw_latency, gw_loss)
    gw_status = "online" if gw_health == "healthy" else ("degraded" if gw_health == "degraded" else "offline")

    inet_health = _upstream_health(has_internet, inet_latency, inet_loss)
    inet_status = "online" if inet_health == "healthy" else ("degraded" if inet_health == "degraded" else "offline")

    # ------------------------------------------------------------------
    # Filter & deduplicate LAN devices strictly to the active gateway subnet
    # (excluding gateway, local host, and stale/mock rows from other subnets)
    # ------------------------------------------------------------------
    status_rank = {"online": 3, "stale": 2, "offline": 1}
    deduped: Dict[str, DeviceSchema] = {}
    ipv6_by_key: Dict[str, str] = {}
    deferred_v6: List[DeviceSchema] = []
    local_host_dev: Optional[DeviceSchema] = None
    gateway_dev: Optional[DeviceSchema] = None

    for dev in devices:
        is_v6 = ":" in dev.ip
        # Scope IPv4 records strictly to the active gateway's subnet
        in_active_subnet = True
        if not is_v6 and active_subnet is not None:
            try:
                in_active_subnet = ipaddress.IPv4Address(dev.ip) in active_subnet
            except ValueError:
                in_active_subnet = False

        if dev.ip == gateway_ip or (dev.is_gateway and in_active_subnet):
            if gateway_dev is None or (dev.id and not gateway_dev.id):
                gateway_dev = dev
            continue
        if dev.ip == active_ip or (dev.is_local_host and in_active_subnet):
            if local_host_dev is None or (dev.id and not local_host_dev.id):
                local_host_dev = dev
            continue

        if is_v6:
            deferred_v6.append(dev)
            continue
        if not in_active_subnet:
            continue

        mac_norm = re.sub(r"[^0-9A-Fa-f]", "", dev.mac).upper() if dev.mac else ""
        key = f"mac:{mac_norm}" if len(mac_norm) == 12 else f"ip:{dev.ip}"

        if key in deduped:
            existing = deduped[key]
            if status_rank.get((dev.status or "").lower(), 0) > status_rank.get((existing.status or "").lower(), 0):
                existing.status = dev.status
            if not existing.custom_name and dev.custom_name:
                existing.custom_name = dev.custom_name
            if not existing.hostname and dev.hostname:
                existing.hostname = dev.hostname
            if (not existing.vendor or existing.vendor in ("Unknown", "Generic Network Device")) and dev.vendor:
                existing.vendor = dev.vendor
            if not existing.notes and dev.notes:
                existing.notes = dev.notes
            if not existing.is_trusted and dev.is_trusted:
                existing.is_trusted = dev.is_trusted
            if not existing.id and dev.id:
                existing.id = dev.id
            if not existing.first_seen and dev.first_seen:
                existing.first_seen = dev.first_seen
            if dev.last_seen and (not existing.last_seen or dev.last_seen > existing.last_seen):
                existing.last_seen = dev.last_seen
        else:
            copy_dev = dev.model_copy(deep=True)
            deduped[key] = copy_dev
            if dev.ipv6_address:
                ipv6_by_key[key] = dev.ipv6_address

    # Merge dual-stack IPv6 neighbors only when they match a device on the active subnet
    # (or have a link-local address when no subnet is active)
    for dev in deferred_v6:
        mac_norm = re.sub(r"[^0-9A-Fa-f]", "", dev.mac).upper() if dev.mac else ""
        key = f"mac:{mac_norm}" if len(mac_norm) == 12 else f"ip:{dev.ip}"
        if key in deduped:
            ipv6_by_key[key] = dev.ip
            if status_rank.get((dev.status or "").lower(), 0) > status_rank.get((deduped[key].status or "").lower(), 0):
                deduped[key].status = dev.status

    filtered_devices = list(deduped.values())
    filtered_devices.sort(key=lambda d: (-status_rank.get((d.status or "").lower(), 0), d.ip))

    # Count physical devices accurately (router + this computer + deduplicated active-subnet LAN devices)
    online_lan_count = 0
    stale_count = 0
    offline_count = 0 if is_gw_online else 1
    for dev in filtered_devices:
        s = (dev.status or "offline").lower()
        if s == "online":
            online_lan_count += 1
        elif s == "stale":
            stale_count += 1
        else:
            offline_count += 1

    online_count = 1 + (1 if is_gw_online else 0) + online_lan_count
    # Only currently active (online) devices on the active gateway subnet count as "Connected to Router"
    connected_to_router = online_lan_count + 1  # online LAN devices + This Computer

    # Coordinates for explicit hierarchical upstream chain:
    # Internet (top) -> DNS Server(s) -> Gateway Router (center) -> Devices (lower arcs)
    CENTER_X = 600.0
    INTERNET_Y = 20.0
    DNS_Y = 195.0
    GATEWAY_Y = 380.0

    edge_label_bg = {"fill": "#0f172a", "fillOpacity": 0.9}

    # 1. Internet / WAN Node
    nodes.append(
        TopologyNode(
            id="node-internet",
            type="internetNode",
            data=TopologyNodeData(
                label="Internet / WAN",
                subLabel=(
                    "WAN Reachable"
                    if inet_health == "healthy"
                    else ("High Latency / Loss" if inet_health == "degraded" else "WAN Offline")
                ),
                ip="Public WAN",
                status=inet_status,
                health_status=inet_health,
                nodeType="internet",
                latency_ms=inet_latency,
                tcp_latency_ms=inet_tcp_latency,
                packet_loss_pct=inet_loss,
            ),
            position={"x": CENTER_X, "y": INTERNET_Y},
        )
    )

    # 2. DNS Server(s) Node (explicit hop between Gateway and Internet)
    primary_dns = dns_servers[0] if dns_servers else None
    dns_display_label = (
        f"DNS Server ({len(dns_servers)})" if len(dns_servers) > 1 else "DNS Resolver"
    )
    if primary_dns:
        nodes.append(
            TopologyNode(
                id="node-dns",
                type="dnsNode",
                data=TopologyNodeData(
                    label=dns_display_label,
                    subLabel=(
                        f"{len(dns_online_probes)}/{len(dns_probes)} Responding"
                        if dns_probes
                        else "Configured Nameserver"
                    ),
                    ip=primary_dns,
                    status=dns_status,
                    health_status=dns_health,
                    nodeType="dns",
                    latency_ms=best_dns_latency,
                    dns_servers=dns_servers,
                    dns_probes=dns_probes,
                ),
                position={"x": CENTER_X, "y": DNS_Y},
            )
        )

    # 3. Default Gateway / Local Router Node
    nodes.append(
        TopologyNode(
            id="node-gateway",
            type="gatewayNode",
            data=TopologyNodeData(
                label=gateway_dev.custom_name if (gateway_dev and gateway_dev.custom_name) else "Gateway Router",
                subLabel=f"{connected_to_router} Devices Connected" if gateway_ip else "Not Detected",
                ip=gateway_ip or "Unknown",
                mac=gateway_mac or (gateway_dev.mac if gateway_dev else None),
                vendor=(gateway_dev.vendor if gateway_dev and gateway_dev.vendor else ("Router / AP" if gateway_ip else "Unknown")),
                hostname=gateway_dev.hostname if gateway_dev else None,
                custom_name=gateway_dev.custom_name if gateway_dev else None,
                notes=gateway_dev.notes if gateway_dev else None,
                is_trusted=bool(gateway_dev.is_trusted) if gateway_dev else False,
                device_id=gateway_dev.id if gateway_dev else None,
                category="router",
                status=gw_status,
                health_status=gw_health,
                nodeType="gateway",
                latency_ms=gw_latency,
                packet_loss_pct=gw_loss,
                dns_servers=dns_servers,
                connected_device_count=connected_to_router,
                online_device_count=online_count,
                stale_device_count=stale_count,
                offline_device_count=offline_count,
                first_seen=gateway_dev.first_seen.isoformat() if (gateway_dev and gateway_dev.first_seen) else None,
                last_seen=gateway_dev.last_seen.isoformat() if (gateway_dev and gateway_dev.last_seen) else None,
            ),
            position={"x": CENTER_X, "y": GATEWAY_Y},
        )
    )

    # Explicit Upstream Edges: Gateway <---> DNS Server(s) <---> Internet / WAN
    if gateway_ip and primary_dns:
        gw_dns_health = (
            "offline"
            if (gw_health == "offline" or dns_health == "offline")
            else ("degraded" if (gw_health == "degraded" or dns_health == "degraded") else "healthy")
        )
        edges.append(
            TopologyEdge(
                id="e-gw-dns",
                source="node-gateway",
                target="node-dns",
                label=_format_edge_label(gw_dns_health, best_dns_latency),
                animated=(gw_dns_health != "offline"),
                style=_upstream_edge_style(gw_dns_health, primary_color="#38bdf8"),
                labelStyle={"fill": "#e2e8f0", "fontSize": 10, "fontFamily": "monospace"},
                labelBgStyle=edge_label_bg,
            )
        )
        dns_inet_health = (
            "offline"
            if (dns_health == "offline" or inet_health == "offline")
            else ("degraded" if (dns_health == "degraded" or inet_health == "degraded") else "healthy")
        )
        edges.append(
            TopologyEdge(
                id="e-dns-internet",
                source="node-dns",
                target="node-internet",
                label=_format_edge_label(inet_health, inet_latency, inet_loss),
                animated=(dns_inet_health != "offline"),
                style=_upstream_edge_style(inet_health, primary_color="#22d3ee"),
                labelStyle={"fill": "#e2e8f0", "fontSize": 10, "fontFamily": "monospace"},
                labelBgStyle=edge_label_bg,
            )
        )
    elif gateway_ip:
        # Fallback if no system DNS resolver was detected
        edges.append(
            TopologyEdge(
                id="e-gw-internet",
                source="node-gateway",
                target="node-internet",
                label=_format_edge_label(inet_health, inet_latency, inet_loss),
                animated=(inet_health != "offline"),
                style=_upstream_edge_style(inet_health, primary_color="#22d3ee"),
                labelStyle={"fill": "#e2e8f0", "fontSize": 10, "fontFamily": "monospace"},
                labelBgStyle=edge_label_bg,
            )
        )

    # 4. Local Host Node (placed cleanly to the left of the Gateway Router)
    nodes.append(
        TopologyNode(
            id="node-host",
            type="hostNode",
            data=TopologyNodeData(
                label=local_host_dev.custom_name if (local_host_dev and local_host_dev.custom_name) else "This Computer",
                subLabel="NetScope Host",
                ip=active_ip or "Loopback",
                ipv6=local_host_dev.ipv6_address if local_host_dev else None,
                mac=local_host_dev.mac if local_host_dev else None,
                vendor=(local_host_dev.vendor if local_host_dev else "Local Host"),
                hostname=local_host_dev.hostname if local_host_dev else None,
                custom_name=local_host_dev.custom_name if local_host_dev else None,
                notes=local_host_dev.notes if local_host_dev else None,
                is_trusted=True,
                device_id=local_host_dev.id if local_host_dev else None,
                category="workstation",
                status="online",
                health_status="healthy",
                nodeType="host",
                first_seen=local_host_dev.first_seen.isoformat() if (local_host_dev and local_host_dev.first_seen) else None,
                last_seen=local_host_dev.last_seen.isoformat() if (local_host_dev and local_host_dev.last_seen) else None,
            ),
            position={"x": CENTER_X - 310.0, "y": GATEWAY_Y},
        )
    )

    edges.append(
        TopologyEdge(
            id="e-host-gw",
            source="node-host",
            target="node-gateway",
            label=_format_edge_label(gw_health, gw_latency, gw_loss),
            animated=(gw_health != "offline"),
            style=_upstream_edge_style(gw_health, primary_color="#22c55e"),
            labelStyle={"fill": "#e2e8f0", "fontSize": 10, "fontFamily": "monospace"},
            labelBgStyle=edge_label_bg,
        )
    )

    # 5. Connected LAN Devices fanned out cleanly in lower concentric arcs
    ring_capacities = [10, 16, 24, 32]
    ring_radii = [285.0, 495.0, 705.0, 915.0]

    idx_in_list = 0
    total_devs = len(filtered_devices)
    ring_idx = 0

    while idx_in_list < total_devs:
        cap = ring_capacities[ring_idx] if ring_idx < len(ring_capacities) else 32
        radius = ring_radii[ring_idx] if ring_idx < len(ring_radii) else 915.0 + (ring_idx - 3) * 210.0
        count_in_ring = min(cap, total_devs - idx_in_list)
        # Keep the top band open for Internet -> DNS -> Gateway
        start_angle = math.radians(15.0) if count_in_ring <= 10 else math.radians(-10.0)
        end_angle = math.radians(165.0) if count_in_ring <= 10 else math.radians(190.0)
        if count_in_ring == 1:
            angles = [math.radians(90.0)]
        else:
            step = (end_angle - start_angle) / (count_in_ring - 1)
            angles = [start_angle + i * step for i in range(count_in_ring)]

        for angle in angles:
            dev = filtered_devices[idx_in_list]
            idx_in_list += 1

            status_val = (dev.status or "offline").lower()
            node_id = _stable_device_node_id(dev)
            mac_norm = re.sub(r"[^0-9A-Fa-f]", "", dev.mac).upper() if dev.mac else ""
            key = f"mac:{mac_norm}" if len(mac_norm) == 12 else f"ip:{dev.ip}"
            ipv6_addr = ipv6_by_key.get(key)

            display_name = dev.custom_name or dev.hostname or dev.vendor or "Unknown Device"
            x = round(CENTER_X + radius * math.cos(angle) * 1.25, 1)
            y = round(GATEWAY_Y + radius * math.sin(angle) * 0.90, 1)

            nodes.append(
                TopologyNode(
                    id=node_id,
                    type="deviceNode",
                    data=TopologyNodeData(
                        label=display_name[:28],
                        subLabel=dev.vendor or "Unknown",
                        ip=dev.ip,
                        ipv6=ipv6_addr,
                        mac=dev.mac,
                        vendor=dev.vendor or "Unknown",
                        hostname=dev.hostname,
                        custom_name=dev.custom_name,
                        notes=dev.notes,
                        is_trusted=bool(dev.is_trusted),
                        device_id=dev.id,
                        category=dev.category,
                        status=status_val,
                        health_status="healthy" if status_val == "online" else ("degraded" if status_val == "stale" else "offline"),
                        nodeType="device",
                        missed_scans=int(dev.missed_scans or 0),
                        evidence_type=dev.evidence_type,
                        first_seen=dev.first_seen.isoformat() if dev.first_seen else None,
                        last_seen=dev.last_seen.isoformat() if dev.last_seen else None,
                    ),
                    position={"x": x, "y": y},
                )
            )

            edges.append(
                TopologyEdge(
                    id=f"e-{node_id}-gw",
                    source=node_id,
                    target="node-gateway",
                    animated=(status_val == "online"),
                    style=_edge_style_for_status(status_val),
                )
            )
        ring_idx += 1

    return TopologyResponse(
        nodes=nodes,
        edges=edges,
        online_device_count=online_count,
        stale_device_count=stale_count,
        offline_device_count=offline_count,
        connected_devices_to_router=connected_to_router,
        gateway_ip=gateway_ip,
        gateway_status=gw_status,
        gateway_latency_ms=gw_latency,
        dns_servers=dns_servers,
        dns_probes=dns_probes,
        internet_connected=has_internet,
        internet_latency_ms=inet_latency,
        internet_tcp_latency_ms=inet_tcp_latency,
        internet_packet_loss_pct=inet_loss,
        updated_at=datetime.now(timezone.utc).isoformat(),
    )
