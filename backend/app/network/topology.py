import math
import re
from typing import Dict, List, Optional
from app.schemas.network import (
    TopologyNode,
    TopologyEdge,
    TopologyResponse,
    TopologyNodeData,
    DeviceSchema
)
from app.network.interfaces import get_active_interface_ip
from app.network.gateway import (
    get_default_gateway,
    get_gateway_mac,
    get_dns_servers,
    check_internet_connectivity,
    check_gateway_connectivity
)


def _stable_device_node_id(dev: DeviceSchema) -> str:
    """Stable React Flow node ID derived from normalized MAC, falling back to IP."""
    if dev.mac:
        hex_mac = re.sub(r"[^0-9a-fA-F]", "", dev.mac).lower()
        if len(hex_mac) == 12:
            return f"node-mac-{hex_mac}"
    safe_ip = re.sub(r"[^0-9a-fA-F.:_-]", "_", dev.ip)
    return f"node-ip-{safe_ip}"


def _edge_style_for_status(status: str) -> Dict:
    s = (status or "offline").lower()
    if s == "online":
        return {"stroke": "#22d3ee", "strokeWidth": 1.6}
    if s == "stale":
        return {"stroke": "#f59e0b", "strokeWidth": 1.4, "strokeDasharray": "5,4"}
    return {"stroke": "#475569", "strokeWidth": 1.2, "strokeDasharray": "3,4", "opacity": 0.6}


def generate_topology(devices: List[DeviceSchema]) -> TopologyResponse:
    """
    Transforms network discovery and interface state into a normalized React Flow
    radial topology graph centered on the gateway router.
    - Stable node IDs based on MAC address (or IP when no MAC is available).
    - Dual-stack (IPv4 + IPv6) devices sharing the same MAC are merged into one node.
    - Accurate physical device counts (excluding Internet and DNS nodes).
    """
    nodes: List[TopologyNode] = []
    edges: List[TopologyEdge] = []

    active_ip = get_active_interface_ip()
    gateway_ip = get_default_gateway()
    gateway_mac = get_gateway_mac(gateway_ip) if gateway_ip else None
    dns_servers = get_dns_servers()
    primary_dns = dns_servers[0] if dns_servers else None

    has_internet, _, _ = check_internet_connectivity()
    is_gw_online, _, _ = check_gateway_connectivity(gateway_ip) if gateway_ip else (False, None, 100.0)

    # Center coordinates for the gateway router
    CENTER_X = 600.0
    CENTER_Y = 380.0

    # 1. Internet Node (top above gateway)
    nodes.append(
        TopologyNode(
            id="node-internet",
            type="internetNode",
            data=TopologyNodeData(
                label="Internet",
                subLabel="WAN Reachable" if has_internet else "WAN Offline",
                ip="Public WAN",
                status="online" if has_internet else "offline",
                nodeType="internet"
            ),
            position={"x": CENTER_X, "y": 40.0}
        )
    )

    # 2. DNS Resolver Node (top-right of gateway)
    if primary_dns:
        nodes.append(
            TopologyNode(
                id="node-dns",
                type="dnsNode",
                data=TopologyNodeData(
                    label="DNS Resolver",
                    subLabel="Configured Nameserver",
                    ip=primary_dns,
                    status="online" if has_internet or is_gw_online else "offline",
                    nodeType="dns"
                ),
                position={"x": CENTER_X + 300.0, "y": 140.0}
            )
        )

    # 3. Default Gateway Node (center)
    gw_status = "online" if is_gw_online else "offline"
    nodes.append(
        TopologyNode(
            id="node-gateway",
            type="gatewayNode",
            data=TopologyNodeData(
                label="Gateway Router",
                subLabel="Default Gateway" if gateway_ip else "Not Detected",
                ip=gateway_ip or "Unknown",
                mac=gateway_mac or None,
                vendor="Router / AP" if gateway_ip else "Unknown",
                status=gw_status,
                nodeType="gateway"
            ),
            position={"x": CENTER_X, "y": CENTER_Y}
        )
    )

    # Edge: Gateway -> Internet
    if gateway_ip:
        edges.append(
            TopologyEdge(
                id="e-gw-internet",
                source="node-gateway",
                target="node-internet",
                animated=has_internet,
                style={
                    "stroke": "#22d3ee" if has_internet else "#ef4444",
                    "strokeWidth": 2,
                    "strokeDasharray": "none" if has_internet else "5,5"
                }
            )
        )

    # Edge: Gateway -> DNS
    if gateway_ip and primary_dns:
        edges.append(
            TopologyEdge(
                id="e-gw-dns",
                source="node-gateway",
                target="node-dns",
                animated=False,
                style={"stroke": "#64748b", "strokeWidth": 1.4, "strokeDasharray": "5,5"}
            )
        )

    # 4. Local Host Node (inner ring left/bottom-left of gateway)
    nodes.append(
        TopologyNode(
            id="node-host",
            type="hostNode",
            data=TopologyNodeData(
                label="This Computer",
                subLabel="NetScope Host",
                ip=active_ip or "Loopback",
                mac=None,
                vendor="Local Host",
                status="online",
                nodeType="host"
            ),
            position={"x": CENTER_X - 300.0, "y": 140.0}
        )
    )

    # Edge: Host -> Gateway
    edges.append(
        TopologyEdge(
            id="e-host-gw",
            source="node-host",
            target="node-gateway",
            animated=is_gw_online,
            style={"stroke": "#22c55e" if is_gw_online else "#ef4444", "strokeWidth": 2}
        )
    )

    # 5. Deduplicate LAN devices (excluding gateway & local host) by normalized MAC (merging IPv4 + IPv6)
    status_rank = {"online": 3, "stale": 2, "offline": 1}
    deduped: Dict[str, DeviceSchema] = {}
    ipv6_by_key: Dict[str, str] = {}

    for dev in devices:
        if dev.ip == gateway_ip or dev.ip == active_ip or dev.is_gateway or dev.is_local_host:
            continue
        mac_norm = re.sub(r"[^0-9A-Fa-f]", "", dev.mac).upper() if dev.mac else ""
        key = f"mac:{mac_norm}" if len(mac_norm) == 12 else f"ip:{dev.ip}"
        is_v6 = ":" in dev.ip

        if key in deduped:
            existing = deduped[key]
            # Prefer IPv4 as primary ip and record IPv6 alongside it
            existing_is_v6 = ":" in existing.ip
            if existing_is_v6 and not is_v6:
                ipv6_by_key[key] = existing.ip
                existing.ip = dev.ip
            elif is_v6 and not existing_is_v6:
                ipv6_by_key[key] = dev.ip
            # Keep strongest status and richest metadata
            if status_rank.get((dev.status or "").lower(), 0) > status_rank.get((existing.status or "").lower(), 0):
                existing.status = dev.status
            if not existing.custom_name and dev.custom_name:
                existing.custom_name = dev.custom_name
            if not existing.hostname and dev.hostname:
                existing.hostname = dev.hostname
            if (not existing.vendor or existing.vendor in ("Unknown", "Generic Network Device")) and dev.vendor:
                existing.vendor = dev.vendor
            if not existing.is_trusted and dev.is_trusted:
                existing.is_trusted = dev.is_trusted
            if not existing.id and dev.id:
                existing.id = dev.id
        else:
            copy_dev = dev.model_copy(deep=True)
            deduped[key] = copy_dev
            if is_v6:
                ipv6_by_key[key] = dev.ip

    filtered_devices = list(deduped.values())
    # Sort deterministically: online first, then stale, then offline, then IP
    filtered_devices.sort(key=lambda d: (-status_rank.get((d.status or "").lower(), 0), d.ip))

    # Count physical devices accurately (router + this computer + deduplicated LAN devices)
    online_count = 1 + (1 if is_gw_online else 0)
    stale_count = 0
    offline_count = 0 if is_gw_online else 1

    # Radial concentric ring layout around CENTER_X, CENTER_Y
    # Ring 1 holds up to 10 devices at radius 280; Ring 2 holds up to 16 at radius 490; Ring 3+ beyond.
    ring_capacities = [10, 16, 24, 32]
    ring_radii = [290.0, 500.0, 710.0, 920.0]

    idx_in_list = 0
    total_devs = len(filtered_devices)
    ring_idx = 0

    while idx_in_list < total_devs:
        cap = ring_capacities[ring_idx] if ring_idx < len(ring_capacities) else 32
        radius = ring_radii[ring_idx] if ring_idx < len(ring_radii) else 920.0 + (ring_idx - 3) * 210.0
        count_in_ring = min(cap, total_devs - idx_in_list)
        # Span the lower arc (from 15 deg to 165 deg) plus sides for clean separation from Internet/DNS/Host
        # For rings with many devices, spread around a wider arc avoiding the top 60 degrees where Internet sits
        start_angle = math.radians(-20.0) if count_in_ring <= 10 else math.radians(-50.0)
        end_angle = math.radians(200.0) if count_in_ring <= 10 else math.radians(230.0)
        if count_in_ring == 1:
            angles = [math.radians(90.0)]
        else:
            step = (end_angle - start_angle) / (count_in_ring - 1)
            angles = [start_angle + i * step for i in range(count_in_ring)]

        for local_i, angle in enumerate(angles):
            dev = filtered_devices[idx_in_list]
            idx_in_list += 1

            status_val = (dev.status or "offline").lower()
            if status_val == "online":
                online_count += 1
            elif status_val == "stale":
                stale_count += 1
            else:
                offline_count += 1

            node_id = _stable_device_node_id(dev)
            mac_norm = re.sub(r"[^0-9A-Fa-f]", "", dev.mac).upper() if dev.mac else ""
            key = f"mac:{mac_norm}" if len(mac_norm) == 12 else f"ip:{dev.ip}"
            ipv6_addr = ipv6_by_key.get(key)

            # Custom name ALWAYS takes priority over hostname and vendor
            display_name = dev.custom_name or dev.hostname or dev.vendor or "Unknown Device"
            x = round(CENTER_X + radius * math.cos(angle) * 1.25, 1)
            y = round(CENTER_Y + radius * math.sin(angle) * 0.92, 1)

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
                        custom_name=dev.custom_name,
                        is_trusted=bool(dev.is_trusted),
                        device_id=dev.id,
                        category=dev.category,
                        status=status_val,
                        nodeType="device"
                    ),
                    position={"x": x, "y": y}
                )
            )

            edges.append(
                TopologyEdge(
                    id=f"e-{node_id}-gw",
                    source=node_id,
                    target="node-gateway",
                    animated=False,
                    style=_edge_style_for_status(status_val)
                )
            )
        ring_idx += 1

    return TopologyResponse(
        nodes=nodes,
        edges=edges,
        online_device_count=online_count,
        stale_device_count=stale_count,
        offline_device_count=offline_count,
    )
