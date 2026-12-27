"""
Real-Time Device Presence Monitor & Shared Evidence-Based Reconciliation Engine.

- Both manual `POST /api/devices/discover` and the background presence monitor call
  `reconcile_discovery_result()` so identical evidence rules always apply.
- Devices are marked `online` only from fresh evidence (probe reply, confirmed
  reachable neighbor entry, or local host). Old ARP entries alone mean `stale`.
- Devices are marked `offline` only after `OFFLINE_MISSED_SCAN_THRESHOLD` (default 3)
  consecutive COMPLETED scans without evidence. Partial, stopped, timed-out, or failed
  scans never increment missed_scans and never mark any device offline.
- Broadcasts `device_joined`, `device_left`, `device_updated`, and `presence_status`
  events over the existing `/ws/network` WebSocket channel.
"""

import asyncio
import ipaddress
import logging
import re
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.entities import (
    DeviceObservationModel,
    NetworkDeviceModel,
    NetworkScanModel,
    ScanResultModel,
)
from app.monitoring.traffic import traffic_monitor
from app.network.discovery import discover_devices, is_discovery_running
from app.schemas.network import (
    DeviceDiscoverResponse,
    DeviceSchema,
    PresenceEventSchema,
    PresenceStatusResponse,
)
from app.security.auditor import security_auditor

logger = logging.getLogger("netscope.presence")


def _norm_mac_key(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    hex_only = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(hex_only) != 12:
        return None
    return ":".join(hex_only[i:i + 2] for i in range(0, 12, 2))


def _display_name_for(dev: NetworkDeviceModel) -> str:
    return dev.custom_name or dev.hostname or dev.vendor or dev.ip_address


async def reconcile_discovery_result(
    db: AsyncSession,
    result: DeviceDiscoverResponse,
    active_iface: Optional[str] = None,
    target_cidr_hint: Optional[str] = None,
    cache_updater: Optional[Callable[[List[DeviceSchema]], None]] = None,
    offline_threshold: Optional[int] = None,
    emit_ws: bool = True,
) -> Tuple[List[DeviceSchema], List[PresenceEventSchema]]:
    """
    Shared evidence-based reconciliation for both manual and background scans.
    Returns (updated_device_list, emitted_presence_events).
    """
    threshold = offline_threshold if offline_threshold is not None else settings.OFFLINE_MISSED_SCAN_THRESHOLD
    now = datetime.now(timezone.utc)
    emitted_events: List[PresenceEventSchema] = []

    scan_record = NetworkScanModel(
        id=result.scan_id,
        scan_type="device_discovery",
        target_range=target_cidr_hint or result.scanned_cidr or "auto-detected",
        status=result.status,
        total_targets=result.total_targets,
        found_targets=result.total_discovered,
        duration_seconds=result.duration_seconds,
    )
    db.add(scan_record)

    # Track which DB rows were seen with fresh vs stale evidence in this sweep
    seen_device_ids_online: set[int] = set()
    seen_device_ids_stale: set[int] = set()

    for dev in result.devices:
        mac_clean = _norm_mac_key(dev.mac)
        existing: Optional[NetworkDeviceModel] = None
        if mac_clean:
            res = await db.execute(
                select(NetworkDeviceModel).where(NetworkDeviceModel.mac_address == mac_clean)
            )
            existing = res.scalars().first()
        if not existing:
            res = await db.execute(
                select(NetworkDeviceModel).where(NetworkDeviceModel.ip_address == dev.ip)
            )
            existing = res.scalars().first()

        incoming_status = (dev.status or "stale").lower()
        ev_type = dev.evidence_type or ("probe_reply" if incoming_status == "online" else "arp_stale")
        is_v6 = ":" in dev.ip

        if existing:
            prev_status = (existing.status or "offline").lower()
            prev_ip = existing.ip_address
            prev_mac = existing.mac_address
            prev_hostname = existing.hostname
            prev_vendor = existing.vendor

            if is_v6 and existing.ip_address and ":" not in existing.ip_address:
                existing.ipv6_address = dev.ip
            else:
                existing.ip_address = dev.ip

            existing.is_gateway = bool(dev.is_gateway or (existing.is_gateway and not is_v6))
            existing.is_local_host = bool(dev.is_local_host or (existing.is_local_host and is_v6))
            if mac_clean:
                existing.mac_address = mac_clean
            if dev.hostname:
                existing.hostname = dev.hostname
            if dev.vendor and dev.vendor != "Unknown":
                existing.vendor = dev.vendor

            existing.last_evidence_type = ev_type
            existing.last_evidence_at = now

            if incoming_status == "online":
                existing.last_seen = now
                existing.status = "online"
                existing.missed_scans = 0
                seen_device_ids_online.add(existing.id)
                if prev_status == "offline":
                    ev = PresenceEventSchema(
                        event_type="device_joined",
                        timestamp=now.isoformat(),
                        device_id=existing.id,
                        ip=existing.ip_address,
                        mac=existing.mac_address,
                        name=_display_name_for(existing),
                        vendor=existing.vendor or "Unknown",
                        status="online",
                        previous_status=prev_status,
                        summary=f"{_display_name_for(existing)} ({existing.ip_address}) reconnected",
                    )
                    emitted_events.append(ev)
                elif (
                    prev_status != "online"
                    or prev_ip != existing.ip_address
                    or prev_mac != existing.mac_address
                    or prev_hostname != existing.hostname
                    or prev_vendor != existing.vendor
                ):
                    ev = PresenceEventSchema(
                        event_type="device_updated",
                        timestamp=now.isoformat(),
                        device_id=existing.id,
                        ip=existing.ip_address,
                        mac=existing.mac_address,
                        name=_display_name_for(existing),
                        vendor=existing.vendor or "Unknown",
                        status="online",
                        previous_status=prev_status,
                        summary=f"{_display_name_for(existing)} updated ({existing.ip_address})",
                    )
                    emitted_events.append(ev)
            else:
                # Stale ARP entry alone: never promote offline/stale to online without fresh evidence.
                # If a previously ONLINE device stops replying to active probes, immediately mark it
                # 'stale' (dropping it from Connected to Router) and count the miss toward 'offline'
                # once missed_scans >= threshold so cached OS ARP entries cannot mask disconnects.
                seen_device_ids_stale.add(existing.id)
                if prev_status == "online":
                    existing.missed_scans = (existing.missed_scans or 0) + 1
                    if result.status == "completed" and existing.missed_scans >= threshold:
                        existing.status = "offline"
                        emitted_events.append(
                            PresenceEventSchema(
                                event_type="device_left",
                                timestamp=now.isoformat(),
                                device_id=existing.id,
                                ip=existing.ip_address,
                                mac=existing.mac_address,
                                name=_display_name_for(existing),
                                vendor=existing.vendor or "Unknown",
                                status="offline",
                                previous_status=prev_status,
                                summary=f"{_display_name_for(existing)} ({existing.ip_address}) went offline (no active reply)",
                            )
                        )
                    else:
                        existing.status = "stale"
                        emitted_events.append(
                            PresenceEventSchema(
                                event_type="device_updated",
                                timestamp=now.isoformat(),
                                device_id=existing.id,
                                ip=existing.ip_address,
                                mac=existing.mac_address,
                                name=_display_name_for(existing),
                                vendor=existing.vendor or "Unknown",
                                status="stale",
                                previous_status=prev_status,
                                summary=f"{_display_name_for(existing)} has no fresh reply (stale)",
                            )
                        )
                elif prev_status == "stale" and result.status == "completed":
                    existing.missed_scans = (existing.missed_scans or 0) + 1
                    if existing.missed_scans >= threshold:
                        existing.status = "offline"
                        emitted_events.append(
                            PresenceEventSchema(
                                event_type="device_left",
                                timestamp=now.isoformat(),
                                device_id=existing.id,
                                ip=existing.ip_address,
                                mac=existing.mac_address,
                                name=_display_name_for(existing),
                                vendor=existing.vendor or "Unknown",
                                status="offline",
                                previous_status=prev_status,
                                summary=f"{_display_name_for(existing)} ({existing.ip_address}) went offline after {existing.missed_scans} missed scans",
                            )
                        )
                elif prev_status == "offline":
                    existing.status = "stale"

            device_id = existing.id
        else:
            new_dev = NetworkDeviceModel(
                ip_address=dev.ip,
                ipv6_address=dev.ip if is_v6 else None,
                mac_address=mac_clean,
                vendor=dev.vendor or "Unknown",
                hostname=dev.hostname,
                is_gateway=bool(dev.is_gateway),
                is_local_host=bool(dev.is_local_host),
                status="online" if incoming_status == "online" else "stale",
                missed_scans=0,
                last_evidence_type=ev_type,
                last_evidence_at=now,
                first_seen=now,
                last_seen=now,
            )
            db.add(new_dev)
            await db.flush()
            device_id = new_dev.id
            if incoming_status == "online":
                seen_device_ids_online.add(device_id)
            else:
                seen_device_ids_stale.add(device_id)

            emitted_events.append(
                PresenceEventSchema(
                    event_type="device_joined",
                    timestamp=now.isoformat(),
                    device_id=device_id,
                    ip=new_dev.ip_address,
                    mac=new_dev.mac_address,
                    name=_display_name_for(new_dev),
                    vendor=new_dev.vendor or "Unknown",
                    status=new_dev.status,
                    previous_status=None,
                    summary=f"New device detected: {_display_name_for(new_dev)} ({new_dev.ip_address})",
                )
            )

        db.add(
            ScanResultModel(
                scan_id=result.scan_id,
                device_id=device_id,
                ip_address=dev.ip,
                mac_address=mac_clean,
                response_time_ms=dev.response_time_ms,
            )
        )

        db.add(
            DeviceObservationModel(
                device_id=device_id,
                ip_address=dev.ip,
                mac_address=mac_clean,
                interface_name=active_iface,
                timestamp=now,
                scan_id=result.scan_id,
                source=ev_type,
                response_status="responding" if incoming_status == "online" else "unresponsive",
                confidence="confirmed" if incoming_status == "online" else "heuristic",
            )
        )

        if mac_clean:
            security_auditor.record_device_history(dev.ip, mac_clean)

    # Missed-scan reconciliation ONLY when the discovery scan completed fully across the subnet.
    # Partial, timed_out, stopped, or failed scans NEVER increment missed_scans or mark devices offline.
    scanned_net = None
    target_subnet_str = target_cidr_hint or result.scanned_cidr
    if target_subnet_str:
        try:
            scanned_net = ipaddress.ip_network(target_subnet_str, strict=False)
        except Exception:
            scanned_net = None

    if result.status == "completed" and scanned_net is not None:
        all_stored_res = await db.execute(select(NetworkDeviceModel))
        seen_all = seen_device_ids_online | seen_device_ids_stale
        for stored in all_stored_res.scalars().all():
            if stored.id in seen_all:
                continue
            try:
                dev_ip_obj = ipaddress.ip_address(stored.ip_address)
            except Exception:
                continue
            if dev_ip_obj not in scanned_net:
                continue

            prev_status = (stored.status or "offline").lower()
            stored.missed_scans = (stored.missed_scans or 0) + 1
            if stored.missed_scans >= threshold and prev_status != "offline":
                stored.status = "offline"
                emitted_events.append(
                    PresenceEventSchema(
                        event_type="device_left",
                        timestamp=now.isoformat(),
                        device_id=stored.id,
                        ip=stored.ip_address,
                        mac=stored.mac_address,
                        name=_display_name_for(stored),
                        vendor=stored.vendor or "Unknown",
                        status="offline",
                        previous_status=prev_status,
                        summary=f"{_display_name_for(stored)} ({stored.ip_address}) went offline after {stored.missed_scans} missed scans",
                    )
                )

    await db.commit()

    # Reload normalized inventory cache from database
    res_all = await db.execute(select(NetworkDeviceModel).order_by(NetworkDeviceModel.ip_address.asc()))
    device_schemas = [
        DeviceSchema(
            id=d.id,
            ip=d.ip_address,
            mac=d.mac_address,
            vendor=d.vendor or "Unknown",
            hostname=d.hostname,
            custom_name=d.custom_name,
            notes=d.notes,
            category=d.category or "workstation",
            is_trusted=bool(d.is_trusted),
            is_gateway=bool(d.is_gateway),
            is_local_host=bool(d.is_local_host),
            status=d.status or "offline",
            missed_scans=int(d.missed_scans or 0),
            evidence_type=d.last_evidence_type,
            first_seen=d.first_seen,
            last_seen=d.last_seen,
        )
        for d in res_all.scalars().all()
    ]

    if cache_updater is not None:
        cache_updater(device_schemas)

    if emit_ws:
        for ev in emitted_events:
            presence_monitor.record_event(ev)
            await traffic_monitor.broadcast_event({"type": ev.event_type, **ev.model_dump()})

    return device_schemas, emitted_events


class PresenceMonitor:
    """Single background loop rescanning the active subnet on an interval with shared lock protection."""

    def __init__(self) -> None:
        self.enabled: bool = settings.PRESENCE_MONITOR_ENABLED
        self.paused: bool = False
        self.scanning: bool = False
        self.interval_seconds: float = settings.DISCOVERY_INTERVAL_SECONDS
        self.offline_threshold: int = settings.OFFLINE_MISSED_SCAN_THRESHOLD
        self.last_scanned_at: Optional[str] = None
        self.last_scan_status: Optional[str] = None
        self.last_scan_duration_seconds: Optional[float] = None
        self.last_scanned_cidr: Optional[str] = None
        self.last_error: Optional[str] = None
        self._recent_events: Deque[PresenceEventSchema] = deque(maxlen=50)
        self._running: bool = False
        self._task: Optional[asyncio.Task] = None
        self.scan_lock: asyncio.Lock = asyncio.Lock()
        self._cache_updater: Optional[Callable[[List[DeviceSchema]], None]] = None

    def set_cache_updater(self, updater: Callable[[List[DeviceSchema]], None]) -> None:
        self._cache_updater = updater

    def record_event(self, event: PresenceEventSchema) -> None:
        self._recent_events.appendleft(event)

    def pause(self) -> None:
        self.paused = True

    def resume(self) -> None:
        self.paused = False

    def mark_scan_completed(self, result: DeviceDiscoverResponse) -> None:
        self.last_scanned_at = datetime.now(timezone.utc).isoformat()
        self.last_scan_status = result.status
        self.last_scan_duration_seconds = result.duration_seconds
        self.last_scanned_cidr = result.scanned_cidr
        self.last_error = None

    def get_status(self) -> PresenceStatusResponse:
        return PresenceStatusResponse(
            enabled=self.enabled,
            paused=self.paused,
            scanning=self.scanning or is_discovery_running(),
            interval_seconds=self.interval_seconds,
            offline_threshold=self.offline_threshold,
            last_scanned_at=self.last_scanned_at,
            last_scan_status=self.last_scan_status,
            last_scan_duration_seconds=self.last_scan_duration_seconds,
            last_scanned_cidr=self.last_scanned_cidr,
            last_error=self.last_error,
            recent_events=list(self._recent_events),
        )

    async def run_single_cycle(self) -> bool:
        """Executes one background presence scan cycle safely. Returns False if skipped."""
        if self.paused or self.scan_lock.locked() or is_discovery_running():
            return False

        async with self.scan_lock:
            if self.paused or is_discovery_running():
                return False
            self.scanning = True
            try:
                # Load known online/stale IPs so discovery gives them an active retry
                known_ips: set[str] = set()
                try:
                    async with AsyncSessionLocal() as session:
                        res_known = await session.execute(
                            select(NetworkDeviceModel.ip_address).where(
                                NetworkDeviceModel.status.in_(["online", "stale"])
                            )
                        )
                        known_ips = {ip for ip in res_known.scalars().all() if ip and ":" not in ip}
                except Exception:
                    pass

                result = await discover_devices(
                    target_cidr=None,
                    timeout_seconds=20,
                    known_ips=known_ips,
                )
                active_iface = traffic_monitor.selected_interface or traffic_monitor.get_auto_interface()
                async with AsyncSessionLocal() as session:
                    await reconcile_discovery_result(
                        db=session,
                        result=result,
                        active_iface=active_iface,
                        cache_updater=self._cache_updater,
                        offline_threshold=self.offline_threshold,
                        emit_ws=True,
                    )
                self.mark_scan_completed(result)
                await traffic_monitor.broadcast_event({
                    "type": "presence_status",
                    "last_scanned_at": self.last_scanned_at,
                    "last_scan_status": self.last_scan_status,
                    "last_scan_duration_seconds": self.last_scan_duration_seconds,
                    "last_scanned_cidr": self.last_scanned_cidr,
                    "paused": self.paused,
                })
                return True
            except asyncio.CancelledError:
                raise
            except (PermissionError, ValueError, RuntimeError) as exc:
                self.last_error = str(exc)
                logger.info(f"Presence scan skipped: {exc}")
                return False
            except Exception as exc:
                self.last_error = str(exc)
                logger.warning(f"Presence scan cycle error: {exc}", exc_info=True)
                return False
            finally:
                self.scanning = False

    async def start_loop(self) -> None:
        if self._running or not self.enabled:
            return
        self._running = True
        try:
            # Brief initial delay so startup stays instant
            await asyncio.sleep(2.0)
            while self._running:
                if not self.paused:
                    await self.run_single_cycle()
                await asyncio.sleep(max(3.0, float(self.interval_seconds)))
        except asyncio.CancelledError:
            pass
        finally:
            self._running = False

    def stop_loop(self) -> None:
        self._running = False


presence_monitor = PresenceMonitor()
