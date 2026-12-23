from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime,
    ForeignKey, Text, BigInteger
)
from sqlalchemy.orm import relationship
from app.core.database import Base

def utcnow():
    return datetime.now(timezone.utc)

class NetworkInterfaceModel(Base):
    __tablename__ = "network_interfaces"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    name = Column(String(128), nullable=False, index=True)
    ip_address = Column(String(45), nullable=True)
    netmask = Column(String(45), nullable=True)
    mac_address = Column(String(17), nullable=True)
    is_default = Column(Boolean, default=False)
    is_up = Column(Boolean, default=True)
    speed_mbps = Column(Integer, nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    metrics = relationship("NetworkMetricModel", back_populates="interface", cascade="all, delete-orphan")


class NetworkDeviceModel(Base):
    __tablename__ = "network_devices"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(17), unique=True, nullable=True, index=True)
    vendor = Column(String(255), default="Unknown")
    hostname = Column(String(255), nullable=True)
    custom_name = Column(String(128), nullable=True)
    notes = Column(Text, nullable=True)
    category = Column(String(64), default="workstation") # 'workstation', 'server', 'router', 'iot', 'printer', 'mobile'
    is_trusted = Column(Boolean, default=False)
    is_gateway = Column(Boolean, default=False)
    is_local_host = Column(Boolean, default=False)
    status = Column(String(32), default="online")
    missed_scans = Column(Integer, nullable=False, default=0)
    last_evidence_type = Column(String(32), nullable=True)
    last_evidence_at = Column(DateTime, nullable=True)
    ipv6_address = Column(String(45), nullable=True)
    first_seen = Column(DateTime, default=utcnow)
    last_seen = Column(DateTime, default=utcnow, onupdate=utcnow)

    scan_results = relationship("ScanResultModel", back_populates="device")
    security_findings = relationship("SecurityFindingModel", back_populates="device")


class NetworkScanModel(Base):
    __tablename__ = "network_scans"

    id = Column(String(64), primary_key=True)
    scan_type = Column(String(32), nullable=False) # 'device_discovery', 'port_scan'
    target_range = Column(String(128), nullable=False)
    status = Column(String(32), nullable=False, default="in_progress") # 'in_progress', 'completed', 'failed', 'stopped', 'timed_out'
    total_targets = Column(Integer, default=0)
    found_targets = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    created_at = Column(DateTime, default=utcnow)

    results = relationship("ScanResultModel", back_populates="scan", cascade="all, delete-orphan")
    port_diagnostics = relationship("PortDiagnosticModel", back_populates="scan", cascade="all, delete-orphan")


class ScanResultModel(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(String(64), ForeignKey("network_scans.id"), nullable=False, index=True)
    device_id = Column(Integer, ForeignKey("network_devices.id"), nullable=True)
    ip_address = Column(String(45), nullable=False)
    mac_address = Column(String(17), nullable=True)
    response_time_ms = Column(Float, nullable=True)
    discovered_at = Column(DateTime, default=utcnow)

    scan = relationship("NetworkScanModel", back_populates="results")
    device = relationship("NetworkDeviceModel", back_populates="scan_results")


class NetworkMetricModel(Base):
    __tablename__ = "network_metrics"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    interface_id = Column(Integer, ForeignKey("network_interfaces.id"), nullable=True)
    interface_name = Column(String(128), nullable=True)
    download_bytes_sec = Column(Float, nullable=False, default=0.0)
    upload_bytes_sec = Column(Float, nullable=False, default=0.0)
    latency_ms = Column(Float, nullable=True)
    packet_loss_pct = Column(Float, default=0.0)
    total_bytes_sent = Column(BigInteger, nullable=False, default=0)
    total_bytes_recv = Column(BigInteger, nullable=False, default=0)
    timestamp = Column(DateTime, default=utcnow, index=True)

    interface = relationship("NetworkInterfaceModel", back_populates="metrics")


class PingResultModel(Base):
    __tablename__ = "ping_results"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    target = Column(String(255), nullable=False)
    packets_sent = Column(Integer, nullable=False)
    packets_received = Column(Integer, nullable=False)
    min_rtt_ms = Column(Float, nullable=True)
    avg_rtt_ms = Column(Float, nullable=True)
    max_rtt_ms = Column(Float, nullable=True)
    packet_loss_pct = Column(Float, nullable=False, default=0.0)
    raw_output = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow)


class DNSResultModel(Base):
    __tablename__ = "dns_results"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    domain = Column(String(255), nullable=False)
    record_type = Column(String(16), nullable=False)
    resolved_server = Column(String(64), nullable=True)
    records_json = Column(Text, nullable=False)
    query_time_ms = Column(Float, nullable=True)
    created_at = Column(DateTime, default=utcnow)


class TracerouteResultModel(Base):
    __tablename__ = "traceroute_results"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    target = Column(String(255), nullable=False, index=True)
    total_hops = Column(Integer, nullable=False, default=0)
    status = Column(String(32), nullable=False, default="completed") # 'completed', 'timed_out', 'error'
    hops_json = Column(Text, nullable=False) # JSON array of hops
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)


class PortDiagnosticModel(Base):
    __tablename__ = "port_diagnostics"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    scan_id = Column(String(64), ForeignKey("network_scans.id"), nullable=True, index=True)
    target_ip = Column(String(45), nullable=False)
    port = Column(Integer, nullable=False)
    state = Column(String(16), nullable=False) # 'open', 'closed', 'filtered'
    service_name = Column(String(64), nullable=True)
    banner = Column(Text, nullable=True)
    response_time_ms = Column(Float, nullable=True)
    created_at = Column(DateTime, default=utcnow)

    scan = relationship("NetworkScanModel", back_populates="port_diagnostics")


class SecurityFindingModel(Base):
    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("network_devices.id"), nullable=True)
    rule_id = Column(String(32), nullable=False)
    severity = Column(String(16), nullable=False) # 'critical', 'high', 'medium', 'low', 'info'
    title = Column(String(255), nullable=False)
    category = Column(String(64), nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)
    impact = Column(Text, nullable=False)
    remediation = Column(Text, nullable=False)
    target = Column(String(255), nullable=True)
    confidence = Column(String(32), default="potential") # 'confirmed', 'potential', 'informational'
    status = Column(String(32), default="active") # 'active', 'acknowledged', 'resolved'
    created_at = Column(DateTime, default=utcnow)
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

    device = relationship("NetworkDeviceModel", back_populates="security_findings")


class ApplicationSettingsModel(Base):
    __tablename__ = "application_settings"

    key = Column(String(128), primary_key=True)
    value = Column(Text, nullable=False)
    description = Column(String(255), nullable=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class PacketCaptureSessionModel(Base):
    __tablename__ = "packet_capture_sessions"

    id = Column(String(64), primary_key=True)
    interface_name = Column(String(128), nullable=False)
    status = Column(String(32), default="running") # 'running', 'stopped', 'completed', 'error'
    total_packets = Column(Integer, default=0)
    tcp_packets = Column(Integer, default=0)
    udp_packets = Column(Integer, default=0)
    icmp_packets = Column(Integer, default=0)
    dns_packets = Column(Integer, default=0)
    other_packets = Column(Integer, default=0)
    total_bytes = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime, default=utcnow)
    stopped_at = Column(DateTime, nullable=True)


class NetworkAnomalyModel(Base):
    __tablename__ = "network_anomalies"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    anomaly_type = Column(String(64), nullable=False) # 'traffic_spike', 'gateway_mac_change', 'unknown_device', 'excessive_latency'
    severity = Column(String(16), nullable=False) # 'critical', 'high', 'medium', 'low'
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)
    target = Column(String(255), nullable=True)
    confidence = Column(String(32), default="confirmed") # 'confirmed', 'potential'
    threshold_trigger = Column(String(128), nullable=True)
    detected_at = Column(DateTime, default=utcnow)
    status = Column(String(32), default="active") # 'active', 'acknowledged', 'resolved', 'false_positive'
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    notes = Column(Text, nullable=True)


class DeviceObservationModel(Base):
    __tablename__ = "device_observations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("network_devices.id"), nullable=True, index=True)
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(17), nullable=True, index=True)
    interface_name = Column(String(128), nullable=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    scan_id = Column(String(64), ForeignKey("network_scans.id", ondelete="SET NULL"), nullable=True, index=True)
    source = Column(String(32), nullable=False, default="arp") # 'arp', 'tcp_probe', 'traffic_monitor', 'dhcp', 'mdns'
    response_status = Column(String(32), default="responding") # 'responding', 'unresponsive', 'conflict'
    confidence = Column(String(32), default="confirmed") # 'confirmed', 'high', 'heuristic'


class IntelligenceEventModel(Base):
    __tablename__ = "intelligence_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    event_id = Column(String(64), unique=True, index=True, nullable=False)
    category = Column(String(64), nullable=False) # 'device', 'traffic', 'security', 'dns', 'gateway', 'port'
    severity = Column(String(16), nullable=False) # 'info', 'low', 'medium', 'high', 'critical'
    confidence = Column(String(32), nullable=False) # 'confirmed', 'high', 'moderate', 'heuristic'
    timestamp = Column(DateTime, default=utcnow, index=True)
    affected_device_ip = Column(String(45), nullable=True, index=True)
    affected_device_mac = Column(String(17), nullable=True, index=True)
    evidence_references = Column(Text, nullable=False) # JSON dictionary of raw telemetry & scan refs
    explanation = Column(Text, nullable=False)
    recommended_action = Column(Text, nullable=False)
    investigation_status = Column(String(32), default="unreviewed") # 'unreviewed', 'investigating', 'acknowledged', 'resolved', 'dismissed'
    resolved_at = Column(DateTime, nullable=True)


class AlertNotificationModel(Base):
    __tablename__ = "alert_notifications"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    alert_type = Column(String(64), nullable=False, index=True) # 'anomaly', 'intelligence', 'security', 'system'
    severity = Column(String(16), nullable=False, index=True) # 'critical', 'high', 'medium', 'low', 'info'
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    target = Column(String(255), nullable=True)
    source = Column(String(64), nullable=False, default="netscope_engine")
    status = Column(String(32), default="active", index=True) # 'active', 'acknowledged', 'resolved'
    dispatched_webhook = Column(Boolean, default=False)
    dispatched_email = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow, index=True)
    acknowledged_at = Column(DateTime, nullable=True)
    resolved_at = Column(DateTime, nullable=True)

