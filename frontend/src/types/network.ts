export interface HealthInfo {
  status: string;
  version: string;
  platform: string;
  db_connected: boolean;
  timestamp: string;
  packet_capture_capable?: boolean;
  packet_capture_mode?: string;
  packet_capture_privilege_status?: string;
}

export interface NetworkInterface {
  name: string;
  ip_address: string | null;
  ipv6_address?: string | null;
  netmask: string | null;
  broadcast: string | null;
  mac_address: string | null;
  is_up: boolean;
  speed_mbps: number | null;
  is_default: boolean;
  interface_type?: string | null;
  index?: number | null;
}

export interface NetworkOverview {
  active_interface: string;
  local_ip: string;
  public_ip: string | null;
  subnet_mask: string;
  cidr: string;
  default_gateway: string | null;
  gateway_mac: string | null;
  dns_servers: string[];
  internet_connected: boolean;
  gateway_connected?: boolean;
  current_latency_ms: number | null;
  tcp_latency_ms?: number | null;
  packet_loss_pct: number;
  download_kbps: number;
  upload_kbps: number;
  health_score: number;
  connected_devices_count: number;
  offline_devices_count?: number;
  stale_devices_count?: number;
  jitter_ms?: number | null;
  peak_download_kbps?: number;
  peak_upload_kbps?: number;
  total_outages?: number;
  last_outage_seconds?: number;
}

export interface DiscoveredDevice {
  id?: number;
  ip: string;
  ipv6_address?: string | null;
  mac: string | null;
  vendor: string;
  hostname: string | null;
  custom_name?: string | null;
  notes?: string | null;
  category?: string | null;
  is_trusted?: boolean;
  is_gateway: boolean;
  is_local_host: boolean;
  status: string;
  missed_scans?: number;
  evidence_type?: string | null;
  response_time_ms: number | null;
  first_seen?: string;
  last_seen?: string;
}

export interface PresenceEvent {
  event_type: 'device_joined' | 'device_left' | 'device_updated';
  timestamp: string;
  device_id?: number | null;
  ip: string;
  mac?: string | null;
  name: string;
  vendor: string;
  status: string;
  previous_status?: string | null;
  summary: string;
}

export interface PresenceStatus {
  enabled: boolean;
  paused: boolean;
  scanning: boolean;
  interval_seconds: number;
  offline_threshold: number;
  last_scanned_at: string | null;
  last_scan_status: string | null;
  last_scan_duration_seconds: number | null;
  last_scanned_cidr: string | null;
  last_error: string | null;
  recent_events: PresenceEvent[];
}

export interface DeviceUpdateRequest {
  custom_name?: string | null;
  notes?: string | null;
  category?: string | null;
  is_trusted?: boolean;
}

export interface GatewayBaselineResponse {
  gateway_ip: string | null;
  detected_mac: string | null;
  confirmed_mac?: string | null;
  baseline_mac: string | null;
  status: 'confirmed' | 'unconfirmed' | 'mismatch' | 'no_gateway';
  confirmed_at: string | null;
  history_count?: number;
}

export interface DeviceDiscoverResponse {
  scan_id: string;
  scanned_cidr?: string | null;
  total_targets?: number;
  total_scanned?: number;
  total_discovered: number;
  duration_seconds: number;
  status?: string;
  devices: DiscoveredDevice[];
}

export interface DNSServerProbe {
  ip: string;
  status: 'online' | 'degraded' | 'offline' | string;
  latency_ms: number | null;
  error?: string | null;
}

export interface TopologyNodeData {
  label: string;
  subLabel?: string;
  ip?: string;
  ipv6?: string | null;
  mac?: string | null;
  vendor?: string;
  hostname?: string | null;
  custom_name?: string | null;
  notes?: string | null;
  is_trusted?: boolean;
  device_id?: number | null;
  category?: string | null;
  status: string;
  nodeType: 'internet' | 'gateway' | 'host' | 'device' | 'dns';
  health_status?: 'healthy' | 'degraded' | 'offline' | string | null;
  latency_ms?: number | null;
  tcp_latency_ms?: number | null;
  packet_loss_pct?: number | null;
  public_ip?: string | null;
  dns_servers?: string[];
  dns_probes?: DNSServerProbe[];
  connected_device_count?: number | null;
  online_device_count?: number | null;
  stale_device_count?: number | null;
  offline_device_count?: number | null;
  missed_scans?: number;
  evidence_type?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface TopologyNode {
  id: string;
  type: string;
  data: TopologyNodeData;
  position: { x: number; y: number };
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  label?: string | null;
  animated: boolean;
  style?: Record<string, any>;
  labelStyle?: Record<string, any>;
  labelBgStyle?: Record<string, any>;
}

export interface TopologyResponse {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  online_device_count?: number;
  stale_device_count?: number;
  offline_device_count?: number;
  connected_devices_to_router?: number;
  gateway_ip?: string | null;
  gateway_status?: string;
  gateway_latency_ms?: number | null;
  dns_servers?: string[];
  dns_probes?: DNSServerProbe[];
  internet_connected?: boolean;
  internet_latency_ms?: number | null;
  internet_tcp_latency_ms?: number | null;
  internet_packet_loss_pct?: number;
  public_ip?: string | null;
  updated_at?: string | null;
}

export interface PingResponse {
  target: string;
  packets_transmitted: number;
  packets_received: number;
  packet_loss_pct: number;
  min_rtt_ms: number | null;
  avg_rtt_ms: number | null;
  max_rtt_ms: number | null;
  history?: number[];
  raw_output: string | null;
}

export interface DNSResponse {
  domain: string;
  record_type?: string;
  resolved_by: string;
  records: Record<string, string[]>;
  query_time_ms: number;
  status?: string;
  statuses_by_type?: Record<string, string>;
}

export interface TracerouteHop {
  hop: number;
  ip: string | null;
  hostname: string | null;
  rtt_ms: number | null;
  timed_out: boolean;
}

export interface TracerouteResponse {
  target: string;
  total_hops: number;
  hops: TracerouteHop[];
  status?: 'completed' | 'timed_out' | 'error' | string;
  error_message?: string | null;
}

export interface IPInfoResponse {
  input: string;
  ip_version: number;
  network_address: string;
  netmask: string;
  broadcast_address: string | null;
  usable_host_range: string[];
  total_hosts: number;
  usable_hosts: number;
  is_private: boolean;
  is_loopback: boolean;
  binary_representation: string;
}

export interface PortResult {
  port: number;
  state: 'open' | 'closed' | 'filtered' | 'error' | 'not_scanned' | 'timed_out';
  service: string | null;
  banner: string | null;
  rtt_ms: number | null;
}

export interface PortScanResponse {
  target: string;
  total_scanned: number;
  open_count: number;
  status?: string;
  timed_out?: boolean;
  elapsed_seconds?: number;
  results: PortResult[];
}

export interface SecurityFinding {
  id?: number;
  rule_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  category: string;
  description: string;
  evidence: string;
  impact: string;
  remediation: string;
  status: 'active' | 'acknowledged' | 'resolved' | string;
  target?: string | null;
  created_at?: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  updated_at?: string | null;
}

export interface TelemetryPayload {
  type: string;
  timestamp: string;
  bandwidth: {
    download_bytes_per_sec: number;
    upload_bytes_per_sec: number;
    download_formatted: string;
    upload_formatted: string;
  };
  ping_ms: number | null;
  tcp_latency_ms?: number | null;
  packet_loss_pct: number;
  interface: string;
  is_connected: boolean;
  gateway_connected?: boolean | null;
  jitter_ms?: number | null;
  outage_active?: boolean;
  total_outages?: number;
}

export interface DatabaseBackupItem {
  filename: string;
  size_bytes: number;
  created_at: string;
}

export interface AlertNotification {
  id?: number;
  alert_type: string;
  severity: 'low' | 'medium' | 'high' | 'critical' | 'info';
  title: string;
  message: string;
  target?: string | null;
  source: string;
  status: 'active' | 'acknowledged' | 'resolved';
  dispatched_webhook: boolean;
  dispatched_email: boolean;
  created_at?: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
}

export interface AlertPreferences {
  webhook_url?: string;
  email_enabled?: boolean;
  smtp_host?: string;
  smtp_port?: number;
  smtp_user?: string;
  smtp_password?: string;
  recipient_email?: string;
  min_severity?: string;
}

export interface AnomalyEvent {
  id?: number;
  anomaly_type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  title: string;
  description: string;
  evidence: string;
  target?: string | null;
  confidence?: string;
  threshold_trigger?: string | null;
  detected_at: string;
  status?: string;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  notes?: string | null;
}

export interface AnomalyThresholds {
  traffic_spike_kbps?: number;
  packet_loss_pct?: number;
  latency_surge_ms?: number;
}

export interface IntelligenceEvent {
  id?: number;
  event_id: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  confidence: string;
  timestamp: string;
  affected_device_ip?: string | null;
  affected_device_mac?: string | null;
  evidence_references: string;
  explanation: string;
  recommended_action: string;
  investigation_status: string;
  title?: string;
  resolved_at?: string | null;
}

export interface PacketCaptureSession {
  id: string;
  interface_name: string;
  status: string;
  total_packets: number;
  tcp_packets: number;
  udp_packets: number;
  icmp_packets: number;
  dns_packets: number;
  other_packets: number;
  total_bytes: number;
  duration_seconds: number;
  error_message?: string | null;
  started_at: string;
  stopped_at?: string | null;
}

export interface TCPStatistics {
  packets: number;
  bytes: number;
  syn_count: number;
  ack_count: number;
  fin_count: number;
  rst_count: number;
  top_ports: Record<string, number>;
}

export interface UDPStatistics {
  packets: number;
  bytes: number;
  top_ports: Record<string, number>;
}

export interface ICMPStatistics {
  packets: number;
  bytes: number;
  echo_request_count: number;
  echo_reply_count: number;
  other_icmp_count: number;
}

export interface DNSStatistics {
  packets: number;
  bytes: number;
  queries: number;
  responses: number;
  recent_qnames: string[];
}

export interface SupportedCaptureInterface {
  name: string;
  ip_address?: string | null;
  interface_type: string;
  is_up: boolean;
  capture_capable: boolean;
  driver_name?: string | null;
}

export interface PacketStats {
  total_packets: number;
  tcp_packets: number;
  udp_packets: number;
  icmp_packets: number;
  dns_packets: number;
  arp_packets?: number;
  ipv6_packets?: number;
  other_packets: number;
  total_bytes: number;
  protocols?: Record<string, number>;
  duration_seconds: number;
  packets_per_sec?: number;
  bytes_per_sec?: number;
  tcp_stats?: TCPStatistics;
  udp_stats?: UDPStatistics;
  icmp_stats?: ICMPStatistics;
  dns_stats?: DNSStatistics;
}

export interface PacketHeaderRecord {
  id?: number;
  timestamp: string;
  epoch_ts?: number;
  interface_name?: string | null;
  protocol: string;
  transport?: string;
  src_mac?: string | null;
  dst_mac?: string | null;
  ethertype?: string | null;
  src_ip: string;
  dst_ip: string;
  ip_version?: number | null;
  ttl?: number | null;
  protocol_number?: number | null;
  protocol_name?: string | null;
  src_port: number | null;
  dst_port: number | null;
  tcp_flags?: string | null;
  tcp_flags_detail?: Record<string, boolean>;
  seq_num?: number | null;
  ack_num?: number | null;
  length: number;
  payload_size?: number;
  tls_sni?: string | null;
  http_info?: string | null;
  dns_qname?: string | null;
  dns_answers?: string[];
  direction?: 'outbound' | 'inbound' | 'local' | 'external' | string | null;
  src_hostname?: string | null;
  dst_hostname?: string | null;
  src_vendor?: string | null;
  dst_vendor?: string | null;
  payload_ascii?: string | null;
  payload_hex?: string | null;
  summary: string;
}

export interface PacketCaptureStatus {
  is_capturing?: boolean;
  is_running?: boolean;
  stop_pending?: boolean;
  session_status?: string;
  supported?: boolean;
  capture_backend?: string;
  has_pcap_data?: boolean;
  session_id?: string | null;
  interface_name?: string | null;
  max_packets?: number | null;
  protocol_filter?: string | null;
  bpf_filter?: string | null;
  window_seconds?: number | null;
  stats?: PacketStats;
  note?: string | null;
  error_message?: string | null;
  total_captured?: number;
  protocol_distribution?: Record<string, number>;
  top_conversations?: { src: string; dst: string; protocol: string; packets: number; bytes: number; last_seen?: string }[];
  recent_packets?: PacketHeaderRecord[];
  supported_interfaces?: SupportedCaptureInterface[];
  finalized?: boolean;
  start_time?: string | null;
  error?: string | null;
}

export interface LearningTopic {
  id: string;
  title: string;
  category: string;
  difficulty?: 'beginner' | 'intermediate' | 'advanced';
  summary: string;
  explanation: string;
  how_netscope_measures?: string;
  current_value?: string | null;
  recommended_reading?: string | null;
  key_takeaways?: string[];
  live_metric_key?: string | null;
}

export interface PaginatedDevicesResponse {
  devices: DiscoveredDevice[];
  total_count: number;
  items?: DiscoveredDevice[];
  total?: number;
  page: number;
  page_size: number;
  total_pages: number;
}

