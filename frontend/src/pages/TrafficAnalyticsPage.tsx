import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useSharedTelemetry } from '../hooks/TelemetryContext';
import { api } from '../services/api';
import {
  NetworkInterface,
  PacketCaptureStatus,
  PacketCaptureSession,
  PacketHeaderRecord
} from '../types/network';
import { StatCard } from '../components/common/StatCard';
import { Badge } from '../components/common/Badge';
import { PacketDetailDrawer } from '../components/common/PacketDetailDrawer';
import {
  BarChart3,
  ArrowDown,
  ArrowUp,
  Activity,
  Layers,
  Radio,
  RefreshCw,
  Download,
  Upload,
  Search,
  Wifi,
  Server,
  Zap,
  Percent,
  Play,
  Square,
  Pause,
  Trash2,
  ShieldAlert,
  History,
  CheckCircle2,
  Clock
} from 'lucide-react';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer
} from 'recharts';

export const TrafficAnalyticsPage: React.FC = () => {
  const { history, telemetry } = useSharedTelemetry();
  const [interfaces, setInterfaces] = useState<NetworkInterface[]>([]);
  const [selectedInterface, setSelectedInterface] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [switching, setSwitching] = useState<boolean>(false);
  const [packetStatus, setPacketStatus] = useState<PacketCaptureStatus | null>(null);
  const [sessions, setSessions] = useState<PacketCaptureSession[]>([]);
  const [captureLoading, setCaptureLoading] = useState<boolean>(false);
  const [maxPackets, setMaxPackets] = useState<number>(500);
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [bpfFilter, setBpfFilter] = useState<string>('');
  const [windowSeconds, setWindowSeconds] = useState<number | null>(null);

  // Packet Inspector state (live WebSocket feed + client filters + drawer)
  const [streamPackets, setStreamPackets] = useState<PacketHeaderRecord[]>([]);
  const [selectedPacket, setSelectedPacket] = useState<PacketHeaderRecord | null>(null);
  const [streamPaused, setStreamPaused] = useState<boolean>(false);
  const streamPausedRef = useRef<boolean>(false);
  const [rowProtoFilter, setRowProtoFilter] = useState<string>('ALL');
  const [rowDirectionFilter, setRowDirectionFilter] = useState<string>('ALL');
  const [rowIpFilter, setRowIpFilter] = useState<string>('');
  const [rowPortFilter, setRowPortFilter] = useState<string>('');
  const [rowDnsFilter, setRowDnsFilter] = useState<string>('');
  const [rowKeywordFilter, setRowKeywordFilter] = useState<string>('');
  const [packetNotice, setPacketNotice] = useState<string | null>(null);
  const pcapInputRef = useRef<HTMLInputElement | null>(null);
  const packetWsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    streamPausedRef.current = streamPaused;
  }, [streamPaused]);

  const downloadBlob = (blob: Blob, filename: string) => {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    document.body.removeChild(a);
  };

  const fetchInterfaces = async () => {
    try {
      setLoading(true);
      const data = await api.getInterfaces();
      setInterfaces(data);
      if (!selectedInterface && data.length > 0) {
        const def = data.find((i) => i.is_default) || data[0];
        setSelectedInterface(def.name);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const fetchSessions = async () => {
    try {
      const sess = await api.getPacketSessions(20);
      setSessions(sess);
    } catch (e) {
      // ignore
    }
  };

  const fetchPacketStatus = async (customWindow?: number | null) => {
    try {
      const effectiveWindow = customWindow !== undefined ? customWindow : windowSeconds;
      const status = await api.getPacketCaptureStatus(effectiveWindow);
      setPacketStatus(status);
      if (!streamPausedRef.current) {
        if (status.recent_packets && status.recent_packets.length > 0) {
          setStreamPackets(status.recent_packets);
        } else if (status.total_captured === 0) {
          setStreamPackets([]);
        }
      }
      await fetchSessions();
    } catch (e) {
      // ignore
    }
  };

  useEffect(() => {
    fetchPacketStatus();
    fetchSessions();
  }, [windowSeconds]);

  const isCapturing = Boolean(packetStatus?.is_capturing || packetStatus?.is_running);

  // Connect /ws/packets for rate-limited live packet streaming while capturing
  useEffect(() => {
    if (!isCapturing) {
      if (packetWsRef.current) {
        try {
          packetWsRef.current.close();
        } catch {
          // ignore
        }
        packetWsRef.current = null;
      }
      return;
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws/packets`;
    const ws = new WebSocket(wsUrl);
    packetWsRef.current = ws;

    ws.onmessage = (event) => {
      if (streamPausedRef.current) return;
      try {
        const payload = JSON.parse(event.data);
        if (payload.type === 'packet_snapshot' && Array.isArray(payload.packets)) {
          setStreamPackets(payload.packets.slice(0, 250));
        } else if (payload.type === 'packet_frame' && payload.packet) {
          setStreamPackets((prev) => [payload.packet, ...prev].slice(0, 250));
        }
      } catch {
        // ignore parse errors
      }
    };

    const pollInterval = setInterval(() => fetchPacketStatus(), 1500);

    return () => {
      clearInterval(pollInterval);
      try {
        ws.close();
      } catch {
        // ignore
      }
      packetWsRef.current = null;
    };
  }, [isCapturing, windowSeconds]);

  const handleStartCapture = async () => {
    try {
      setCaptureLoading(true);
      const status = await api.startPacketCapture(
        maxPackets,
        selectedInterface || undefined,
        protocolFilter,
        bpfFilter || undefined
      );
      setPacketStatus(status);
      if (status.recent_packets) {
        setStreamPackets(status.recent_packets);
      }
      await fetchSessions();
    } catch (err: any) {
      alert(`Capture failed: ${err.message || err}`);
    } finally {
      setCaptureLoading(false);
    }
  };

  const handleStopCapture = async () => {
    try {
      setCaptureLoading(true);
      await api.stopPacketCapture();
      await fetchPacketStatus();
      await fetchSessions();
    } catch (err: any) {
      alert(`Stop failed: ${err.message || err}`);
    } finally {
      setCaptureLoading(false);
    }
  };

  const handleExportPcap = async () => {
    try {
      const blob = await api.exportPcap();
      downloadBlob(blob, `netscope_capture_${Date.now()}.pcap`);
    } catch (err: any) {
      alert(`PCAP Export failed: ${err.message || err}`);
    }
  };

  const handleUploadPcap = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      setCaptureLoading(true);
      const status = await api.uploadPcap(file);
      setPacketStatus(status);
      setStreamPackets(status.recent_packets || []);
    } catch (err: any) {
      alert(`PCAP Inspection failed: ${err.message || err}`);
    } finally {
      setCaptureLoading(false);
      e.target.value = '';
    }
  };

  const handleClearPackets = async () => {
    try {
      setCaptureLoading(true);
      const status = await api.clearPacketBuffer();
      setPacketStatus(status);
      setStreamPackets([]);
      setSelectedPacket(null);
      setPacketNotice('Packet capture buffer cleared.');
      setTimeout(() => setPacketNotice(null), 2500);
    } catch (err: any) {
      setPacketNotice(`Clear failed: ${err.message || err}`);
    } finally {
      setCaptureLoading(false);
    }
  };

  const handleExportFilteredPackets = (format: 'json' | 'csv') => {
    if (inspectorPackets.length === 0) return;
    if (format === 'json') {
      const blob = new Blob([JSON.stringify(inspectorPackets, null, 2)], { type: 'application/json' });
      downloadBlob(blob, `netscope_packets_${Date.now()}.json`);
      return;
    }
    const headers = ['id', 'timestamp', 'direction', 'protocol', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'tcp_flags', 'length', 'dns_qname', 'tls_sni', 'summary'];
    const esc = (v: unknown) => {
      const s = v === null || v === undefined ? '' : String(v);
      const safe = /^[=+\-@\t\r\n]/.test(s) ? `'${s}` : s;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const rows = [headers.join(',')];
    for (const p of inspectorPackets) {
      rows.push(headers.map((h) => esc((p as Record<string, any>)[h])).join(','));
    }
    downloadBlob(new Blob([rows.join('\n')], { type: 'text/csv' }), `netscope_packets_${Date.now()}.csv`);
  };

  const inspectorPackets = useMemo(() => {
    const sourceList = streamPackets.length > 0 ? streamPackets : (packetStatus?.recent_packets || []);
    return sourceList.filter((pkt) => {
      if (rowProtoFilter !== 'ALL' && !pkt.protocol.toUpperCase().includes(rowProtoFilter.toUpperCase())) {
        return false;
      }
      if (rowDirectionFilter !== 'ALL' && (pkt.direction || '').toLowerCase() !== rowDirectionFilter) {
        return false;
      }
      if (rowIpFilter.trim()) {
        const q = rowIpFilter.trim().toLowerCase();
        if (!pkt.src_ip.toLowerCase().includes(q) && !pkt.dst_ip.toLowerCase().includes(q)) {
          return false;
        }
      }
      if (rowPortFilter.trim()) {
        const pStr = rowPortFilter.trim();
        if (String(pkt.src_port ?? '') !== pStr && String(pkt.dst_port ?? '') !== pStr) {
          return false;
        }
      }
      if (rowDnsFilter.trim()) {
        const dq = rowDnsFilter.trim().toLowerCase();
        const dnsHay = [pkt.dns_qname || '', ...(pkt.dns_answers || [])].join(' ').toLowerCase();
        if (!dnsHay.includes(dq)) {
          return false;
        }
      }
      if (rowKeywordFilter.trim()) {
        const kw = rowKeywordFilter.trim().toLowerCase();
        const hay = [
          pkt.summary,
          pkt.payload_ascii || '',
          pkt.tls_sni || '',
          pkt.http_info || '',
          pkt.dns_qname || '',
          pkt.src_hostname || '',
          pkt.dst_hostname || '',
          pkt.src_vendor || '',
          pkt.dst_vendor || ''
        ].join(' ').toLowerCase();
        if (!hay.includes(kw)) {
          return false;
        }
      }
      return true;
    });
  }, [streamPackets, packetStatus?.recent_packets, rowProtoFilter, rowDirectionFilter, rowIpFilter, rowPortFilter, rowDnsFilter, rowKeywordFilter]);

  useEffect(() => {
    fetchInterfaces();
  }, []);

  useEffect(() => {
    if (telemetry?.interface && !selectedInterface) {
      setSelectedInterface(telemetry.interface);
    }
  }, [telemetry?.interface]);

  const handleInterfaceChange = async (e: React.ChangeEvent<HTMLSelectElement>) => {
    const ifaceName = e.target.value;
    setSelectedInterface(ifaceName);
    try {
      setSwitching(true);
      await api.selectInterface(ifaceName);
    } catch (err: any) {
      alert(`Failed to switch interface: ${err.message || err}`);
    } finally {
      setSwitching(false);
    }
  };

  const handleExportHistory = async (format: 'json' | 'csv') => {
    try {
      const blob = await api.exportHistory(format);
      downloadBlob(blob, `netscope_scan_history_${Date.now()}.${format}`);
    } catch (err: any) {
      alert(`Export failed: ${err.message || err}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-cyber-border">
        <div>
          <h1 className="text-xl font-bold text-cyber-text tracking-tight flex items-center gap-2">
            Network Traffic & Throughput Analytics
            <Badge variant="cyan">Real psutil Metrics</Badge>
          </h1>
          <p className="text-xs text-cyber-subtext mt-1">
            Interface-level byte counters, measured throughput deltas, and packet transmission statistics
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto flex-wrap">
          {/* Interface Selector Dropdown */}
          <div className="flex items-center gap-2 bg-cyber-card border border-cyber-border rounded-lg px-3 py-1.5 text-xs">
            <Wifi className="w-3.5 h-3.5 text-cyber-cyan" />
            <span className="text-cyber-subtext font-mono">Adapter:</span>
            <select
              value={selectedInterface || telemetry?.interface || ''}
              onChange={handleInterfaceChange}
              disabled={switching || loading}
              className="bg-transparent text-cyber-text font-mono focus:outline-none cursor-pointer max-w-[200px] truncate"
            >
              {interfaces.map((iface) => (
                <option key={iface.name} value={iface.name} className="bg-cyber-bg text-cyber-text">
                  {iface.name} {iface.ip_address ? `(${iface.ip_address})` : '(No IP)'} {iface.is_default ? '★' : ''}
                </option>
              ))}
            </select>
            {switching && <RefreshCw className="w-3 h-3 animate-spin text-cyber-cyan" />}
          </div>

          {/* Export Controls */}
          <div className="flex items-center gap-1 bg-cyber-card border border-cyber-border rounded-lg p-0.5">
            <button
              onClick={() => handleExportHistory('csv')}
              className="px-2.5 py-1 text-xs font-medium text-cyber-subtext hover:text-cyber-cyan transition-colors flex items-center gap-1"
              title="Export historical metrics as CSV"
            >
              <Download className="w-3 h-3" /> CSV
            </button>
            <span className="text-cyber-border">|</span>
            <button
              onClick={() => handleExportHistory('json')}
              className="px-2.5 py-1 text-xs font-medium text-cyber-subtext hover:text-cyber-cyan transition-colors flex items-center gap-1"
              title="Export historical metrics as JSON"
            >
              <Download className="w-3 h-3" /> JSON
            </button>
          </div>

          <button
            onClick={fetchInterfaces}
            disabled={loading}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* KPI Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Download Throughput"
          value={telemetry?.bandwidth.download_formatted || '0 KB/s'}
          subtitle={`Adapter: ${telemetry?.interface || 'Default'}`}
          icon={ArrowDown}
          variant="cyan"
        />

        <StatCard
          title="Upload Throughput"
          value={telemetry?.bandwidth.upload_formatted || '0 KB/s'}
          subtitle="Instantaneous TX Rate"
          icon={ArrowUp}
          variant="emerald"
        />

        <StatCard
          title="ICMP Ping Latency"
          value={telemetry?.ping_ms != null ? `${Math.round(telemetry.ping_ms)} ms` : 'N/A'}
          subtitle={telemetry?.tcp_latency_ms != null ? `TCP: ${Math.round(telemetry.tcp_latency_ms)} ms` : 'Multi-probe ICMP'}
          icon={Zap}
          variant="purple"
        />

        <StatCard
          title="Packet Loss"
          value={telemetry?.packet_loss_pct != null ? `${telemetry.packet_loss_pct.toFixed(1)}%` : '0%'}
          subtitle={telemetry?.is_connected ? 'Gateway Reachable' : 'Gateway Unreachable'}
          icon={Percent}
          variant={telemetry?.packet_loss_pct && telemetry.packet_loss_pct > 5 ? 'rose' : 'cyan'}
        />
      </div>

      {/* Primary Traffic Throughput Graph */}
      <div className="bg-cyber-card border border-cyber-border rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-cyber-text">Historical Telemetry Stream</h3>
            <p className="text-xs text-cyber-subtext">Recent sliding window throughput measurements (KB/s)</p>
          </div>
          <span className="text-[11px] font-mono text-cyber-subtext">
            Monitored: <strong className="text-cyber-cyan">{telemetry?.interface || 'All'}</strong>
          </span>
        </div>

        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <defs>
                <linearGradient id="downGradient2" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.4} />
                  <stop offset="95%" stopColor="#06B6D4" stopOpacity={0.0} />
                </linearGradient>
                <linearGradient id="upGradient2" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#10B981" stopOpacity={0.4} />
                  <stop offset="95%" stopColor="#10B981" stopOpacity={0.0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="time" stroke="#475569" fontSize={10} tickLine={false} />
              <YAxis stroke="#475569" fontSize={10} tickLine={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#111827',
                  borderColor: '#1E293B',
                  borderRadius: '8px',
                  fontSize: '12px'
                }}
              />
              <Area
                type="monotone"
                dataKey="downKbps"
                name="Download (KB/s)"
                stroke="#06B6D4"
                fillOpacity={1}
                fill="url(#downGradient2)"
              />
              <Area
                type="monotone"
                dataKey="upKbps"
                name="Upload (KB/s)"
                stroke="#10B981"
                fillOpacity={1}
                fill="url(#upGradient2)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Latency Jitter Graph */}
      <div className="bg-cyber-card border border-cyber-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-cyber-text mb-4">Round-Trip Latency History (ms)</h3>
        <div className="h-48 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <XAxis dataKey="time" stroke="#475569" fontSize={10} tickLine={false} />
              <YAxis stroke="#475569" fontSize={10} tickLine={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#111827',
                  borderColor: '#1E293B',
                  borderRadius: '8px',
                  fontSize: '12px'
                }}
              />
              <Bar dataKey="ping" name="Latency (ms)" fill="#38BDF8" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Packet Inspection & Protocol Distribution Engine */}
      <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-cyber-border pb-4">
          <div>
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyber-cyan" />
              <h3 className="text-sm font-semibold text-cyber-text">Real-Time Packet & Protocol Inspection</h3>
              {isCapturing && (
                <span className="flex items-center gap-1 text-[10px] font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-800/40 px-2 py-0.5 rounded">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping" />
                  CAPTURING
                </span>
              )}
            </div>
            <p className="text-xs text-cyber-subtext mt-0.5">
              Opt-in non-invasive network layer telemetry • Zero payload inspection • Scapy / Npcap Raw Socket
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={bpfFilter}
              onChange={(e) => setBpfFilter(e.target.value)}
              disabled={isCapturing}
              placeholder="BPF Filter (e.g. tcp port 80)"
              aria-label="BPF Filter"
              className="bg-cyber-surface border border-cyber-border rounded-lg px-2.5 py-1.5 text-xs font-mono text-cyber-text placeholder:text-slate-600 focus:outline-none focus:border-cyber-cyan disabled:opacity-50 w-44"
            />

            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              disabled={isCapturing || Boolean(bpfFilter.trim())}
              aria-label="Protocol Filter"
              className="bg-cyber-surface border border-cyber-border rounded-lg px-2 py-1.5 text-xs font-mono text-cyber-text focus:outline-none focus:border-cyber-cyan disabled:opacity-50"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP">TCP Only</option>
              <option value="UDP">UDP Only</option>
              <option value="ICMP">ICMP Only</option>
              <option value="DNS">DNS Only</option>
              <option value="ARP">ARP Only</option>
              <option value="HTTP">HTTP</option>
              <option value="HTTPS">HTTPS</option>
            </select>

            <select
              value={maxPackets}
              onChange={(e) => setMaxPackets(Number(e.target.value))}
              disabled={isCapturing}
              aria-label="Max Packets"
              className="bg-cyber-surface border border-cyber-border rounded-lg px-2 py-1.5 text-xs font-mono text-cyber-text focus:outline-none focus:border-cyber-cyan disabled:opacity-50"
            >
              <option value={100}>100 Pkts</option>
              <option value={500}>500 Pkts</option>
              <option value={1000}>1000 Pkts</option>
              <option value={2000}>2000 Pkts</option>
            </select>

            <select
              value={windowSeconds ?? ''}
              onChange={(e) => setWindowSeconds(e.target.value ? Number(e.target.value) : null)}
              aria-label="Time Window Filter"
              className="bg-cyber-surface border border-cyber-border rounded-lg px-2 py-1.5 text-xs font-mono text-cyber-text focus:outline-none focus:border-cyber-cyan"
            >
              <option value="">All Session</option>
              <option value={10}>Last 10s</option>
              <option value={30}>Last 30s</option>
              <option value={60}>Last 60s</option>
              <option value={300}>Last 5m</option>
            </select>

            {!isCapturing ? (
              <button
                onClick={handleStartCapture}
                disabled={captureLoading}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-cyan text-black font-semibold text-xs hover:bg-cyber-cyan/90 transition-colors disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Start Capture ({maxPackets} Pkts)</span>
              </button>
            ) : (
              <button
                onClick={handleStopCapture}
                disabled={captureLoading || Boolean(packetStatus?.stop_pending)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-600 text-white font-semibold text-xs hover:bg-rose-500 transition-colors disabled:opacity-50"
              >
                <Square className="w-3.5 h-3.5" />
                <span>{packetStatus?.stop_pending ? 'Stopping...' : 'Stop Capture'}</span>
              </button>
            )}

            <button
              onClick={handleExportPcap}
              disabled={!packetStatus?.has_pcap_data}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border hover:border-emerald-500 text-xs font-medium text-emerald-400 transition-colors disabled:opacity-40"
              title="Export captured packets as .pcap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export .PCAP</span>
            </button>

            <input
              ref={pcapInputRef}
              type="file"
              accept=".pcap,.pcapng,.cap"
              onChange={handleUploadPcap}
              className="hidden"
            />
            <button
              onClick={() => pcapInputRef.current?.click()}
              disabled={isCapturing || captureLoading}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors disabled:opacity-40"
              title="Upload and inspect an offline .pcap/.pcapng capture file"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Inspect .PCAP</span>
            </button>

            <button
              onClick={() => setStreamPaused((p) => !p)}
              className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                streamPaused
                  ? 'bg-amber-950/40 border-amber-600/60 text-amber-300'
                  : 'bg-cyber-surface border-cyber-border hover:border-cyber-cyan text-cyber-text'
              }`}
              title={streamPaused ? 'Resume live view updates' : 'Pause live view updates while inspecting'}
            >
              {streamPaused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              <span>{streamPaused ? 'Resume View' : 'Pause View'}</span>
            </button>

            <button
              onClick={handleClearPackets}
              disabled={captureLoading}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border hover:border-rose-500/60 text-xs font-medium text-cyber-subtext hover:text-rose-300 transition-colors disabled:opacity-40"
              title="Clear packet buffer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>

            <button
              onClick={() => fetchPacketStatus()}
              className="p-1.5 rounded-lg bg-cyber-surface border border-cyber-border hover:text-cyber-cyan text-cyber-subtext text-xs"
              title="Refresh capture state"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {packetNotice && (
          <div className="p-2.5 rounded-lg bg-cyan-950/30 border border-cyan-800/40 text-xs text-cyan-300 font-mono">
            {packetNotice}
          </div>
        )}

        {/* Driver Capability / System Notice */}
        {packetStatus?.note && (
          <div className={`p-3 rounded-lg border text-xs flex items-center gap-2.5 font-mono ${
            packetStatus.supported === false
              ? 'bg-amber-950/20 border-amber-800/40 text-amber-300'
              : 'bg-cyan-950/20 border-cyan-800/40 text-cyan-300'
          }`}>
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <div>
              <span className="font-bold block uppercase text-[10px]">
                {packetStatus.supported === false ? 'Packet Capture Driver Notice' : 'Capture Environment'}
              </span>
              <span>{packetStatus.note}</span>
            </div>
          </div>
        )}

        {(packetStatus?.error_message || packetStatus?.error) && (
          <div className="p-3 rounded-lg bg-rose-950/20 border border-rose-800/40 text-xs text-rose-300 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{packetStatus.error_message || packetStatus.error}</span>
          </div>
        )}

        {/* Protocol Distribution Grid */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {['TCP', 'UDP', 'ICMP', 'DNS', 'OTHER'].map((proto) => {
            const count =
              (packetStatus?.stats as Record<string, any> | undefined)?.[`${proto.toLowerCase()}_packets`] ??
              packetStatus?.protocol_distribution?.[proto] ??
              0;
            const total = packetStatus?.stats?.total_packets ?? packetStatus?.total_captured ?? 0;
            const pct = total > 0 ? ((count / total) * 100).toFixed(1) : '0';
            return (
              <div key={proto} className="bg-cyber-surface border border-cyber-border/70 rounded-lg p-3 text-center">
                <span className="text-[10px] font-mono text-cyber-subtext uppercase block">{proto}</span>
                <span className="text-base font-mono font-bold text-cyber-text mt-0.5 block">{count}</span>
                <span className="text-[10px] font-mono text-cyber-cyan">{pct}%</span>
              </div>
            );
          })}
        </div>

        {/* Protocol Sub-Statistics (Headers & Metadata Only) */}
        {packetStatus?.stats && packetStatus.stats.total_packets > 0 && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
            <div className="bg-cyber-surface/70 border border-cyber-border/60 rounded-lg p-3 space-y-1">
              <div className="text-[10px] uppercase text-cyber-cyan font-bold">TCP Header Flags</div>
              <div className="text-cyber-subtext">
                SYN: <strong className="text-cyber-text">{packetStatus.stats.tcp_stats?.syn_count ?? 0}</strong> •
                ACK: <strong className="text-cyber-text">{packetStatus.stats.tcp_stats?.ack_count ?? 0}</strong> •
                FIN: <strong className="text-cyber-text">{packetStatus.stats.tcp_stats?.fin_count ?? 0}</strong> •
                RST: <strong className="text-cyber-text">{packetStatus.stats.tcp_stats?.rst_count ?? 0}</strong>
              </div>
            </div>
            <div className="bg-cyber-surface/70 border border-cyber-border/60 rounded-lg p-3 space-y-1">
              <div className="text-[10px] uppercase text-emerald-400 font-bold">ICMP & ARP Activity</div>
              <div className="text-cyber-subtext">
                Echo Req: <strong className="text-cyber-text">{packetStatus.stats.icmp_stats?.echo_request_count ?? 0}</strong> •
                Reply: <strong className="text-cyber-text">{packetStatus.stats.icmp_stats?.echo_reply_count ?? 0}</strong> •
                ARP: <strong className="text-cyber-text">{packetStatus.stats.arp_packets ?? 0}</strong>
              </div>
            </div>
            <div className="bg-cyber-surface/70 border border-cyber-border/60 rounded-lg p-3 space-y-1">
              <div className="text-[10px] uppercase text-purple-400 font-bold">DNS Metadata</div>
              <div className="text-cyber-subtext">
                Queries: <strong className="text-cyber-text">{packetStatus.stats.dns_stats?.queries ?? 0}</strong> •
                Responses: <strong className="text-cyber-text">{packetStatus.stats.dns_stats?.responses ?? 0}</strong>
              </div>
            </div>
          </div>
        )}

        {/* Capture Telemetry Footer */}
        {packetStatus?.stats && (
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-cyber-subtext pt-2 border-t border-cyber-border/40">
            <span>Total Captured: <strong className="text-cyber-text">{packetStatus.stats.total_packets}</strong> packets</span>
            <span>Rate: <strong className="text-cyber-text">{(packetStatus.stats.packets_per_sec ?? 0).toFixed(1)} pkt/s</strong></span>
            <span>Bytes: <strong className="text-cyber-text">{(packetStatus.stats.total_bytes / 1024).toFixed(1)} KB</strong></span>
            <span>Duration: <strong className="text-cyber-cyan">{packetStatus.stats.duration_seconds.toFixed(1)}s</strong></span>
          </div>
        )}

        {/* Top Conversations Summary */}
        {packetStatus?.top_conversations && packetStatus.top_conversations.length > 0 && (
          <div className="space-y-2 mt-4">
            <div className="text-[11px] font-mono text-cyber-subtext uppercase tracking-wider">
              Top Network Conversations (Header Flow Summary)
            </div>
            <div className="overflow-x-auto border border-cyber-border rounded-lg">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-900/70 text-cyber-subtext uppercase text-[10px] border-b border-cyber-border">
                  <tr>
                    <th className="py-2 px-3">Protocol</th>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 px-3">Destination</th>
                    <th className="py-2 px-3">Packets</th>
                    <th className="py-2 px-3">Bytes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyber-border/40">
                  {packetStatus.top_conversations.slice(0, 8).map((c, idx) => (
                    <tr key={idx} className="hover:bg-cyber-surface/60">
                      <td className="py-1.5 px-3 text-cyber-cyan font-bold">{c.protocol}</td>
                      <td className="py-1.5 px-3 text-cyber-text">{c.src}</td>
                      <td className="py-1.5 px-3 text-cyber-text">{c.dst}</td>
                      <td className="py-1.5 px-3 font-bold">{c.packets}</td>
                      <td className="py-1.5 px-3 text-cyber-subtext">{c.bytes} B</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Filterable Live Packet Inspector Table */}
        <div className="space-y-3 mt-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
            <div className="text-[11px] font-mono text-cyber-subtext uppercase tracking-wider flex items-center gap-2">
              <span>Live & Offline Packet Inspector ({inspectorPackets.length} matching frames)</span>
              {packetStatus?.capture_backend && packetStatus.capture_backend !== 'none' && (
                <span className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 text-[10px]">
                  {packetStatus.capture_backend.toUpperCase()}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <select
                value={rowProtoFilter}
                onChange={(e) => setRowProtoFilter(e.target.value)}
                aria-label="Filter table by protocol"
                className="bg-cyber-surface border border-cyber-border rounded px-2 py-1 text-xs text-cyber-text focus:outline-none focus:border-cyber-cyan"
              >
                <option value="ALL">All Protos</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="HTTP">HTTP</option>
                <option value="TLS">TLS/HTTPS</option>
                <option value="DNS">DNS</option>
                <option value="ICMP">ICMP</option>
                <option value="ARP">ARP</option>
              </select>
              <select
                value={rowDirectionFilter}
                onChange={(e) => setRowDirectionFilter(e.target.value)}
                aria-label="Filter table by direction"
                className="bg-cyber-surface border border-cyber-border rounded px-2 py-1 text-xs text-cyber-text focus:outline-none focus:border-cyber-cyan"
              >
                <option value="ALL">All Dirs</option>
                <option value="outbound">Outbound</option>
                <option value="inbound">Inbound</option>
                <option value="local">Local LAN</option>
                <option value="external">External</option>
              </select>
              <input
                type="text"
                value={rowIpFilter}
                onChange={(e) => setRowIpFilter(e.target.value)}
                placeholder="Filter IP (Src/Dst)"
                className="bg-cyber-surface border border-cyber-border rounded px-2 py-1 text-xs text-cyber-text placeholder:text-slate-600 focus:outline-none focus:border-cyber-cyan w-32"
              />
              <input
                type="text"
                value={rowPortFilter}
                onChange={(e) => setRowPortFilter(e.target.value)}
                placeholder="Port"
                className="bg-cyber-surface border border-cyber-border rounded px-2 py-1 text-xs text-cyber-text placeholder:text-slate-600 focus:outline-none focus:border-cyber-cyan w-20"
              />
              <input
                type="text"
                value={rowDnsFilter}
                onChange={(e) => setRowDnsFilter(e.target.value)}
                placeholder="DNS query"
                className="bg-cyber-surface border border-cyber-border rounded px-2 py-1 text-xs text-cyber-text placeholder:text-slate-600 focus:outline-none focus:border-cyber-cyan w-28"
              />
              <div className="relative">
                <Search className="w-3 h-3 text-cyber-subtext absolute left-2 top-2" />
                <input
                  type="text"
                  value={rowKeywordFilter}
                  onChange={(e) => setRowKeywordFilter(e.target.value)}
                  placeholder="Payload / SNI / Vendor"
                  className="bg-cyber-surface border border-cyber-border rounded pl-6 pr-2 py-1 text-xs text-cyber-text placeholder:text-slate-600 focus:outline-none focus:border-cyber-cyan w-40"
                />
              </div>
              <button
                onClick={() => handleExportFilteredPackets('csv')}
                disabled={inspectorPackets.length === 0}
                className="px-2 py-1 rounded bg-cyber-surface border border-cyber-border hover:border-cyber-cyan text-[11px] text-cyber-subtext hover:text-cyber-cyan disabled:opacity-40"
                title="Export filtered packets as CSV"
              >
                CSV
              </button>
              <button
                onClick={() => handleExportFilteredPackets('json')}
                disabled={inspectorPackets.length === 0}
                className="px-2 py-1 rounded bg-cyber-surface border border-cyber-border hover:border-cyber-cyan text-[11px] text-cyber-subtext hover:text-cyber-cyan disabled:opacity-40"
                title="Export filtered packets as JSON"
              >
                JSON
              </button>
            </div>
          </div>

          {inspectorPackets.length === 0 ? (
            <div className="text-center py-6 text-xs font-mono text-cyber-subtext bg-black/30 rounded-lg border border-cyber-border/40">
              No packet frames captured or matching filters yet. Start a live capture or click "Inspect .PCAP" to analyze a capture file offline.
            </div>
          ) : (
            <div className="max-h-72 overflow-y-auto border border-cyber-border rounded-lg bg-black/40">
              <table className="w-full text-left text-[11px] font-mono">
                <thead className="bg-slate-900/90 text-cyber-subtext uppercase text-[10px] sticky top-0 border-b border-cyber-border">
                  <tr>
                    <th className="py-2 px-2.5">#</th>
                    <th className="py-2 px-2.5">Time</th>
                    <th className="py-2 px-2.5">Protocol</th>
                    <th className="py-2 px-2.5">Source</th>
                    <th className="py-2 px-2.5">Destination</th>
                    <th className="py-2 px-2.5">Flags</th>
                    <th className="py-2 px-2.5">Len</th>
                    <th className="py-2 px-2.5">Info / Layer 7</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyber-border/30">
                  {inspectorPackets.slice(0, 100).map((pkt, idx) => (
                    <tr
                      key={`${pkt.id ?? idx}-${pkt.timestamp}`}
                      onClick={() => setSelectedPacket(pkt)}
                      className="hover:bg-cyan-950/30 cursor-pointer transition-colors"
                    >
                      <td className="py-1.5 px-2.5 text-slate-500">{pkt.id ?? idx + 1}</td>
                      <td className="py-1.5 px-2.5 text-slate-400 whitespace-nowrap">
                        {new Date(pkt.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-1.5 px-2.5">
                        <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-cyan-950 text-cyan-400 border border-cyan-800/40">
                          {pkt.protocol}
                        </span>
                      </td>
                      <td className="py-1.5 px-2.5 text-cyber-text whitespace-nowrap">
                        {pkt.src_ip}{pkt.src_port ? `:${pkt.src_port}` : ''}
                      </td>
                      <td className="py-1.5 px-2.5 text-cyber-cyan whitespace-nowrap">
                        {pkt.dst_ip}{pkt.dst_port ? `:${pkt.dst_port}` : ''}
                      </td>
                      <td className="py-1.5 px-2.5 text-amber-300">{pkt.tcp_flags || '-'}</td>
                      <td className="py-1.5 px-2.5 text-slate-300">{pkt.length} B</td>
                      <td className="py-1.5 px-2.5 text-slate-400 truncate max-w-[260px]" title={pkt.summary}>
                        {pkt.tls_sni ? `SNI: ${pkt.tls_sni}` : (pkt.http_info || pkt.dns_qname || pkt.summary)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Historical Capture Sessions Table */}
        <div className="mt-6 pt-4 border-t border-cyber-border space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-cyber-cyan" />
              <h4 className="text-xs font-semibold text-cyber-text uppercase font-mono tracking-wider">
                Capture Session History ({sessions.length})
              </h4>
            </div>
            <button
              onClick={fetchSessions}
              className="text-[11px] font-mono text-cyber-subtext hover:text-cyber-cyan flex items-center gap-1"
            >
              <RefreshCw className="w-3 h-3" /> Refresh Sessions
            </button>
          </div>

          {sessions.length === 0 ? (
            <div className="text-center py-4 text-xs font-mono text-cyber-subtext bg-black/30 rounded border border-cyber-border/40">
              No historical packet capture sessions recorded in database.
            </div>
          ) : (
            <div className="overflow-x-auto border border-cyber-border rounded-lg">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-900/80 text-cyber-subtext uppercase text-[10px] border-b border-cyber-border">
                  <tr>
                    <th className="py-2.5 px-3">Session ID</th>
                    <th className="py-2.5 px-3">Interface</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Packets</th>
                    <th className="py-2.5 px-3">Protocols (TCP/UDP/ICMP/DNS)</th>
                    <th className="py-2.5 px-3">Duration</th>
                    <th className="py-2.5 px-3">Started At</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyber-border/40">
                  {sessions.map((s) => (
                    <tr key={s.id} className="hover:bg-cyber-surface/60">
                      <td className="py-2.5 px-3 text-cyber-cyan font-bold">{s.id}</td>
                      <td className="py-2.5 px-3 text-cyber-text">{s.interface_name}</td>
                      <td className="py-2.5 px-3">
                        <span className={`text-[10px] px-2 py-0.5 rounded ${
                          s.status === 'completed'
                            ? 'bg-emerald-950/40 text-emerald-400 border border-emerald-800/40'
                            : s.status === 'running' || s.status === 'capturing' || s.status === 'stopping'
                            ? 'bg-cyan-950/40 text-cyan-400 border border-cyan-800/40 animate-pulse'
                            : s.status === 'stopped' || s.status === 'interrupted'
                            ? 'bg-amber-950/40 text-amber-400 border border-amber-800/40'
                            : 'bg-rose-950/40 text-rose-400 border border-rose-800/40'
                        }`}>
                          {s.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-cyber-text font-bold">{s.total_packets}</td>
                      <td className="py-2.5 px-3 text-cyber-subtext text-[11px]">
                        {s.tcp_packets} / {s.udp_packets} / {s.icmp_packets} / {s.dns_packets}
                      </td>
                      <td className="py-2.5 px-3 text-cyber-subtext">{s.duration_seconds.toFixed(1)}s</td>
                      <td className="py-2.5 px-3 text-slate-500 text-[11px]">
                        {new Date(s.started_at).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Layered Packet Inspection Drawer */}
      <PacketDetailDrawer
        packet={selectedPacket}
        onClose={() => setSelectedPacket(null)}
      />
    </div>
  );
};
