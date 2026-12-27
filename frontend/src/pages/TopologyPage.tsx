import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { api } from '../services/api';
import { TopologyResponse, PresenceEvent, PresenceStatus } from '../types/network';
import { TopologyFlow } from '../components/topology/TopologyFlow';
import { Badge } from '../components/common/Badge';
import { useSharedTelemetry } from '../hooks/TelemetryContext';
import { useToast } from '../components/common/Toast';
import {
  Globe,
  Router,
  Laptop,
  Server,
  Smartphone,
  Info,
  AlertTriangle,
  RefreshCw,
  Pause,
  Play,
  Search,
  Clock
} from 'lucide-react';

function formatSecondsAgo(iso: string | null, nowMs: number): string {
  if (!iso) return 'Not scanned yet';
  const diffSec = Math.max(0, Math.floor((nowMs - new Date(iso).getTime()) / 1000));
  if (diffSec < 5) return 'Just now';
  if (diffSec < 60) return `Last scanned ${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `Last scanned ${mins}m ${diffSec % 60}s ago`;
  return `Last scanned ${Math.floor(mins / 60)}h ago`;
}

interface TopologyPageProps {
  onNavigateToPing?: (ip: string) => void;
  onNavigateToPortScan?: (ip: string) => void;
  onNavigateToTrace?: (ip: string) => void;
}

export const TopologyPage: React.FC<TopologyPageProps> = ({
  onNavigateToPing,
  onNavigateToPortScan,
  onNavigateToTrace
}) => {
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [presence, setPresence] = useState<PresenceStatus | null>(null);
  const [events, setEvents] = useState<PresenceEvent[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [togglingPause, setTogglingPause] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'online' | 'stale' | 'offline'>('all');
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const { telemetry, isConnected, reconnectCount, lastPresenceEvent, presenceWsStatus } = useSharedTelemetry();
  const { addToast } = useToast();

  const fetchTopologyAndPresence = useCallback(async (silent: boolean = false) => {
    try {
      if (!silent) setLoading(true);
      setError(null);
      const [topoData, presData] = await Promise.all([
        api.getTopology(),
        api.getPresenceStatus().catch(() => null),
      ]);
      setTopology(topoData);
      if (presData) {
        setPresence(presData);
        setEvents(presData.recent_events || []);
      }
    } catch (err: any) {
      setError(err?.message || 'Unable to load network topology from backend.');
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  // Initial fetch + resync after WebSocket reconnect
  useEffect(() => {
    fetchTopologyAndPresence(false);
  }, [fetchTopologyAndPresence, reconnectCount]);

  // Silent periodic refresh (every 5s) so device counts & upstream status stay live without manual reload
  useEffect(() => {
    const id = setInterval(() => {
      if (!presence?.paused) {
        fetchTopologyAndPresence(true);
      }
    }, 5000);
    return () => clearInterval(id);
  }, [fetchTopologyAndPresence, presence?.paused]);

  // Refresh immediately if telemetry reports upstream connectivity or gateway state flipped
  const lastConnStateRef = React.useRef<string>('');
  useEffect(() => {
    if (!telemetry) return;
    const key = `${telemetry.is_connected}:${telemetry.gateway_connected}`;
    if (lastConnStateRef.current && lastConnStateRef.current !== key) {
      fetchTopologyAndPresence(true);
    }
    lastConnStateRef.current = key;
  }, [telemetry?.is_connected, telemetry?.gateway_connected, fetchTopologyAndPresence]);

  // Live 1s ticker for "last scanned X seconds ago"
  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // Live updates from WebSocket presence status frames — refresh graph immediately after every scan
  useEffect(() => {
    if (!presenceWsStatus) return;
    setPresence((prev) =>
      prev
        ? {
            ...prev,
            last_scanned_at: presenceWsStatus.last_scanned_at ?? prev.last_scanned_at,
            last_scan_status: presenceWsStatus.last_scan_status ?? prev.last_scan_status,
            last_scan_duration_seconds:
              presenceWsStatus.last_scan_duration_seconds ?? prev.last_scan_duration_seconds,
            last_scanned_cidr: presenceWsStatus.last_scanned_cidr ?? prev.last_scanned_cidr,
            paused: presenceWsStatus.paused,
          }
        : prev
    );
    api.getTopology()
      .then((data) => setTopology(data))
      .catch(() => {});
  }, [presenceWsStatus]);

  // Live device_joined / device_left / device_updated frames
  useEffect(() => {
    if (!lastPresenceEvent) return;
    setEvents((prev) => [lastPresenceEvent, ...prev].slice(0, 30));
    if (lastPresenceEvent.event_type === 'device_joined') {
      addToast('info', 'New device on network', lastPresenceEvent.summary);
    }
    // Refresh topology graph cleanly in place (user-dragged positions are preserved inside TopologyFlow)
    api.getTopology()
      .then((data) => setTopology(data))
      .catch(() => {});
  }, [lastPresenceEvent, addToast]);

  const handleTogglePause = async () => {
    try {
      setTogglingPause(true);
      const next = presence?.paused ? await api.resumePresence() : await api.pausePresence();
      setPresence(next);
      addToast(
        'info',
        next.paused ? 'Live Monitoring Paused' : 'Live Monitoring Resumed',
        next.paused
          ? 'Automatic subnet rescans are paused until you resume.'
          : `Rescanning active subnet every ${next.interval_seconds}s.`
      );
    } catch (err: any) {
      addToast('error', 'Failed to toggle monitoring', err?.message || 'Unknown error');
    } finally {
      setTogglingPause(false);
    }
  };

  // Search & status filtering on device nodes while keeping infrastructure visible
  const filteredGraph = useMemo(() => {
    if (!topology) return { nodes: [], edges: [] };
    const q = searchQuery.trim().toLowerCase();
    const visibleIds = new Set<string>();
    const nodes = topology.nodes.filter((n) => {
      const nt = n.data.nodeType;
      if (nt !== 'device') {
        visibleIds.add(n.id);
        return true;
      }
      const st = (n.data.status || 'offline').toLowerCase();
      if (statusFilter !== 'all' && st !== statusFilter) return false;
      if (q) {
        const hay = [n.data.label, n.data.custom_name, n.data.ip, n.data.mac, n.data.vendor]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      visibleIds.add(n.id);
      return true;
    });
    const edges = topology.edges.filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target));
    return { nodes, edges };
  }, [topology, searchQuery, statusFilter]);

  const handleUpdateDevice = useCallback(
    async (deviceId: number, data: { custom_name?: string; is_trusted?: boolean }) => {
      try {
        await api.updateDevice(deviceId, data);
        addToast('success', 'Device updated', 'Saved changes to device inventory.');
        await fetchTopologyAndPresence();
      } catch (err: any) {
        addToast('error', 'Update failed', err?.message || 'Unable to save device changes.');
      }
    },
    [addToast, fetchTopologyAndPresence]
  );

  const toolbarExtra = (
    <div className="flex flex-wrap items-center gap-2 border-l border-cyber-border pl-2">
      <div className="relative">
        <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none" />
        <input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search name, IP, MAC..."
          aria-label="Filter topology devices"
          className="pl-7 pr-2 py-1 w-40 rounded-md bg-cyber-bg border border-cyber-border text-xs text-cyber-text placeholder-slate-500 focus:outline-none focus:border-cyber-cyan"
        />
      </div>
      <select
        value={statusFilter}
        onChange={(e) => setStatusFilter(e.target.value as any)}
        aria-label="Filter by status"
        className="px-2 py-1 rounded-md bg-cyber-bg border border-cyber-border text-xs text-cyber-text focus:outline-none focus:border-cyber-cyan"
      >
        <option value="all">All statuses</option>
        <option value="online">Online only</option>
        <option value="stale">Stale only</option>
        <option value="offline">Offline only</option>
      </select>
    </div>
  );

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-3 border-b border-cyber-border">
        <div>
          <h1 className="text-xl font-bold text-cyber-text tracking-tight flex flex-wrap items-center gap-2">
            Network Topology
            <Badge variant={presence?.paused ? 'amber' : isConnected ? 'emerald' : 'gray'}>
              {presence?.paused ? 'Paused' : isConnected ? 'Live' : 'Reconnecting'}
            </Badge>
          </h1>
          <p className="text-xs text-cyber-subtext mt-1 flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1 font-mono">
              <Clock className="w-3 h-3 text-cyber-cyan" />
              {formatSecondsAgo(presence?.last_scanned_at ?? null, nowMs)}
            </span>
            {presence?.last_scanned_cidr && (
              <span className="font-mono text-slate-500">Subnet: {presence.last_scanned_cidr}</span>
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleTogglePause}
            disabled={togglingPause}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors disabled:opacity-50"
          >
            {presence?.paused ? (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-400" />
                Resume Auto-Scan
              </>
            ) : (
              <>
                <Pause className="w-3.5 h-3.5 text-amber-400" />
                Pause Auto-Scan
              </>
            )}
          </button>

          {/* Legend Pills */}
          <div className="hidden xl:flex items-center gap-1.5 text-[11px] font-mono text-cyber-subtext">
            <span className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
              <Globe className="w-3 h-3 text-cyan-400" />
              Internet
            </span>
            <span className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
              <Router className="w-3 h-3 text-sky-400" />
              Gateway
            </span>
            <span className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
              <Laptop className="w-3 h-3 text-emerald-400" />
              This PC
            </span>
            <span className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
              <Server className="w-3 h-3 text-sky-300" />
              DNS
            </span>
            <span className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
              <Smartphone className="w-3 h-3 text-slate-400" />
              Device
            </span>
          </div>
        </div>
      </div>

      {/* Loading / Error / Empty / Canvas States */}
      {loading && !topology ? (
        <div className="w-full h-[650px] bg-cyber-card border border-cyber-border rounded-xl flex flex-col items-center justify-center gap-3 text-cyber-subtext">
          <RefreshCw className="w-6 h-6 animate-spin text-cyber-cyan" />
          <p className="text-sm">Loading network topology...</p>
        </div>
      ) : error && !topology ? (
        <div className="w-full h-[420px] bg-cyber-card border border-rose-500/40 rounded-xl flex flex-col items-center justify-center gap-3 p-6 text-center">
          <AlertTriangle className="w-7 h-7 text-rose-400" />
          <p className="text-sm font-semibold text-cyber-text">Failed to load topology</p>
          <p className="text-xs text-cyber-subtext max-w-md">{error}</p>
          <button
            onClick={() => fetchTopologyAndPresence(false)}
            className="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Retry
          </button>
        </div>
      ) : topology && topology.nodes.length === 0 ? (
        <div className="w-full h-[420px] bg-cyber-card border border-cyber-border rounded-xl flex flex-col items-center justify-center gap-3 p-6 text-center">
          <Info className="w-7 h-7 text-cyber-cyan" />
          <p className="text-sm font-semibold text-cyber-text">No topology nodes detected yet</p>
          <p className="text-xs text-cyber-subtext max-w-md">
            Run a local subnet discovery scan or wait for the background monitor to detect devices on your Wi-Fi.
          </p>
          <button
            onClick={() => fetchTopologyAndPresence(false)}
            className="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      ) : topology ? (
        <>
          {error && (
            <div className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              <span>Refresh failed: {error}</span>
              <button onClick={() => fetchTopologyAndPresence(false)} className="underline hover:text-rose-200">
                Retry
              </button>
            </div>
          )}

          {/* Live Hierarchical Upstream Chain Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 rounded-xl bg-cyber-card border border-cyber-border text-xs font-mono">
            <div className="flex flex-wrap items-center gap-2">
              <span className="px-2 py-1 rounded bg-cyber-bg border border-cyber-border text-slate-200">
                {topology.connected_devices_to_router ?? Math.max(0, topology.online_device_count || 0)} Devices
              </span>
              <span className="text-slate-500">&harr;</span>
              <span className={`px-2 py-1 rounded border ${
                topology.gateway_status === 'online'
                  ? 'bg-sky-950/50 border-sky-700/50 text-sky-300'
                  : topology.gateway_status === 'degraded'
                  ? 'bg-amber-950/40 border-amber-700/50 text-amber-300'
                  : 'bg-rose-950/40 border-rose-700/50 text-rose-300'
              }`}>
                Router {topology.gateway_ip || 'N/A'}
                {typeof topology.gateway_latency_ms === 'number' ? ` (${topology.gateway_latency_ms.toFixed(0)}ms)` : ''}
              </span>
              <span className="text-slate-500">&harr;</span>
              <span className={`px-2 py-1 rounded border ${
                topology.dns_probes && topology.dns_probes.some((p) => p.status === 'online')
                  ? 'bg-sky-950/40 border-sky-700/40 text-sky-200'
                  : topology.dns_probes && topology.dns_probes.some((p) => p.status === 'degraded')
                  ? 'bg-amber-950/40 border-amber-700/50 text-amber-300'
                  : 'bg-rose-950/40 border-rose-700/50 text-rose-300'
              }`}>
                DNS {topology.dns_servers && topology.dns_servers.length > 0 ? topology.dns_servers[0] : 'None'}
                {topology.dns_servers && topology.dns_servers.length > 1 ? ` +${topology.dns_servers.length - 1}` : ''}
              </span>
              <span className="text-slate-500">&harr;</span>
              <span className={`px-2 py-1 rounded border ${
                topology.internet_connected
                  ? (topology.internet_packet_loss_pct || 0) > 0
                    ? 'bg-amber-950/40 border-amber-700/50 text-amber-300'
                    : 'bg-emerald-950/40 border-emerald-700/50 text-emerald-300'
                  : 'bg-rose-950/40 border-rose-700/50 text-rose-300'
              }`}>
                Internet {topology.internet_connected ? 'Online' : 'Offline'}
                {typeof topology.internet_latency_ms === 'number' ? ` (${topology.internet_latency_ms.toFixed(0)}ms)` : ''}
              </span>
            </div>
            {topology.public_ip && (
              <span className="text-[11px] text-cyber-subtext">
                WAN IP: <strong className="text-cyber-cyan">{topology.public_ip}</strong>
              </span>
            )}
          </div>

          <TopologyFlow
            initialNodes={filteredGraph.nodes as any}
            initialEdges={filteredGraph.edges as any}
            onRefresh={() => fetchTopologyAndPresence(false)}
            loading={loading}
            onlineCount={topology.online_device_count}
            staleCount={topology.stale_device_count}
            offlineCount={topology.offline_device_count}
            connectedToRouterCount={topology.connected_devices_to_router}
            toolbarExtra={toolbarExtra}
            onUpdateDevice={handleUpdateDevice}
            onNavigateToPing={onNavigateToPing}
            onNavigateToPortScan={onNavigateToPortScan}
            onNavigateToTrace={onNavigateToTrace}
          />
        </>
      ) : null}

      {/* Recent Presence Activity History */}
      {events.length > 0 && (
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-cyber-subtext mb-3">
            Recent Device Activity
          </h2>
          <ul className="divide-y divide-cyber-border/60 text-xs max-h-52 overflow-y-auto">
            {events.slice(0, 12).map((ev, idx) => (
              <li key={`${ev.timestamp}-${ev.ip}-${idx}`} className="py-2 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className={`w-2 h-2 rounded-full flex-shrink-0 ${
                      ev.event_type === 'device_joined'
                        ? 'bg-emerald-400'
                        : ev.event_type === 'device_left'
                        ? 'bg-slate-500'
                        : 'bg-amber-400'
                    }`}
                  />
                  <span className="text-cyber-text truncate">{ev.summary}</span>
                </div>
                <span className="font-mono text-[11px] text-cyber-subtext flex-shrink-0">
                  {new Date(ev.timestamp).toLocaleTimeString()}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Honest limitation disclosure */}
      <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 flex items-start gap-3 text-xs text-cyber-subtext">
        <Info className="w-4 h-4 text-cyber-cyan mt-0.5 flex-shrink-0" />
        <div className="space-y-1">
          <p className="font-semibold text-cyber-text">What NetScope can and cannot see</p>
          <p className="leading-relaxed">
            This map shows only what this computer can detect on your active subnet. Guest networks, AP client
            isolation, sleeping phones in Wi-Fi power-save mode, and VPNs can hide devices. Your router&apos;s own
            admin page is the authoritative reference. A device is marked offline only after{' '}
            {presence?.offline_threshold ?? 2} consecutive completed scans without evidence; partial or stopped scans
            never mark devices offline. Lines represent inferred local gateway relationships, not physical switch ports.
          </p>
        </div>
      </div>
    </div>
  );
};
