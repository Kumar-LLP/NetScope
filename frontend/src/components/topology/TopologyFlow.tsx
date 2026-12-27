import React, { useState, useRef, useCallback, useMemo } from 'react';
import {
  ReactFlow,
  Controls,
  Background,
  MiniMap,
  useNodesState,
  useEdgesState,
  Node,
  Edge,
  ReactFlowProvider,
  useReactFlow
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { CustomNode } from './CustomNodes';
import { DeviceDetailDrawer } from '../common/DeviceDetailDrawer';
import { DiscoveredDevice, DNSServerProbe } from '../../types/network';
import {
  RefreshCw,
  X,
  Wifi,
  WifiOff,
  Clock,
  Maximize2,
  RotateCcw,
  Router,
  Server,
  Globe,
  Activity,
  Route
} from 'lucide-react';

interface TopologyFlowProps {
  initialNodes: Node[];
  initialEdges: Edge[];
  onRefresh: () => void;
  loading?: boolean;
  onlineCount?: number;
  staleCount?: number;
  offlineCount?: number;
  connectedToRouterCount?: number;
  toolbarExtra?: React.ReactNode;
  onUpdateDevice?: (deviceId: number, data: { custom_name?: string; is_trusted?: boolean }) => Promise<void>;
  onNavigateToPing?: (ip: string) => void;
  onNavigateToPortScan?: (ip: string) => void;
  onNavigateToTrace?: (ip: string) => void;
}

const nodeTypes = {
  customNode: CustomNode,
  internetNode: CustomNode,
  gatewayNode: CustomNode,
  hostNode: CustomNode,
  deviceNode: CustomNode,
  dnsNode: CustomNode
};

function renderLinkStatus(rawStatus: string) {
  const s = (rawStatus || 'offline').toLowerCase();
  if (s === 'online' || s === 'healthy') {
    return (
      <span className="flex items-center gap-1.5 text-emerald-400 font-medium">
        <Wifi className="w-3.5 h-3.5" />
        Online / Healthy
      </span>
    );
  }
  if (s === 'degraded' || s === 'stale') {
    return (
      <span className="flex items-center gap-1.5 text-amber-400 font-medium">
        <Clock className="w-3.5 h-3.5" />
        {s === 'degraded' ? 'Degraded (high latency / loss)' : 'Stale (no recent reply)'}
      </span>
    );
  }
  return (
    <span className="flex items-center gap-1.5 text-rose-400 font-medium">
      <WifiOff className="w-3.5 h-3.5" />
      Offline / Unreachable
    </span>
  );
}

const TopologyFlowInner: React.FC<TopologyFlowProps> = ({
  initialNodes,
  initialEdges,
  onRefresh,
  loading = false,
  onlineCount,
  staleCount = 0,
  offlineCount = 0,
  connectedToRouterCount,
  toolbarExtra,
  onNavigateToPing,
  onNavigateToPortScan,
  onNavigateToTrace
}) => {
  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const draggedPositionsRef = useRef<Record<string, { x: number; y: number }>>({});
  const { fitView } = useReactFlow();

  // Sync nodes while preserving positions the user dragged manually (prevents jarring resets)
  React.useEffect(() => {
    const merged = initialNodes.map((n) => {
      const saved = draggedPositionsRef.current[n.id];
      return saved ? { ...n, position: saved } : n;
    });
    setNodes(merged);
  }, [initialNodes, setNodes]);

  React.useEffect(() => {
    setEdges(initialEdges);
  }, [initialEdges, setEdges]);

  const onNodeDragStop = useCallback((_: any, node: Node) => {
    draggedPositionsRef.current[node.id] = { x: node.position.x, y: node.position.y };
  }, []);

  const handleResetLayout = useCallback(() => {
    draggedPositionsRef.current = {};
    setNodes(initialNodes);
    setTimeout(() => fitView({ padding: 0.18, duration: 300 }), 40);
  }, [initialNodes, setNodes, fitView]);

  const onNodeClick = (_: any, node: Node) => {
    setSelectedNodeId(node.id);
  };

  const selectedNode = selectedNodeId ? nodes.find((n) => n.id === selectedNodeId) || null : null;
  const selectedNodeType = selectedNode ? String(selectedNode.data?.nodeType || '') : '';
  const isInfraSelected =
    selectedNode && (selectedNodeType === 'gateway' || selectedNodeType === 'dns' || selectedNodeType === 'internet');

  const selectedDevice: DiscoveredDevice | null = useMemo(() => {
    if (!selectedNode || isInfraSelected) return null;
    const d = selectedNode.data as Record<string, any>;
    return {
      id: typeof d.device_id === 'number' ? d.device_id : undefined,
      ip: String(d.ip || ''),
      ipv6_address: d.ipv6 || null,
      mac: d.mac || null,
      vendor: d.vendor || 'Unknown',
      hostname: d.hostname || null,
      custom_name: d.custom_name || null,
      notes: d.notes || null,
      category: d.category || 'workstation',
      is_trusted: Boolean(d.is_trusted),
      is_gateway: selectedNodeType === 'gateway',
      is_local_host: selectedNodeType === 'host',
      status: String(d.status || 'offline'),
      missed_scans: typeof d.missed_scans === 'number' ? d.missed_scans : 0,
      evidence_type: d.evidence_type || null,
      response_time_ms: typeof d.latency_ms === 'number' ? d.latency_ms : null,
      first_seen: d.first_seen || undefined,
      last_seen: d.last_seen || undefined
    };
  }, [selectedNode, isInfraSelected, selectedNodeType]);

  // Accurate fallback physical device counts
  const physicalNodes = nodes.filter(
    (n) => n.data?.nodeType === 'gateway' || n.data?.nodeType === 'host' || n.data?.nodeType === 'device'
  );
  const displayedOnline =
    typeof onlineCount === 'number'
      ? onlineCount
      : physicalNodes.filter((n) => String(n.data?.status).toLowerCase() === 'online').length;
  const displayedStale =
    typeof staleCount === 'number'
      ? staleCount
      : physicalNodes.filter((n) => String(n.data?.status).toLowerCase() === 'stale').length;
  const displayedOffline =
    typeof offlineCount === 'number'
      ? offlineCount
      : physicalNodes.filter((n) => String(n.data?.status).toLowerCase() === 'offline').length;
  const displayedConnected =
    typeof connectedToRouterCount === 'number'
      ? connectedToRouterCount
      : nodes.filter(
          (n) =>
            (n.data?.nodeType === 'device' || n.data?.nodeType === 'host') &&
            String(n.data?.status).toLowerCase() === 'online'
        ).length;

  const dnsProbes: DNSServerProbe[] = Array.isArray(selectedNode?.data?.dns_probes)
    ? (selectedNode?.data?.dns_probes as DNSServerProbe[])
    : [];
  const dnsServers: string[] = Array.isArray(selectedNode?.data?.dns_servers)
    ? (selectedNode?.data?.dns_servers as string[])
    : [];

  return (
    <div className="relative w-full h-[650px] bg-cyber-bg border border-cyber-border rounded-xl overflow-hidden">
      {/* Top action toolbar */}
      <div className="absolute top-3 left-3 z-10 flex flex-wrap items-center gap-2 bg-cyber-surface/95 backdrop-blur-sm border border-cyber-border rounded-lg p-2 max-w-[calc(100%-24px)]">
        <button
          onClick={onRefresh}
          disabled={loading}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyber-cyan' : ''}`} />
          <span>Refresh</span>
        </button>
        <button
          onClick={() => fitView({ padding: 0.18, duration: 250 })}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors"
          title="Fit graph to view"
        >
          <Maximize2 className="w-3.5 h-3.5" />
          <span>Fit</span>
        </button>
        <button
          onClick={handleResetLayout}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors"
          title="Reset dragged node positions"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Reset</span>
        </button>
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono border-l border-cyber-border pl-2.5">
          <span className="px-2 py-0.5 rounded bg-sky-950/60 border border-sky-800/50 text-sky-300 font-semibold">
            {displayedConnected} Connected to Router
          </span>
          <span className="text-emerald-400">{displayedOnline} online</span>
          {displayedStale > 0 && <span className="text-amber-400">{displayedStale} stale</span>}
          <span className="text-slate-400">{displayedOffline} offline</span>
        </div>
        {toolbarExtra}
      </div>

      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeDragStop={onNodeDragStop}
        onNodeClick={onNodeClick}
        fitView
        fitViewOptions={{ padding: 0.18 }}
        minZoom={0.2}
      >
        <Background color="#1E293B" gap={24} size={1} />
        <Controls />
        <MiniMap
          nodeStrokeColor="#22d3ee"
          nodeColor="#111827"
          maskColor="rgba(11, 15, 23, 0.7)"
        />
      </ReactFlow>

      {/* Live Infrastructure Diagnostics Drawer (Router / DNS / Internet) */}
      {isInfraSelected && selectedNode && (
        <div className="absolute top-3 right-3 z-20 w-80 sm:w-96 bg-cyber-surface/95 backdrop-blur-md border border-cyber-border rounded-xl p-4 shadow-2xl max-h-[calc(100%-24px)] overflow-y-auto">
          <div className="flex items-center justify-between pb-3 border-b border-cyber-border">
            <div className="flex items-center gap-2 min-w-0">
              {selectedNodeType === 'gateway' && <Router className="w-4 h-4 text-sky-400 flex-shrink-0" />}
              {selectedNodeType === 'dns' && <Server className="w-4 h-4 text-sky-300 flex-shrink-0" />}
              {selectedNodeType === 'internet' && <Globe className="w-4 h-4 text-cyan-400 flex-shrink-0" />}
              <h3 className="text-sm font-semibold text-cyber-text truncate">
                {String(selectedNode.data.label || selectedNodeType.toUpperCase())}
              </h3>
            </div>
            <button
              onClick={() => setSelectedNodeId(null)}
              aria-label="Close diagnostics panel"
              className="text-cyber-subtext hover:text-cyber-text p-1 rounded-md"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="mt-3 space-y-2.5 text-xs">
            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Status:</span>
              {renderLinkStatus(String(selectedNode.data.status || 'offline'))}
            </div>

            {selectedNodeType === 'gateway' && (
              <>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Gateway IP:</span>
                  <span className="font-mono text-cyber-cyan font-semibold">{String(selectedNode.data.ip || 'Unknown')}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Gateway MAC:</span>
                  <span className="font-mono text-cyber-text">{String(selectedNode.data.mac || 'Unknown')}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Latency / Loss:</span>
                  <span className="font-mono text-cyber-text">
                    {typeof selectedNode.data.latency_ms === 'number' ? `${selectedNode.data.latency_ms.toFixed(1)} ms` : 'N/A'}
                    {' · '}
                    {typeof selectedNode.data.packet_loss_pct === 'number' ? `${selectedNode.data.packet_loss_pct.toFixed(0)}% loss` : '0% loss'}
                  </span>
                </div>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Connected Devices:</span>
                  <span className="font-mono text-sky-300 font-semibold">
                    {String(selectedNode.data.connected_device_count ?? displayedConnected)}
                    {' '}({displayedOnline} on / {displayedStale} stale / {displayedOffline} off)
                  </span>
                </div>
                {dnsServers.length > 0 && (
                  <div className="py-1 border-b border-cyber-border/50">
                    <span className="text-cyber-subtext block mb-1">Upstream DNS Servers:</span>
                    <div className="flex flex-wrap gap-1">
                      {dnsServers.map((s) => (
                        <span key={s} className="px-1.5 py-0.5 rounded bg-cyber-bg border border-cyber-border font-mono text-[11px] text-cyber-cyan">
                          {s}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            {selectedNodeType === 'dns' && (
              <>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Best Query Latency:</span>
                  <span className="font-mono text-emerald-400 font-semibold">
                    {typeof selectedNode.data.latency_ms === 'number' ? `${selectedNode.data.latency_ms.toFixed(1)} ms` : 'N/A'}
                  </span>
                </div>
                <div className="space-y-1.5 pt-1">
                  <span className="text-cyber-subtext block font-medium">Active DNS Resolvers:</span>
                  {dnsProbes.length > 0 ? (
                    dnsProbes.map((p) => (
                      <div key={p.ip} className="flex items-center justify-between p-2 rounded-lg bg-cyber-bg border border-cyber-border text-[11px] font-mono">
                        <span className="text-cyber-cyan">{p.ip}</span>
                        <span className={p.status === 'online' ? 'text-emerald-400' : p.status === 'degraded' ? 'text-amber-400' : 'text-rose-400'}>
                          {p.latency_ms !== null ? `${p.latency_ms.toFixed(1)} ms` : p.status.toUpperCase()}
                        </span>
                      </div>
                    ))
                  ) : (
                    dnsServers.map((s) => (
                      <div key={s} className="p-2 rounded-lg bg-cyber-bg border border-cyber-border text-[11px] font-mono text-cyber-cyan">
                        {s}
                      </div>
                    ))
                  )}
                </div>
                <p className="text-[10px] text-cyber-subtext/80 pt-1">
                  Standard OS DNS queries use UDP port 53 in plaintext unless a local DoH/DoT proxy is active.
                </p>
              </>
            )}

            {selectedNodeType === 'internet' && (
              <>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Public IP:</span>
                  <span className="font-mono text-cyber-cyan">{String(selectedNode.data.public_ip || 'Unavailable')}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">ICMP Latency:</span>
                  <span className="font-mono text-emerald-400">
                    {typeof selectedNode.data.latency_ms === 'number' ? `${selectedNode.data.latency_ms.toFixed(1)} ms` : 'N/A'}
                  </span>
                </div>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">TCP/53 Latency:</span>
                  <span className="font-mono text-cyber-text">
                    {typeof selectedNode.data.tcp_latency_ms === 'number' ? `${selectedNode.data.tcp_latency_ms.toFixed(1)} ms` : 'N/A'}
                  </span>
                </div>
                <div className="flex justify-between py-1 border-b border-cyber-border/50">
                  <span className="text-cyber-subtext">Packet Loss:</span>
                  <span className={`font-mono ${(Number(selectedNode.data.packet_loss_pct) || 0) > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
                    {typeof selectedNode.data.packet_loss_pct === 'number' ? `${selectedNode.data.packet_loss_pct.toFixed(1)}%` : '0.0%'}
                  </span>
                </div>
              </>
            )}

            {/* Quick actions for infra nodes */}
            <div className="pt-2 space-y-1.5">
              {onNavigateToPing && (selectedNodeType === 'gateway' || selectedNodeType === 'dns' || selectedNodeType === 'internet') && (
                <button
                  onClick={() => {
                    const target = selectedNodeType === 'internet' ? '1.1.1.1' : String(selectedNode.data.ip || '1.1.1.1');
                    onNavigateToPing(target);
                  }}
                  className="w-full flex items-center justify-center gap-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs text-cyber-text"
                >
                  <Activity className="w-3.5 h-3.5 text-cyber-cyan" />
                  <span>Ping {selectedNodeType === 'internet' ? '1.1.1.1' : String(selectedNode.data.ip || 'Target')}</span>
                </button>
              )}
              {onNavigateToTrace && (selectedNodeType === 'internet' || selectedNodeType === 'dns') && (
                <button
                  onClick={() => onNavigateToTrace(selectedNodeType === 'internet' ? '1.1.1.1' : String(selectedNode.data.ip || '1.1.1.1'))}
                  className="w-full flex items-center justify-center gap-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-sky-500 text-xs text-cyber-text"
                >
                  <Route className="w-3.5 h-3.5 text-sky-400" />
                  <span>Trace Path</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Full DeviceDetailDrawer for connected devices & local host */}
      <DeviceDetailDrawer
        device={selectedDevice}
        onClose={() => setSelectedNodeId(null)}
        onNavigateToPing={onNavigateToPing}
        onNavigateToPortScan={onNavigateToPortScan}
        onNavigateToTrace={onNavigateToTrace}
        onDeviceUpdated={() => onRefresh()}
      />
    </div>
  );
};

export const TopologyFlow: React.FC<TopologyFlowProps> = (props) => (
  <ReactFlowProvider>
    <TopologyFlowInner {...props} />
  </ReactFlowProvider>
);
