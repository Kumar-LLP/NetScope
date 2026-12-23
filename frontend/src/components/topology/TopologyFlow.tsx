import React, { useState, useRef, useCallback } from 'react';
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
import { RefreshCw, X, Shield, Wifi, WifiOff, Clock, Maximize2 } from 'lucide-react';

interface TopologyFlowProps {
  initialNodes: Node[];
  initialEdges: Edge[];
  onRefresh: () => void;
  loading?: boolean;
  onlineCount?: number;
  staleCount?: number;
  offlineCount?: number;
  toolbarExtra?: React.ReactNode;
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
  if (s === 'online') {
    return (
      <span className="flex items-center gap-1.5 text-emerald-400 font-medium">
        <Wifi className="w-3.5 h-3.5" />
        Online
      </span>
    );
  }
  if (s === 'stale') {
    return (
      <span className="flex items-center gap-1.5 text-amber-400 font-medium">
        <Clock className="w-3.5 h-3.5" />
        Stale (no recent reply)
      </span>
    );
  }
  return (
    <span className="flex items-center gap-1.5 text-slate-400 font-medium">
      <WifiOff className="w-3.5 h-3.5" />
      Offline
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
  toolbarExtra
}) => {
  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const draggedPositionsRef = useRef<Record<string, { x: number; y: number }>>({});
  const { fitView } = useReactFlow();

  // Sync nodes while preserving positions the user dragged manually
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

  const onNodeClick = (_: any, node: Node) => {
    setSelectedNodeId(node.id);
  };

  const selectedNode = selectedNodeId ? nodes.find((n) => n.id === selectedNodeId) || null : null;

  // Accurate fallback physical device counts if backend didn't supply them
  const physicalNodes = nodes.filter(
    (n) => n.data?.nodeType === 'gateway' || n.data?.nodeType === 'host' || n.data?.nodeType === 'device'
  );
  const displayedOnline =
    typeof onlineCount === 'number'
      ? onlineCount
      : physicalNodes.filter((n) => String(n.data?.status).toLowerCase() === 'online').length;
  const displayedStale =
    staleCount || physicalNodes.filter((n) => String(n.data?.status).toLowerCase() === 'stale').length;
  const displayedOffline =
    offlineCount || physicalNodes.filter((n) => String(n.data?.status).toLowerCase() === 'offline').length;

  return (
    <div className="relative w-full h-[650px] bg-cyber-bg border border-cyber-border rounded-xl overflow-hidden">
      {/* Top action toolbar */}
      <div className="absolute top-3 left-3 z-10 flex flex-wrap items-center gap-2 bg-cyber-surface/95 backdrop-blur-sm border border-cyber-border rounded-lg p-2">
        <button
          onClick={onRefresh}
          disabled={loading}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyber-cyan' : ''}`} />
          <span>Refresh</span>
        </button>
        <button
          onClick={() => fitView({ padding: 0.2, duration: 250 })}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-xs font-medium text-cyber-text transition-colors"
          title="Fit graph to view"
        >
          <Maximize2 className="w-3.5 h-3.5" />
          <span>Fit</span>
        </button>
        <div className="flex items-center gap-2 text-xs font-mono border-l border-cyber-border pl-2.5">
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
        fitViewOptions={{ padding: 0.2 }}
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

      {/* Selected Node Details Drawer */}
      {selectedNode && (
        <div className="absolute top-3 right-3 z-20 w-80 bg-cyber-surface/95 backdrop-blur-md border border-cyber-border rounded-xl p-4 shadow-xl">
          <div className="flex items-center justify-between pb-3 border-b border-cyber-border">
            <div className="flex items-center gap-2 min-w-0">
              <Shield className="w-4 h-4 text-cyber-cyan flex-shrink-0" />
              <h3 className="text-sm font-semibold text-cyber-text truncate">
                {(selectedNode.data.custom_name as string) || (selectedNode.data.label as string)}
              </h3>
            </div>
            <button
              onClick={() => setSelectedNodeId(null)}
              aria-label="Close device details"
              className="text-cyber-subtext hover:text-cyber-text p-1 rounded-md"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="mt-3 space-y-2.5 text-xs">
            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Node Role:</span>
              <span className="font-mono text-cyber-cyan uppercase">
                {selectedNode.data.nodeType as string}
              </span>
            </div>

            {Boolean(selectedNode.data.ip) && (
              <div className="flex justify-between py-1 border-b border-cyber-border/50">
                <span className="text-cyber-subtext">IP Address:</span>
                <span className="font-mono text-cyber-text">
                  {selectedNode.data.ip as string}
                </span>
              </div>
            )}

            {Boolean(selectedNode.data.ipv6) && (
              <div className="flex justify-between py-1 border-b border-cyber-border/50 gap-2">
                <span className="text-cyber-subtext">IPv6:</span>
                <span className="font-mono text-cyber-text truncate">
                  {selectedNode.data.ipv6 as string}
                </span>
              </div>
            )}

            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">MAC Address:</span>
              <span className="font-mono text-cyber-text">
                {(selectedNode.data.mac as string) || 'Unknown'}
              </span>
            </div>

            <div className="flex justify-between py-1 border-b border-cyber-border/50 gap-2">
              <span className="text-cyber-subtext">Manufacturer:</span>
              <span className="text-cyber-text font-medium truncate">
                {(selectedNode.data.vendor as string) || 'Unknown'}
              </span>
            </div>

            <div className="flex justify-between py-1">
              <span className="text-cyber-subtext">Link Status:</span>
              {renderLinkStatus(selectedNode.data.status as string)}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export const TopologyFlow: React.FC<TopologyFlowProps> = (props) => (
  <ReactFlowProvider>
    <TopologyFlowInner {...props} />
  </ReactFlowProvider>
);
