import React, { memo } from 'react';
import { Handle, Position, NodeProps } from '@xyflow/react';
import { Globe, Router, Laptop, Smartphone, Server, Printer, Cpu, Monitor } from 'lucide-react';

function StatusIndicator({ status }: { status: string }) {
  const s = (status || 'offline').toLowerCase();
  if (s === 'online' || s === 'healthy') {
    return (
      <span
        className="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-400"
        title="Online / Healthy"
      >
        <span className="inline-block w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
        <span>Online</span>
      </span>
    );
  }
  if (s === 'degraded' || s === 'stale') {
    return (
      <span
        className="inline-flex items-center gap-1 text-[10px] font-medium text-amber-400"
        title={s === 'degraded' ? 'Degraded / High Latency' : 'Stale ARP entry (no recent reply)'}
      >
        <span className="inline-block w-2 h-2 rotate-45 bg-amber-400" aria-hidden="true" />
        <span>{s === 'degraded' ? 'Degraded' : 'Stale'}</span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 text-[10px] font-medium text-rose-400"
      title="Offline / Unreachable"
    >
      <span
        className="inline-block w-2 h-2 rounded-full border border-rose-400 bg-transparent"
        aria-hidden="true"
      />
      <span>Offline</span>
    </span>
  );
}

function getDeviceIcon(category?: string | null) {
  switch ((category || '').toLowerCase()) {
    case 'mobile':
      return Smartphone;
    case 'printer':
      return Printer;
    case 'server':
      return Server;
    case 'iot':
      return Cpu;
    case 'workstation':
      return Monitor;
    default:
      return Smartphone;
  }
}

export const CustomNode = memo(({ data }: NodeProps) => {
  const nodeType = data.nodeType as string;
  const status = ((data.status as string) || 'offline').toLowerCase();
  const health = ((data.health_status as string) || status).toLowerCase();
  const isOffline = status === 'offline' || health === 'offline';
  const isDegraded = status === 'degraded' || health === 'degraded' || status === 'stale';
  const latencyMs = typeof data.latency_ms === 'number' ? data.latency_ms : null;
  const lossPct = typeof data.packet_loss_pct === 'number' ? data.packet_loss_pct : null;
  const connectedCount = typeof data.connected_device_count === 'number' ? data.connected_device_count : null;

  const nodeConfigs: Record<string, { icon: React.ComponentType<{ className?: string }>; border: string; text: string; bg: string }> = {
    internet: {
      icon: Globe,
      border: isOffline ? 'border-rose-500/60 border-dashed' : isDegraded ? 'border-amber-500/60' : 'border-cyan-500/60',
      text: isOffline ? 'text-rose-400' : isDegraded ? 'text-amber-400' : 'text-cyan-400',
      bg: isOffline ? 'bg-rose-950/20' : isDegraded ? 'bg-amber-950/10' : 'bg-cyan-950/15'
    },
    dns: {
      icon: Server,
      border: isOffline ? 'border-rose-500/60 border-dashed' : isDegraded ? 'border-amber-500/60' : 'border-sky-500/60',
      text: isOffline ? 'text-rose-400' : isDegraded ? 'text-amber-400' : 'text-sky-300',
      bg: isOffline ? 'bg-rose-950/20' : isDegraded ? 'bg-amber-950/10' : 'bg-sky-950/15'
    },
    gateway: {
      icon: Router,
      border: isOffline ? 'border-rose-500/60 border-dashed' : isDegraded ? 'border-amber-500/60' : 'border-sky-500/70 shadow-[0_0_16px_rgba(56,189,248,0.12)]',
      text: isOffline ? 'text-rose-400' : isDegraded ? 'text-amber-400' : 'text-sky-400',
      bg: isOffline ? 'bg-rose-950/20' : 'bg-cyber-card'
    },
    host: {
      icon: Laptop,
      border: 'border-emerald-500/60',
      text: 'text-emerald-400',
      bg: 'bg-emerald-950/10'
    },
    device: {
      icon: getDeviceIcon(data.category as string | undefined),
      border: isOffline
        ? 'border-slate-700/70 border-dashed'
        : isDegraded
        ? 'border-amber-500/50'
        : 'border-slate-600 hover:border-cyan-500/70',
      text: isOffline ? 'text-slate-500' : isDegraded ? 'text-amber-300' : 'text-slate-200',
      bg: 'bg-cyber-card'
    }
  };

  const config = nodeConfigs[nodeType] || nodeConfigs.device;
  const Icon = config.icon;
  const displayLabel = (data.custom_name as string) || (data.label as string) || 'Unknown';
  const isUpstream = nodeType === 'internet' || nodeType === 'dns' || nodeType === 'gateway';

  return (
    <div
      className={`min-w-[215px] ${config.bg} bg-cyber-card border ${config.border} rounded-xl p-3 text-left transition-colors cursor-pointer ${
        isOffline && nodeType === 'device' ? 'opacity-70' : ''
      }`}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!bg-slate-500 !w-2 !h-2 !border-none"
      />
      <Handle
        type="target"
        position={Position.Left}
        id="left"
        className="!bg-slate-500 !w-2 !h-2 !border-none"
      />

      <div className="flex items-start gap-2.5">
        <div className={`p-1.5 rounded-md bg-slate-900 border border-slate-800 ${config.text} flex-shrink-0`}>
          <Icon className="w-4 h-4" />
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <h4 className="text-xs font-semibold text-cyber-text truncate">
              {displayLabel}
            </h4>
          </div>
          <div className="flex items-center justify-between gap-2 mt-0.5">
            <p className="text-[10px] text-cyber-subtext truncate">
              {(data.subLabel as string) || (data.vendor as string) || 'Unknown'}
            </p>
            <StatusIndicator status={status} />
          </div>
        </div>
      </div>

      {/* Live diagnostics bar for Gateway / DNS / Internet nodes */}
      {isUpstream && (latencyMs !== null || (lossPct !== null && lossPct > 0) || connectedCount !== null) && (
        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
          {connectedCount !== null && nodeType === 'gateway' && (
            <span className="px-1.5 py-0.5 rounded bg-sky-950/60 text-sky-300 border border-sky-800/50">
              {connectedCount} connected
            </span>
          )}
          {latencyMs !== null && (
            <span
              className={`px-1.5 py-0.5 rounded border ${
                latencyMs > 120
                  ? 'bg-amber-950/50 text-amber-300 border-amber-700/50'
                  : 'bg-emerald-950/40 text-emerald-300 border-emerald-800/40'
              }`}
            >
              {latencyMs >= 1 ? `${latencyMs.toFixed(0)} ms` : `${latencyMs.toFixed(1)} ms`}
            </span>
          )}
          {lossPct !== null && lossPct > 0 && (
            <span className="px-1.5 py-0.5 rounded bg-rose-950/50 text-rose-300 border border-rose-700/50">
              {lossPct.toFixed(0)}% loss
            </span>
          )}
        </div>
      )}

      {Boolean(data.ip) && (
        <div className="mt-2 pt-2 border-t border-cyber-border flex items-center justify-between gap-2 text-[11px] font-mono text-cyber-cyan">
          <span className="truncate">{data.ip as string}</span>
          {Boolean(data.mac) && (
            <span className="text-[9px] text-cyber-subtext uppercase flex-shrink-0">
              {((data.mac as string) || '').slice(-8)}
            </span>
          )}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Bottom}
        className="!bg-slate-500 !w-2 !h-2 !border-none"
      />
      <Handle
        type="source"
        position={Position.Right}
        id="right"
        className="!bg-slate-500 !w-2 !h-2 !border-none"
      />
    </div>
  );
});
CustomNode.displayName = 'CustomNode';
