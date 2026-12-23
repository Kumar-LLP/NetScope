import React, { memo } from 'react';
import { Handle, Position, NodeProps } from '@xyflow/react';
import { Globe, Router, Laptop, Smartphone, Server, Printer, Cpu, Monitor } from 'lucide-react';

function StatusIndicator({ status }: { status: string }) {
  const s = (status || 'offline').toLowerCase();
  if (s === 'online') {
    return (
      <span
        className="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-400"
        title="Online"
      >
        <span className="inline-block w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
        <span>Online</span>
      </span>
    );
  }
  if (s === 'stale') {
    return (
      <span
        className="inline-flex items-center gap-1 text-[10px] font-medium text-amber-400"
        title="Stale ARP entry (no recent reply)"
      >
        <span
          className="inline-block w-2 h-2 rotate-45 bg-amber-400"
          aria-hidden="true"
        />
        <span>Stale</span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 text-[10px] font-medium text-slate-400"
      title="Offline"
    >
      <span
        className="inline-block w-2 h-2 rounded-full border border-slate-400 bg-transparent"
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
  const isOffline = status === 'offline';
  const isStale = status === 'stale';

  const nodeConfigs: Record<string, { icon: React.ComponentType<{ className?: string }>; border: string; text: string }> = {
    internet: {
      icon: Globe,
      border: isOffline ? 'border-rose-500/40' : 'border-cyan-500/50',
      text: isOffline ? 'text-rose-400' : 'text-cyan-400'
    },
    gateway: {
      icon: Router,
      border: isOffline ? 'border-rose-500/40' : 'border-sky-500/60',
      text: isOffline ? 'text-rose-400' : 'text-sky-400'
    },
    host: {
      icon: Laptop,
      border: 'border-emerald-500/50',
      text: 'text-emerald-400'
    },
    device: {
      icon: getDeviceIcon(data.category as string | undefined),
      border: isOffline
        ? 'border-slate-700/70 border-dashed'
        : isStale
        ? 'border-amber-500/40'
        : 'border-slate-600 hover:border-cyan-500/60',
      text: isOffline ? 'text-slate-500' : isStale ? 'text-amber-300' : 'text-slate-200'
    },
    dns: {
      icon: Server,
      border: isOffline ? 'border-slate-700' : 'border-sky-500/40',
      text: isOffline ? 'text-slate-500' : 'text-sky-300'
    }
  };

  const config = nodeConfigs[nodeType] || nodeConfigs.device;
  const Icon = config.icon;
  const displayLabel = (data.custom_name as string) || (data.label as string) || 'Unknown';

  return (
    <div
      className={`min-w-[200px] bg-cyber-card border ${config.border} rounded-lg p-3 text-left transition-colors cursor-pointer ${
        isOffline ? 'opacity-70' : ''
      }`}
    >
      <Handle
        type="target"
        position={Position.Top}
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
    </div>
  );
});
CustomNode.displayName = 'CustomNode';
