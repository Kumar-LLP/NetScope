import React from 'react';
import { PacketHeaderRecord } from '../../types/network';
import { X, Layers, Network, Cpu, Terminal, Shield } from 'lucide-react';

interface PacketDetailDrawerProps {
  packet: PacketHeaderRecord | null;
  onClose: () => void;
}

export const PacketDetailDrawer: React.FC<PacketDetailDrawerProps> = ({ packet, onClose }) => {
  if (!packet) return null;

  const flagEntries = Object.entries(packet.tcp_flags_detail || {});

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs" onClick={onClose}>
      <div
        className="w-full max-w-2xl bg-cyber-surface border-l border-cyber-border h-full overflow-y-auto p-6 space-y-5 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Drawer Header */}
        <div className="flex items-start justify-between border-b border-cyber-border pb-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded text-xs font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-800/50">
                {packet.protocol}
              </span>
              <h2 className="text-base font-bold text-cyber-text font-mono">
                Packet #{packet.id ?? '-'} Inspection
              </h2>
            </div>
            <p className="text-xs text-cyber-subtext font-mono mt-1 break-all">
              {packet.summary}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close packet drawer"
            className="p-1.5 rounded-lg bg-cyber-card border border-cyber-border text-cyber-subtext hover:text-cyber-text"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Frame Metadata */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-2 text-xs font-mono">
          <div className="flex items-center gap-2 text-cyber-cyan font-bold uppercase text-[11px] mb-1">
            <Layers className="w-3.5 h-3.5" /> Frame Metadata
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <span className="text-cyber-subtext">Timestamp:</span>{' '}
              <span className="text-cyber-text">{new Date(packet.timestamp).toISOString()}</span>
            </div>
            <div>
              <span className="text-cyber-subtext">Frame Length:</span>{' '}
              <span className="text-cyber-text font-bold">{packet.length} bytes</span>
            </div>
            <div>
              <span className="text-cyber-subtext">Interface:</span>{' '}
              <span className="text-cyber-text">{packet.interface_name || 'N/A'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext">Payload Size:</span>{' '}
              <span className="text-cyber-text">{packet.payload_size ?? 0} bytes</span>
            </div>
          </div>
        </div>

        {/* Layer 2: Ethernet / Data Link */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-2 text-xs font-mono">
          <div className="flex items-center gap-2 text-sky-400 font-bold uppercase text-[11px] mb-1">
            <Network className="w-3.5 h-3.5" /> Layer 2 — Data Link (Ethernet)
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <div>
              <span className="text-cyber-subtext block text-[10px]">Source MAC</span>
              <span className="text-cyber-text">{packet.src_mac || 'N/A (L3 Socket)'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">Destination MAC</span>
              <span className="text-cyber-text">{packet.dst_mac || 'N/A (L3 Socket)'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">EtherType</span>
              <span className="text-cyber-cyan">{packet.ethertype || 'N/A'}</span>
            </div>
          </div>
        </div>

        {/* Layer 3: Network (IPv4 / IPv6 / ARP) */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-2 text-xs font-mono">
          <div className="flex items-center gap-2 text-emerald-400 font-bold uppercase text-[11px] mb-1">
            <Shield className="w-3.5 h-3.5" /> Layer 3 — Network Header
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            <div>
              <span className="text-cyber-subtext block text-[10px]">Source IP</span>
              <span className="text-cyber-text font-bold">{packet.src_ip}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">Destination IP</span>
              <span className="text-cyber-cyan font-bold">{packet.dst_ip}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">IP Version</span>
              <span className="text-cyber-text">{packet.ip_version ? `IPv${packet.ip_version}` : 'N/A'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">TTL / Hop Limit</span>
              <span className="text-cyber-text">{packet.ttl ?? 'N/A'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">Protocol # / Name</span>
              <span className="text-cyber-text">
                {packet.protocol_number !== undefined && packet.protocol_number !== null
                  ? `${packet.protocol_number} (${packet.protocol_name || packet.transport})`
                  : packet.protocol_name || packet.transport}
              </span>
            </div>
          </div>
        </div>

        {/* Layer 4: Transport */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-3 text-xs font-mono">
          <div className="flex items-center gap-2 text-purple-400 font-bold uppercase text-[11px]">
            <Cpu className="w-3.5 h-3.5" /> Layer 4 — Transport ({packet.transport || 'N/A'})
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <div>
              <span className="text-cyber-subtext block text-[10px]">Source Port</span>
              <span className="text-cyber-text">{packet.src_port ?? 'N/A'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">Destination Port</span>
              <span className="text-cyber-cyan">{packet.dst_port ?? 'N/A'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">Sequence #</span>
              <span className="text-cyber-text">{packet.seq_num ?? 'N/A'}</span>
            </div>
            <div>
              <span className="text-cyber-subtext block text-[10px]">Ack #</span>
              <span className="text-cyber-text">{packet.ack_num ?? 'N/A'}</span>
            </div>
          </div>

          {flagEntries.length > 0 && (
            <div className="pt-2 border-t border-cyber-border/50 flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] text-cyber-subtext mr-1">TCP Flags:</span>
              {flagEntries.map(([flag, active]) => (
                <span
                  key={flag}
                  className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                    active
                      ? 'bg-cyan-950/70 text-cyan-300 border-cyan-700'
                      : 'bg-slate-900/50 text-slate-600 border-slate-800'
                  }`}
                >
                  {flag}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* Layer 7 / Application Metadata & Hex/ASCII Payload Dump */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-3 text-xs font-mono">
          <div className="flex items-center gap-2 text-amber-400 font-bold uppercase text-[11px]">
            <Terminal className="w-3.5 h-3.5" /> Layer 7 — Application & Payload Inspection
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <div>
              <span className="text-cyber-subtext block text-[10px]">Decoded Protocol</span>
              <span className="text-cyber-text font-bold">{packet.protocol}</span>
            </div>
            {packet.tls_sni && (
              <div>
                <span className="text-cyber-subtext block text-[10px]">TLS SNI Hostname</span>
                <span className="text-emerald-400 font-bold">{packet.tls_sni}</span>
              </div>
            )}
            {packet.dns_qname && (
              <div>
                <span className="text-cyber-subtext block text-[10px]">DNS Query Name</span>
                <span className="text-cyber-cyan font-bold">{packet.dns_qname}</span>
              </div>
            )}
            {packet.http_info && (
              <div className="sm:col-span-2">
                <span className="text-cyber-subtext block text-[10px]">HTTP Summary</span>
                <span className="text-amber-300 break-all">{packet.http_info}</span>
              </div>
            )}
          </div>

          {packet.payload_hex ? (
            <div className="space-y-2 pt-2 border-t border-cyber-border/50">
              <div>
                <span className="text-[10px] text-cyber-subtext uppercase block mb-1">Hex Dump</span>
                <pre className="bg-black/60 border border-cyber-border rounded-lg p-3 text-[11px] text-emerald-300 overflow-x-auto leading-relaxed">
                  {packet.payload_hex}
                </pre>
              </div>
              {packet.payload_ascii && (
                <div>
                  <span className="text-[10px] text-cyber-subtext uppercase block mb-1">ASCII View</span>
                  <pre className="bg-black/60 border border-cyber-border rounded-lg p-3 text-[11px] text-slate-300 whitespace-pre-wrap break-all leading-relaxed">
                    {packet.payload_ascii}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <p className="text-cyber-subtext/70 italic text-[11px]">
              No Layer-7 payload bytes present in this frame (control / header-only packet).
            </p>
          )}
        </div>
      </div>
    </div>
  );
};
