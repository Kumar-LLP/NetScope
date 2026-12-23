import React, { useState, useEffect, useCallback } from 'react';
import { api } from '../services/api';
import { TopologyResponse } from '../types/network';
import { TopologyFlow } from '../components/topology/TopologyFlow';
import { Badge } from '../components/common/Badge';
import { Globe, Router, Laptop, Server, Smartphone, Info, AlertTriangle, RefreshCw } from 'lucide-react';

export const TopologyPage: React.FC = () => {
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchTopology = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getTopology();
      setTopology(data);
    } catch (err: any) {
      setError(err?.message || 'Unable to load network topology from backend.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchTopology();
  }, [fetchTopology]);

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-cyber-border">
        <div>
          <h1 className="text-xl font-bold text-cyber-text tracking-tight flex items-center gap-2">
            Interactive Network Topology
            <Badge variant="cyan">Dynamic Graph</Badge>
          </h1>
          <p className="text-xs text-cyber-subtext mt-1">
            Visual map of upstream gateway routes, DNS resolvers, and connected LAN stations
          </p>
        </div>

        {/* Legend Pills */}
        <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyber-subtext">
          <span className="flex items-center gap-1.5 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
            <Globe className="w-3.5 h-3.5 text-cyan-400" />
            Internet
          </span>
          <span className="flex items-center gap-1.5 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
            <Router className="w-3.5 h-3.5 text-sky-400" />
            Gateway
          </span>
          <span className="flex items-center gap-1.5 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
            <Laptop className="w-3.5 h-3.5 text-emerald-400" />
            This Computer
          </span>
          <span className="flex items-center gap-1.5 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
            <Server className="w-3.5 h-3.5 text-sky-300" />
            DNS
          </span>
          <span className="flex items-center gap-1.5 px-2 py-1 rounded bg-cyber-card border border-cyber-border">
            <Smartphone className="w-3.5 h-3.5 text-slate-400" />
            LAN Device
          </span>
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
            onClick={fetchTopology}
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
            onClick={fetchTopology}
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
              <button onClick={fetchTopology} className="underline hover:text-rose-200">
                Retry
              </button>
            </div>
          )}
          <TopologyFlow
            initialNodes={topology.nodes as any}
            initialEdges={topology.edges as any}
            onRefresh={fetchTopology}
            loading={loading}
            onlineCount={topology.online_device_count}
            staleCount={topology.stale_device_count}
            offlineCount={topology.offline_device_count}
          />
        </>
      ) : null}

      {/* Helpful usage guide notice */}
      <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 flex items-start gap-3 text-xs text-cyber-subtext">
        <Info className="w-4 h-4 text-cyber-cyan mt-0.5 flex-shrink-0" />
        <div>
          <p className="font-semibold text-cyber-text">About this topology</p>
          <p className="mt-1 leading-relaxed">
            Drag any node to rearrange — your custom positions are preserved across updates. Scroll to zoom and click
            any node for IP, MAC, manufacturer, and real reachability status. Lines show inferred local network
            relationships through your gateway, not physical switch cabling.
          </p>
        </div>
      </div>
    </div>
  );
};
