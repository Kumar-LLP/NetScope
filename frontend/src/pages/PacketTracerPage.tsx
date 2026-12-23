import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { api } from '../services/api';
import { TracerouteResponse, HealthInfo, NetworkOverview } from '../types/network';
import { Badge } from '../components/common/Badge';
import {
  Play,
  Pause,
  SkipForward,
  RotateCcw,
  Laptop,
  Router,
  Globe,
  Server,
  Clock,
  Info,
  BookOpen,
  AlertTriangle,
  ArrowRight,
  Activity,
  ShieldAlert,
  RefreshCw,
} from 'lucide-react';

interface PathNode {
  id: string;
  role: 'source' | 'gateway' | 'hop' | 'timeout' | 'destination';
  title: string;
  subtitle: string;
  ip: string | null;
  rttMs: number | null;
  hopNumber: number | null;
  noReply: boolean;
}

const FORBIDDEN_TARGET_RE = /[;&|`$\s\n\r<>\t\\'"(){}\[\]]/;

function validateTarget(raw: string): string | null {
  const clean = raw.trim();
  if (!clean) return 'Enter a hostname or IP address.';
  if (clean.length > 255) return 'Destination must be 255 characters or fewer.';
  if (clean.startsWith('-') || clean.startsWith('/')) {
    return 'Destination cannot start with a flag or slash.';
  }
  if (FORBIDDEN_TARGET_RE.test(clean)) {
    return 'Destination contains invalid characters.';
  }
  return null;
}

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReduced(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReduced(e.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);
  return reduced;
}

interface PacketTracerPageProps {
  initialTarget?: string;
  onNavigateToTraffic?: () => void;
}

const EDUCATIONAL_TOPICS = [
  {
    id: 'dns',
    title: 'DNS Lookup',
    summary: 'Turns a name into an IP address.',
    body: 'When you trace a hostname like example.com, your computer first asks a DNS resolver for the matching IPv4 or IPv6 address before any packets leave toward the destination.',
  },
  {
    id: 'arp',
    title: 'ARP / Next Hop',
    summary: 'Finds your router on local Wi-Fi.',
    body: 'Packets for the Internet are not sent straight to the destination MAC address. Your computer uses ARP (or IPv6 NDP) to learn the MAC address of your default gateway router and hands the frame there first.',
  },
  {
    id: 'ttl',
    title: 'TTL (Time To Live)',
    summary: 'How traceroute discovers each hop.',
    body: 'Traceroute sends probes with TTL set to 1, then 2, then 3, and so on. Each router subtracts 1 from TTL. When it hits 0, that router drops the packet and sends back a Time Exceeded message, revealing its IP.',
  },
  {
    id: 'icmp',
    title: 'ICMP Replies & "No Reply"',
    summary: 'Why some hops show no answer.',
    body: 'Routers often rate-limit or block ICMP Time Exceeded replies to save CPU or follow firewall policy. A hop marked "no reply" usually means the router still forwarded your traffic silently — it is not automatically a broken link.',
  },
];

export const PacketTracerPage: React.FC<PacketTracerPageProps> = ({
  initialTarget = '1.1.1.1',
  onNavigateToTraffic,
}) => {
  const [target, setTarget] = useState<string>(initialTarget);
  const [maxHops, setMaxHops] = useState<number>(15);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [result, setResult] = useState<TracerouteResponse | null>(null);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [overview, setOverview] = useState<NetworkOverview | null>(null);

  // Playback state for illustrating the measured path
  const [activeIndex, setActiveIndex] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const timerRef = useRef<number | null>(null);
  const prefersReducedMotion = usePrefersReducedMotion();

  useEffect(() => {
    setTarget(initialTarget);
  }, [initialTarget]);

  useEffect(() => {
    let active = true;
    Promise.all([
      api.getHealth().catch(() => null),
      api.getOverview().catch(() => null),
    ]).then(([h, o]) => {
      if (!active) return;
      if (h) setHealth(h);
      if (o) setOverview(o);
    });
    return () => {
      active = false;
    };
  }, []);

  const pathNodes: PathNode[] = useMemo(() => {
    if (!result) return [];
    const nodes: PathNode[] = [];
    const localIp = overview?.local_ip || 'Unknown';
    const gwIp = overview?.default_gateway || null;

    nodes.push({
      id: 'source',
      role: 'source',
      title: 'This Computer',
      subtitle: 'Trace source',
      ip: localIp,
      rttMs: 0,
      hopNumber: null,
      noReply: false,
    });

    const firstHopIp = result.hops[0]?.ip || null;
    if (gwIp && firstHopIp !== gwIp) {
      nodes.push({
        id: 'gateway-prefix',
        role: 'gateway',
        title: 'Gateway Router',
        subtitle: 'Default gateway',
        ip: gwIp,
        rttMs: null,
        hopNumber: null,
        noReply: false,
      });
    }

    result.hops.forEach((hop) => {
      const isGw = Boolean(gwIp && hop.ip === gwIp);
      const isDest = Boolean(hop.ip && hop.ip === result.target);
      if (hop.timed_out) {
        nodes.push({
          id: `hop-${hop.hop}`,
          role: 'timeout',
          title: `Hop ${hop.hop}`,
          subtitle: 'no reply',
          ip: null,
          rttMs: null,
          hopNumber: hop.hop,
          noReply: true,
        });
      } else {
        nodes.push({
          id: `hop-${hop.hop}`,
          role: isDest ? 'destination' : isGw ? 'gateway' : 'hop',
          title: isDest ? 'Destination' : isGw ? 'Gateway Router' : hop.hostname || `Hop ${hop.hop}`,
          subtitle: isDest ? result.target : isGw ? `Hop ${hop.hop} · Default gateway` : `Hop ${hop.hop}`,
          ip: hop.ip,
          rttMs: hop.rtt_ms,
          hopNumber: hop.hop,
          noReply: false,
        });
      }
    });

    const lastIp = result.hops[result.hops.length - 1]?.ip;
    if (lastIp !== result.target) {
      nodes.push({
        id: 'destination-target',
        role: 'destination',
        title: 'Target Destination',
        subtitle:
          result.status === 'timed_out'
            ? 'Trace timed out before confirming reply'
            : 'Requested destination (no final reply observed)',
        ip: result.target,
        rttMs: null,
        hopNumber: null,
        noReply: true,
      });
    }

    return nodes;
  }, [result, overview]);

  // Playback loop
  useEffect(() => {
    if (!isPlaying || pathNodes.length === 0) return;
    timerRef.current = window.setTimeout(() => {
      setActiveIndex((prev) => {
        if (prev >= pathNodes.length - 1) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, prefersReducedMotion ? 1100 : 850);

    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
      }
    };
  }, [isPlaying, activeIndex, pathNodes.length, prefersReducedMotion]);

  const handleTrace = useCallback(
    async (e?: React.FormEvent) => {
      if (e) e.preventDefault();
      const vErr = validateTarget(target);
      setValidationError(vErr);
      if (vErr) return;

      setLoading(true);
      setError(null);
      setIsPlaying(false);
      setActiveIndex(0);

      try {
        const res = await api.runTraceroute(target.trim(), maxHops, 1500);
        setResult(res);
        setActiveIndex(0);
        if (!prefersReducedMotion && res.hops.length > 0) {
          setIsPlaying(true);
        }
      } catch (err: any) {
        setError(err?.message || 'Traceroute failed.');
        setResult(null);
      } finally {
        setLoading(false);
      }
    },
    [target, maxHops, prefersReducedMotion]
  );

  const handleStep = () => {
    setIsPlaying(false);
    setActiveIndex((prev) => (prev < pathNodes.length - 1 ? prev + 1 : 0));
  };

  const handleReplay = () => {
    setActiveIndex(0);
    setIsPlaying(true);
  };

  const activeNode = pathNodes[activeIndex] || null;
  const captureAvailable = Boolean(health?.packet_capture_capable);

  const roleIcon = (role: PathNode['role']) => {
    switch (role) {
      case 'source':
        return Laptop;
      case 'gateway':
        return Router;
      case 'destination':
        return Globe;
      case 'timeout':
        return Clock;
      default:
        return Server;
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-cyber-border">
        <div>
          <h1 className="text-xl font-bold text-cyber-text tracking-tight flex flex-wrap items-center gap-2">
            Packet Tracer
            <Badge variant="cyan">Measured Path</Badge>
          </h1>
          <p className="text-xs text-cyber-subtext mt-1">
            Visualizes real traceroute hops from this computer toward a destination.
          </p>
        </div>
        <span className="text-[11px] font-mono text-cyber-subtext px-2.5 py-1 rounded-md bg-cyber-card border border-cyber-border self-start sm:self-auto">
          Illustration of measured results
        </span>
      </div>

      {/* Input Form */}
      <form
        onSubmit={handleTrace}
        className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-3"
      >
        <div className="flex flex-col md:flex-row gap-3 items-stretch md:items-end">
          <div className="flex-1">
            <label
              htmlFor="tracer-target"
              className="block text-xs font-medium text-cyber-subtext mb-1.5"
            >
              Destination (hostname or IPv4 / IPv6 address)
            </label>
            <input
              id="tracer-target"
              type="text"
              value={target}
              onChange={(e) => {
                setTarget(e.target.value);
                if (validationError) setValidationError(null);
              }}
              placeholder="e.g. 1.1.1.1 or example.com"
              className="w-full px-3 py-2 rounded-lg bg-cyber-bg border border-cyber-border text-sm font-mono text-cyber-text placeholder-slate-500 focus:outline-none focus:border-cyber-cyan"
            />
          </div>

          <div className="w-full md:w-32">
            <label
              htmlFor="tracer-max-hops"
              className="block text-xs font-medium text-cyber-subtext mb-1.5"
            >
              Max hops
            </label>
            <input
              id="tracer-max-hops"
              type="number"
              min={1}
              max={30}
              value={maxHops}
              onChange={(e) => setMaxHops(Math.max(1, Math.min(30, Number(e.target.value) || 15)))}
              className="w-full px-3 py-2 rounded-lg bg-cyber-bg border border-cyber-border text-sm font-mono text-cyber-text focus:outline-none focus:border-cyber-cyan"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-cyber-cyan/15 border border-cyber-cyan/50 text-cyber-cyan hover:bg-cyber-cyan/25 text-sm font-medium transition-colors disabled:opacity-50"
          >
            {loading ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                Tracing...
              </>
            ) : (
              <>
                <Activity className="w-4 h-4" />
                Run Trace
              </>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-cyber-subtext">
          <span>
            Source is always <strong className="text-cyber-text">This Computer</strong> (NetScope cannot trace from another device).
          </span>
          <div className="flex items-center gap-2">
            <span>Quick targets:</span>
            {['1.1.1.1', '8.8.8.8', '192.0.2.1'].map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => {
                  setTarget(preset);
                  setValidationError(null);
                }}
                className="px-2 py-0.5 rounded bg-cyber-bg border border-cyber-border hover:border-cyber-cyan font-mono text-cyber-text"
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        {validationError && (
          <p className="text-xs text-rose-400 flex items-center gap-1.5" role="alert">
            <AlertTriangle className="w-3.5 h-3.5" />
            {validationError}
          </p>
        )}
      </form>

      {/* Main Split Grid: Measured Path vs Educational Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Measured Data Column */}
        <section className="xl:col-span-2 space-y-4">
          {error && (
            <div className="bg-rose-500/10 border border-rose-500/30 rounded-xl p-4 flex items-start gap-3 text-xs text-rose-300">
              <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
              <div>
                <p className="font-semibold">Traceroute could not complete</p>
                <p className="mt-0.5">{error}</p>
              </div>
            </div>
          )}

          {!result && !loading && !error && (
            <div className="bg-cyber-card border border-cyber-border rounded-xl p-10 text-center space-y-2">
              <Activity className="w-7 h-7 text-cyber-cyan mx-auto" />
              <p className="text-sm font-semibold text-cyber-text">Ready to trace a network path</p>
              <p className="text-xs text-cyber-subtext max-w-md mx-auto">
                Enter a destination above and run a trace. NetScope will run your OS traceroute utility with strict
                input validation and show every measured hop and round-trip time.
              </p>
            </div>
          )}

          {loading && (
            <div className="bg-cyber-card border border-cyber-border rounded-xl p-10 text-center space-y-3">
              <RefreshCw className="w-6 h-6 text-cyber-cyan animate-spin mx-auto" />
              <p className="text-sm text-cyber-text">Measuring hops to <span className="font-mono">{target}</span>...</p>
              <p className="text-xs text-cyber-subtext">
                Timed-out hops take a moment to report; partial results are kept if the trace hits its timeout.
              </p>
            </div>
          )}

          {result && !loading && (
            <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-5">
              {/* Summary + Playback Controls */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-cyber-border">
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-sm font-semibold text-cyber-text">
                      Measured Path to <span className="font-mono text-cyber-cyan">{result.target}</span>
                    </h2>
                    <Badge
                      variant={
                        (result.status || 'completed') === 'completed'
                          ? 'emerald'
                          : result.status === 'timed_out'
                          ? 'amber'
                          : 'rose'
                      }
                    >
                      {(result.status || 'completed').replace('_', ' ')}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-cyber-subtext">
                    {result.total_hops} measured {result.total_hops === 1 ? 'hop' : 'hops'} · Illustration of measured results (no invented hops or locations)
                  </p>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      if (activeIndex >= pathNodes.length - 1) setActiveIndex(0);
                      setIsPlaying((p) => !p);
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-cyber-bg border border-cyber-border hover:border-cyber-cyan text-xs text-cyber-text"
                    aria-label={isPlaying ? 'Pause animation' : 'Play animation'}
                  >
                    {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                    <span>{isPlaying ? 'Pause' : 'Play'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleStep}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-cyber-bg border border-cyber-border hover:border-cyber-cyan text-xs text-cyber-text"
                    aria-label="Step to next hop"
                  >
                    <SkipForward className="w-3.5 h-3.5" />
                    <span>Step</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleReplay}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-cyber-bg border border-cyber-border hover:border-cyber-cyan text-xs text-cyber-text"
                    aria-label="Replay animation"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>Replay</span>
                  </button>
                </div>
              </div>

              {result.error_message && (
                <div className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
                  {result.error_message}
                </div>
              )}

              {/* Visual Hop Path */}
              <div className="overflow-x-auto pb-2">
                <ol className="flex items-stretch gap-2 min-w-max" aria-label="Measured packet path">
                  {pathNodes.map((node, idx) => {
                    const Icon = roleIcon(node.role);
                    const isCurrent = idx === activeIndex;
                    const isVisited = idx < activeIndex;
                    return (
                      <React.Fragment key={node.id}>
                        <li>
                          <button
                            type="button"
                            onClick={() => {
                              setIsPlaying(false);
                              setActiveIndex(idx);
                            }}
                            className={`w-40 h-full text-left p-3 rounded-lg border transition-colors focus:outline-none focus:ring-2 focus:ring-cyber-cyan ${
                              isCurrent
                                ? 'bg-cyber-cyan/10 border-cyber-cyan'
                                : node.noReply
                                ? 'bg-cyber-bg/60 border-amber-500/30 border-dashed'
                                : isVisited
                                ? 'bg-cyber-bg border-emerald-500/40'
                                : 'bg-cyber-bg border-cyber-border hover:border-slate-500'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2 mb-1.5">
                              <Icon
                                className={`w-4 h-4 ${
                                  isCurrent
                                    ? 'text-cyber-cyan'
                                    : node.noReply
                                    ? 'text-amber-400'
                                    : isVisited
                                    ? 'text-emerald-400'
                                    : 'text-slate-400'
                                }`}
                              />
                              {isCurrent && (
                                <span
                                  className={`inline-block w-2 h-2 rounded-full bg-cyber-cyan ${
                                    prefersReducedMotion ? '' : 'animate-pulse'
                                  }`}
                                  title="Current animated packet position"
                                />
                              )}
                            </div>
                            <div className="text-xs font-semibold text-cyber-text truncate">{node.title}</div>
                            <div className="text-[11px] font-mono text-cyber-cyan truncate mt-0.5">
                              {node.ip || 'no reply'}
                            </div>
                            <div className="text-[10px] text-cyber-subtext mt-1 flex items-center justify-between">
                              <span className="truncate">{node.subtitle}</span>
                              {node.rttMs !== null && (
                                <span className="font-mono text-emerald-400 ml-1 flex-shrink-0">
                                  {node.rttMs} ms
                                </span>
                              )}
                            </div>
                          </button>
                        </li>
                        {idx < pathNodes.length - 1 && (
                          <li className="flex items-center" aria-hidden="true">
                            <ArrowRight
                              className={`w-4 h-4 flex-shrink-0 ${
                                idx < activeIndex ? 'text-cyber-cyan' : 'text-slate-600'
                              }`}
                            />
                          </li>
                        )}
                      </React.Fragment>
                    );
                  })}
                </ol>
              </div>

              {/* Active Step Detail */}
              {activeNode && (
                <div className="bg-cyber-bg border border-cyber-border rounded-lg p-3.5 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <span className="font-mono text-[10px] uppercase tracking-wider text-cyber-subtext">
                      Selected Step {activeIndex + 1} of {pathNodes.length}
                    </span>
                    <p className="font-semibold text-cyber-text mt-0.5">
                      {activeNode.title}
                      {activeNode.ip ? ` (${activeNode.ip})` : ' — no reply'}
                    </p>
                  </div>
                  <div className="font-mono text-cyber-subtext">
                    {activeNode.rttMs !== null
                      ? `Measured RTT: ${activeNode.rttMs} ms`
                      : activeNode.noReply
                      ? 'No ICMP reply received (not necessarily a failure)'
                      : 'Reference node'}
                  </div>
                </div>
              )}

              {/* Live Packet Capture Availability Card */}
              <div className="bg-cyber-bg border border-cyber-border rounded-lg p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                <div className="flex items-start gap-2.5">
                  {captureAvailable ? (
                    <Activity className="w-4 h-4 text-emerald-400 mt-0.5 flex-shrink-0" />
                  ) : (
                    <ShieldAlert className="w-4 h-4 text-amber-400 mt-0.5 flex-shrink-0" />
                  )}
                  <div>
                    <p className="font-medium text-cyber-text">
                      {captureAvailable
                        ? 'Live packet capture available'
                        : 'Live packet capture unavailable (traceroute still works)'}
                    </p>
                    <p className="text-cyber-subtext mt-0.5">
                      {captureAvailable
                        ? 'Open Traffic Analytics to inspect live captured packets matching this destination.'
                        : health?.packet_capture_privilege_status ||
                          'Requires administrator/root privileges and Npcap on Windows or raw socket access on Linux/macOS.'}
                    </p>
                  </div>
                </div>
                {onNavigateToTraffic && captureAvailable && (
                  <button
                    type="button"
                    onClick={onNavigateToTraffic}
                    className="px-3 py-1.5 rounded-md bg-cyber-card border border-cyber-border hover:border-cyber-cyan text-cyber-text whitespace-nowrap flex-shrink-0"
                  >
                    Open Packet Inspector
                  </button>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Educational Side Panel — clearly separated from measured data */}
        <aside className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4 h-fit">
          <div className="flex items-center justify-between pb-3 border-b border-cyber-border">
            <div className="flex items-center gap-2">
              <BookOpen className="w-4 h-4 text-cyber-cyan" />
              <h2 className="text-sm font-semibold text-cyber-text">How a Packet Travels</h2>
            </div>
            <Badge variant="gray">Educational</Badge>
          </div>
          <p className="text-[11px] text-cyber-subtext leading-relaxed">
            General networking concepts below are for learning and are separate from the live measurements on the left.
          </p>
          <div className="space-y-3">
            {EDUCATIONAL_TOPICS.map((topic) => (
              <div
                key={topic.id}
                className="p-3 rounded-lg bg-cyber-bg border border-cyber-border space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-cyber-text">{topic.title}</h3>
                  <Info className="w-3.5 h-3.5 text-slate-500 flex-shrink-0" />
                </div>
                <p className="text-[11px] font-medium text-cyber-cyan">{topic.summary}</p>
                <p className="text-[11px] text-cyber-subtext leading-relaxed">{topic.body}</p>
              </div>
            ))}
          </div>
        </aside>
      </div>
    </div>
  );
};
