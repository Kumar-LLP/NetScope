import { useState, useEffect, useRef } from 'react';
import { TelemetryPayload, PresenceEvent } from '../types/network';

export interface PresenceWsStatus {
  last_scanned_at: string | null;
  last_scan_status: string | null;
  last_scan_duration_seconds: number | null;
  last_scanned_cidr: string | null;
  paused: boolean;
}

export function useTelemetry() {
  const [telemetry, setTelemetry] = useState<TelemetryPayload | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [isConnected, setIsConnected] = useState<boolean>(false);
  const [reconnectCount, setReconnectCount] = useState<number>(0);
  const [lastPresenceEvent, setLastPresenceEvent] = useState<PresenceEvent | null>(null);
  const [presenceWsStatus, setPresenceWsStatus] = useState<PresenceWsStatus | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<any>(null);
  const backoffDelayRef = useRef<number>(1000);
  const isMountedRef = useRef<boolean>(true);
  const hasConnectedOnceRef = useRef<boolean>(false);

  useEffect(() => {
    isMountedRef.current = true;

    function getWebSocketUrl(): string {
      const customUrl = (import.meta as any).env?.VITE_WS_URL;
      if (customUrl) return customUrl;

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${protocol}//${window.location.host}/ws/network`;
    }

    function connect() {
      if (!isMountedRef.current) return;

      if (wsRef.current) {
        try {
          wsRef.current.onclose = null;
          wsRef.current.onerror = null;
          wsRef.current.close();
        } catch {
          // ignore
        }
        wsRef.current = null;
      }

      const wsUrl = getWebSocketUrl();
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        if (!isMountedRef.current) return;
        setIsConnected(true);
        backoffDelayRef.current = 1000;
        if (hasConnectedOnceRef.current) {
          setReconnectCount((c) => c + 1);
        }
        hasConnectedOnceRef.current = true;
      };

      ws.onmessage = (event) => {
        if (!isMountedRef.current) return;
        try {
          const data = JSON.parse(event.data);
          if (data.type === 'device_joined' || data.type === 'device_left' || data.type === 'device_updated') {
            setLastPresenceEvent({
              event_type: data.type,
              timestamp: data.timestamp,
              device_id: data.device_id ?? null,
              ip: data.ip,
              mac: data.mac ?? null,
              name: data.name || data.ip,
              vendor: data.vendor || 'Unknown',
              status: data.status,
              previous_status: data.previous_status ?? null,
              summary: data.summary || `${data.name || data.ip} (${data.status})`,
            });
            return;
          }
          if (data.type === 'presence_status') {
            setPresenceWsStatus({
              last_scanned_at: data.last_scanned_at ?? null,
              last_scan_status: data.last_scan_status ?? null,
              last_scan_duration_seconds: data.last_scan_duration_seconds ?? null,
              last_scanned_cidr: data.last_scanned_cidr ?? null,
              paused: Boolean(data.paused),
            });
            return;
          }
          if (data.bandwidth) {
            const tele = data as TelemetryPayload;
            setTelemetry(tele);
            setHistory((prev) => {
              const next = [
                ...prev,
                {
                  time: new Date(tele.timestamp).toLocaleTimeString(),
                  downKbps: Math.round(tele.bandwidth.download_bytes_per_sec / 1024),
                  upKbps: Math.round(tele.bandwidth.upload_bytes_per_sec / 1024),
                  ping: tele.ping_ms || 0
                }
              ];
              return next.slice(-40);
            });
          }
        } catch (e) {
          console.debug('Telemetry frame JSON parse error:', e);
        }
      };

      ws.onclose = () => {
        if (!isMountedRef.current) return;
        setIsConnected(false);
        wsRef.current = null;

        const delay = backoffDelayRef.current;
        backoffDelayRef.current = Math.min(delay * 1.5, 10000);

        if (reconnectTimeoutRef.current) {
          clearTimeout(reconnectTimeoutRef.current);
        }
        reconnectTimeoutRef.current = setTimeout(connect, delay);
      };

      ws.onerror = () => {
        try {
          ws.close();
        } catch {
          // ignore
        }
      };
    }

    connect();

    return () => {
      isMountedRef.current = false;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }
      if (wsRef.current) {
        try {
          wsRef.current.onclose = null;
          wsRef.current.onerror = null;
          wsRef.current.close();
        } catch {
          // ignore
        }
        wsRef.current = null;
      }
    };
  }, []);

  return { telemetry, history, isConnected, reconnectCount, lastPresenceEvent, presenceWsStatus };
}
