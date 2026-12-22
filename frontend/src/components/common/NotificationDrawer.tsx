import React, { useEffect, useState } from 'react';
import { Bell, ShieldAlert, CheckCircle, Info, X, RefreshCw } from 'lucide-react';
import { api } from '../../services/api';
import { AlertNotification } from '../../types/network';

interface NotificationDrawerProps {
  isOpen: boolean;
  onClose: () => void;
}

export const NotificationDrawer: React.FC<NotificationDrawerProps> = ({ isOpen, onClose }) => {
  const [alerts, setAlerts] = useState<AlertNotification[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getAlerts();
      setAlerts(Array.isArray(data) ? data : []);
    } catch (err: any) {
      setError(err.message || 'Unable to load alerts from backend.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (isOpen) {
      loadAlerts();
    }
  }, [isOpen]);

  const handleAcknowledge = async (id: number) => {
    try {
      await api.acknowledgeAlert(id);
      await loadAlerts();
    } catch (err: any) {
      setError(err.message || 'Failed to acknowledge alert.');
    }
  };

  const handleResolve = async (id: number) => {
    try {
      await api.resolveAlert(id);
      await loadAlerts();
    } catch (err: any) {
      setError(err.message || 'Failed to resolve alert.');
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-black/60 backdrop-blur-sm flex justify-end animate-in fade-in">
      <div className="w-full max-w-sm bg-cyber-surface border-l border-cyber-border h-full flex flex-col shadow-2xl animate-in slide-in-from-right-4">
        <div className="p-4 border-b border-cyber-border flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Bell className="w-4 h-4 text-cyber-cyan" />
            <h3 className="text-sm font-semibold text-cyber-text">Notification Center</h3>
          </div>
          <div className="flex items-center gap-1">
            <button
              onClick={loadAlerts}
              disabled={loading}
              className="p-1 rounded-md text-cyber-subtext hover:text-cyber-cyan hover:bg-slate-800 disabled:opacity-50"
              title="Refresh notifications"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button
              onClick={onClose}
              className="p-1 rounded-md text-cyber-subtext hover:text-cyber-text hover:bg-slate-800"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {error && (
            <div className="p-3 rounded-lg bg-rose-950/30 border border-rose-800/50 text-xs text-rose-300">
              {error}
            </div>
          )}

          {loading && alerts.length === 0 ? (
            <div className="py-10 text-center text-xs text-cyber-subtext font-mono">
              Loading alert notifications...
            </div>
          ) : alerts.length === 0 ? (
            <div className="py-10 text-center text-xs text-cyber-subtext space-y-2">
              <CheckCircle className="w-8 h-8 text-emerald-400/70 mx-auto" />
              <p>No active or historical alert notifications logged.</p>
            </div>
          ) : (
            alerts.map((al) => {
              const isHigh = al.severity === 'critical' || al.severity === 'high';
              const Icon = isHigh ? ShieldAlert : Info;
              return (
                <div
                  key={al.id ?? `${al.title}-${al.created_at}`}
                  className="p-3 rounded-xl bg-cyber-card border border-cyber-border hover:border-cyber-muted transition-colors space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2">
                      <Icon className={`w-3.5 h-3.5 mt-0.5 flex-shrink-0 ${isHigh ? 'text-rose-400' : 'text-cyber-cyan'}`} />
                      <h4 className="text-xs font-semibold text-cyber-text">{al.title}</h4>
                    </div>
                    <span className="text-[10px] font-mono text-cyber-subtext uppercase whitespace-nowrap">
                      {al.status}
                    </span>
                  </div>
                  <p className="text-[11px] text-cyber-subtext leading-relaxed">{al.message}</p>
                  <div className="flex items-center justify-between pt-1 border-t border-cyber-border/40 text-[10px] font-mono text-cyber-subtext">
                    <span>{al.created_at ? new Date(al.created_at).toLocaleString() : '—'}</span>
                    {al.id && al.status !== 'resolved' && (
                      <div className="flex items-center gap-1.5">
                        {al.status === 'active' && (
                          <button
                            onClick={() => handleAcknowledge(al.id!)}
                            className="px-2 py-0.5 rounded border border-amber-700/60 text-amber-300 hover:bg-amber-950/40"
                          >
                            Ack
                          </button>
                        )}
                        <button
                          onClick={() => handleResolve(al.id!)}
                          className="px-2 py-0.5 rounded border border-emerald-700/60 text-emerald-300 hover:bg-emerald-950/40"
                        >
                          Resolve
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="p-3 border-t border-cyber-border bg-cyber-bg/50 flex justify-between items-center text-[11px] text-cyber-subtext">
          <span>NetScope Audit Logging</span>
          <button
            onClick={onClose}
            className="px-2.5 py-1 rounded bg-cyber-card border border-cyber-border hover:border-cyber-muted text-cyber-text"
          >
            Dismiss
          </button>
        </div>
      </div>
    </div>
  );
};
