import React, { useState, useEffect } from 'react';
import { api } from '../services/api';
import { HealthInfo, DatabaseBackupItem, AlertPreferences } from '../types/network';
import { Badge } from '../components/common/Badge';
import { Settings, Server, Database, Shield, Sliders, CheckCircle2, Trash2, Download, Upload, Bell, RefreshCw, AlertTriangle } from 'lucide-react';

export const SettingsPage: React.FC = () => {
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [settings, setSettings] = useState<any>(null);
  const [pruning, setPruning] = useState<boolean>(false);
  const [pruneResult, setPruneResult] = useState<string | null>(null);

  // Backup & Restore state
  const [backups, setBackups] = useState<DatabaseBackupItem[]>([]);
  const [backingUp, setBackingUp] = useState<boolean>(false);
  const [backupMsg, setBackupMsg] = useState<string | null>(null);
  const [restoring, setRestoring] = useState<boolean>(false);

  // Alert preferences state
  const [alertPrefs, setAlertPrefs] = useState<AlertPreferences>({ webhook_url: '', min_severity: 'high' });
  const [savingPrefs, setSavingPrefs] = useState<boolean>(false);
  const [testingAlert, setTestingAlert] = useState<boolean>(false);
  const [alertMsg, setAlertMsg] = useState<string | null>(null);

  const loadData = () => {
    Promise.all([
      api.getHealth(),
      api.getSettings(),
      api.getDatabaseBackups(),
      api.getAlertPreferences()
    ])
      .then(([h, s, b, p]) => {
        setHealth(h);
        setSettings(s);
        setBackups(b);
        setAlertPrefs(p);
      })
      .catch((e) => console.error(e));
  };

  useEffect(() => {
    loadData();
  }, []);

  const handlePruneHistory = async () => {
    if (!confirm('Prune historical telemetry metrics older than 30 days?')) return;
    try {
      setPruning(true);
      const res = await api.cleanupHistory(30);
      setPruneResult(
        `Pruned ${res.metrics_pruned ?? 0} metrics, ${res.diagnostics_pruned ?? 0} diagnostics, ${res.scans_pruned ?? 0} scans, and ${res.security_records_pruned ?? 0} security records.`
      );
    } catch (err: any) {
      alert(`Pruning failed: ${err.message || err}`);
    } finally {
      setPruning(false);
    }
  };

  const handleCreateBackup = async () => {
    try {
      setBackingUp(true);
      setBackupMsg(null);
      const res = await api.createDatabaseBackup();
      setBackupMsg(`Backup created: ${res.filename} (${(res.size_bytes / 1024).toFixed(1)} KB)`);
      api.getDatabaseBackups().then((b) => setBackups(b));
    } catch (err: any) {
      setBackupMsg(`Backup failed: ${err.message || err}`);
    } finally {
      setBackingUp(false);
    }
  };

  const handleRestoreBackup = async (filename: string) => {
    if (!confirm(`Restore database from snapshot '${filename}'? This replaces current active database tables.`)) return;
    try {
      setRestoring(true);
      setBackupMsg(null);
      const res = await api.restoreDatabaseBackup(filename);
      setBackupMsg(res.message || `Successfully restored from ${filename}`);
      loadData();
    } catch (err: any) {
      setBackupMsg(`Restore failed: ${err.message || err}`);
    } finally {
      setRestoring(false);
    }
  };

  const handleSaveAlertPrefs = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setSavingPrefs(true);
      setAlertMsg(null);
      await api.updateAlertPreferences(alertPrefs);
      setAlertMsg('Notification preferences saved successfully.');
    } catch (err: any) {
      setAlertMsg(`Failed to save preferences: ${err.message || err}`);
    } finally {
      setSavingPrefs(false);
    }
  };

  const handleTestAlert = async () => {
    try {
      setTestingAlert(true);
      setAlertMsg(null);
      const res = await api.testAlertNotification();
      setAlertMsg(`Test completed: Webhook status '${res.webhook_result}', Email status '${res.email_result}'`);
    } catch (err: any) {
      setAlertMsg(`Test alert failed: ${err.message || err}`);
    } finally {
      setTestingAlert(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-cyber-border">
        <div>
          <h1 className="text-xl font-bold text-cyber-text tracking-tight flex items-center gap-2">
            System & Platform Configuration
            <Badge variant="cyan">Configuration</Badge>
          </h1>
          <p className="text-xs text-cyber-subtext mt-1">
            Engine runtime parameters, persistence status, backups, and security guardrail settings
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Runtime Environment Card */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2.5 border-b border-cyber-border pb-3">
            <Server className="w-4 h-4 text-cyber-cyan" />
            <h3 className="text-sm font-semibold text-cyber-text">Host Runtime Environment</h3>
          </div>

          <div className="space-y-3 text-xs font-mono">
            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Operating System:</span>
              <span className="text-cyber-text font-medium">{health?.platform || 'Windows 11'}</span>
            </div>

            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">NetScope Engine:</span>
              <span className="text-cyber-cyan font-bold">{health?.version ? `v${health.version}` : '—'}</span>
            </div>

            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Backend Framework:</span>
              <span className="text-cyber-text">Python FastAPI + Asyncio</span>
            </div>

            <div className="flex justify-between py-1">
              <span className="text-cyber-subtext">Engine Health:</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">
                <CheckCircle2 className="w-3.5 h-3.5" />
                {health?.status.toUpperCase() || 'HEALTHY'}
              </span>
            </div>
          </div>
        </div>

        {/* Database & Storage Card */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2.5 border-b border-cyber-border pb-3">
            <Database className="w-4 h-4 text-cyber-blue" />
            <h3 className="text-sm font-semibold text-cyber-text">Storage & Persistence</h3>
          </div>

          <div className="space-y-3 text-xs font-mono">
            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Database Engine:</span>
              <span className="text-cyber-text font-medium">SQLite 3 (WAL Mode)</span>
            </div>

            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Migrations Engine:</span>
              <span className="text-cyber-text">Alembic (Authoritative)</span>
            </div>

            <div className="flex justify-between py-1 border-b border-cyber-border/50">
              <span className="text-cyber-subtext">Telemetry Sampling:</span>
              <span className="text-cyber-cyan">
                {settings?.telemetry_interval ? `Every ${settings.telemetry_interval}s` : '—'}
              </span>
            </div>

            <div className="flex justify-between py-1">
              <span className="text-cyber-subtext">DB Connectivity:</span>
              <span className={health ? (health.db_connected ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold') : 'text-cyber-subtext'}>
                {health ? (health.db_connected ? 'Connected' : 'Disconnected') : 'Checking...'}
              </span>
            </div>

            <div className="pt-2 border-t border-cyber-border/60 flex items-center justify-between">
              <span className="text-cyber-subtext">Retention (30 Days):</span>
              <button
                onClick={handlePruneHistory}
                disabled={pruning}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-rose-950/30 border border-rose-900/60 hover:border-rose-600 text-rose-400 text-xs transition-colors disabled:opacity-50"
              >
                <Trash2 className="w-3 h-3" />
                <span>{pruning ? 'Pruning...' : 'Prune Old History'}</span>
              </button>
            </div>
            {pruneResult && (
              <p className="text-[11px] text-emerald-400 pt-1">{pruneResult}</p>
            )}
          </div>
        </div>

        {/* Database Online Backup & Restore Section */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-cyber-border pb-3">
            <div className="flex items-center gap-2.5">
              <Download className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-semibold text-cyber-text">Database Backups & Restore</h3>
            </div>
            <button
              onClick={handleCreateBackup}
              disabled={backingUp}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium transition-colors disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{backingUp ? 'Creating...' : 'Create Backup'}</span>
            </button>
          </div>

          {backupMsg && (
            <p className="text-xs text-cyber-cyan font-mono bg-slate-900/50 p-2 rounded border border-cyber-border">
              {backupMsg}
            </p>
          )}

          <div className="space-y-2">
            <h4 className="text-xs font-semibold text-cyber-subtext">Available Snapshots ({backups.length})</h4>
            {backups.length === 0 ? (
              <p className="text-xs text-cyber-subtext/60 italic">No previous backups found. Click Create Backup above.</p>
            ) : (
              <div className="max-h-40 overflow-y-auto space-y-1.5 pr-1">
                {backups.map((b) => (
                  <div key={b.filename} className="flex items-center justify-between p-2 rounded bg-cyber-surface border border-cyber-border text-xs font-mono">
                    <div>
                      <span className="text-cyber-text font-medium">{b.filename}</span>
                      <span className="text-cyber-subtext ml-2">({(b.size_bytes / 1024).toFixed(1)} KB)</span>
                    </div>
                    <button
                      onClick={() => handleRestoreBackup(b.filename)}
                      disabled={restoring}
                      className="px-2 py-0.5 rounded bg-amber-950/40 border border-amber-800 text-amber-300 hover:bg-amber-900/60 transition-colors text-[11px]"
                    >
                      {restoring ? 'Restoring...' : 'Restore'}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Alert & Notification Dispatch Preferences */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-cyber-border pb-3">
            <div className="flex items-center gap-2.5">
              <Bell className="w-4 h-4 text-cyber-cyan" />
              <h3 className="text-sm font-semibold text-cyber-text">Alert Notification Dispatch</h3>
            </div>
            <button
              onClick={handleTestAlert}
              disabled={testingAlert}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-cyber-surface border border-cyber-border hover:border-cyber-cyan text-xs text-cyber-text transition-colors"
            >
              <span>{testingAlert ? 'Testing...' : 'Test Notification'}</span>
            </button>
          </div>

          <form onSubmit={handleSaveAlertPrefs} className="space-y-3 text-xs">
            <div>
              <label className="block text-cyber-subtext mb-1">Webhook URL (HTTP POST)</label>
              <input
                type="url"
                value={alertPrefs.webhook_url || ''}
                onChange={(e) => setAlertPrefs({ ...alertPrefs, webhook_url: e.target.value })}
                placeholder="https://hooks.slack.com/services/... or Discord / Custom URL"
                className="w-full px-3 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border text-cyber-text focus:outline-none focus:border-cyber-cyan font-mono"
              />
            </div>

            <div>
              <label className="block text-cyber-subtext mb-1">Minimum Alert Severity</label>
              <select
                value={alertPrefs.min_severity || 'high'}
                onChange={(e) => setAlertPrefs({ ...alertPrefs, min_severity: e.target.value })}
                className="w-full px-3 py-1.5 rounded-lg bg-cyber-surface border border-cyber-border text-cyber-text focus:outline-none focus:border-cyber-cyan font-mono"
              >
                <option value="critical">Critical Only</option>
                <option value="high">High & Critical</option>
                <option value="medium">Medium, High & Critical</option>
                <option value="low">All Severities (Low+)</option>
              </select>
            </div>

            <div className="flex items-center justify-between pt-1">
              <button
                type="submit"
                disabled={savingPrefs}
                className="px-3 py-1.5 rounded-lg bg-cyber-cyan/20 border border-cyber-cyan/50 hover:bg-cyber-cyan/30 text-cyber-cyan font-medium transition-colors"
              >
                {savingPrefs ? 'Saving...' : 'Save Preferences'}
              </button>
              {alertMsg && <span className="text-[11px] text-emerald-400 font-mono">{alertMsg}</span>}
            </div>
          </form>
        </div>

        {/* Security Policies Card */}
        <div className="bg-cyber-card border border-cyber-border rounded-xl p-5 space-y-4 md:col-span-2">
          <div className="flex items-center gap-2.5 border-b border-cyber-border pb-3">
            <Shield className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-cyber-text">Safety & Permission Guardrails</h3>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <h4 className="font-semibold text-cyber-text mb-1">Non-Elevated Execution</h4>
              <p className="text-cyber-subtext text-[11px] leading-relaxed">
                NetScope operates strictly with standard user privileges on Windows 11. No Administrator or WinPcap installation required.
              </p>
            </div>

            <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <h4 className="font-semibold text-cyber-text mb-1">Target Authorization</h4>
              <p className="text-cyber-subtext text-[11px] leading-relaxed">
                Port diagnostics enforce explicit confirmation before scanning. Concurrency is limited to 30 sockets to avoid local router overload.
              </p>
            </div>

            <div className="p-3 rounded-lg bg-cyber-surface border border-cyber-border">
              <h4 className="font-semibold text-cyber-text mb-1">Zero Payload Storage</h4>
              <p className="text-cyber-subtext text-[11px] leading-relaxed">
                NetScope monitors metric rates and hardware metadata only. It never captures, inspects, or logs private plaintext traffic payloads.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
