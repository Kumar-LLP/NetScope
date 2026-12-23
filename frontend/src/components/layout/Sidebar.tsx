import React from 'react';
import {
  Activity,
  Radio,
  Search,
  Network,
  Terminal,
  ShieldAlert,
  BarChart3,
  History,
  Settings,
  BookOpen,
  Wifi,
  Route,
  X
} from 'lucide-react';

interface SidebarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  onOpenGlossary: () => void;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  setActiveTab,
  onOpenGlossary,
  mobileOpen = false,
  onCloseMobile
}) => {
  const navItems = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'discovery', label: 'Device Discovery', icon: Search },
    { id: 'topology', label: 'Network Topology', icon: Network },
    { id: 'tracer', label: 'Packet Tracer', icon: Route },
    { id: 'diagnostics', label: 'Diagnostic Tools', icon: Terminal },
    { id: 'ports', label: 'Port Diagnostics', icon: Radio },
    { id: 'traffic', label: 'Traffic Analytics', icon: BarChart3 },
    { id: 'security', label: 'Security Insights', icon: ShieldAlert },
    { id: 'history', label: 'Scan History', icon: History },
    { id: 'settings', label: 'Settings', icon: Settings },
  ];

  const handleSelect = (id: string) => {
    setActiveTab(id);
    onCloseMobile?.();
  };

  const sidebarContent = (
    <aside
      aria-label="Primary navigation"
      className="w-64 bg-cyber-surface border-r border-cyber-border flex flex-col h-screen select-none flex-shrink-0"
    >
      {/* Brand Logo */}
      <div className="h-16 flex items-center justify-between px-5 border-b border-cyber-border">
        <div className="flex items-center gap-3 min-w-0">
          <div className="p-2 rounded-lg bg-cyber-card border border-cyber-border flex-shrink-0">
            <Wifi className="w-4 h-4 text-cyber-cyan" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="font-semibold text-base text-cyber-text tracking-tight">NetScope</span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyber-card text-cyber-subtext border border-cyber-border">
                v2.1
              </span>
            </div>
            <p className="text-[11px] text-cyber-subtext truncate">Home Network Monitor</p>
          </div>
        </div>
        {onCloseMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 rounded-md text-cyber-subtext hover:text-cyber-text hover:bg-cyber-card"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Navigation Items */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="px-3 pb-2 text-[10px] font-semibold tracking-wider uppercase text-slate-400">
          Operations
        </div>
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleSelect(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors border ${
                isActive
                  ? 'bg-cyber-card text-cyber-cyan border-cyber-cyan/30'
                  : 'border-transparent text-cyber-subtext hover:text-cyber-text hover:bg-cyber-card/60'
              }`}
            >
              <Icon className={`w-4 h-4 flex-shrink-0 ${isActive ? 'text-cyber-cyan' : 'text-slate-400'}`} />
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Bottom Learning Center & Status */}
      <div className="p-4 border-t border-cyber-border space-y-2.5">
        <button
          type="button"
          onClick={() => {
            onOpenGlossary();
            onCloseMobile?.();
          }}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-cyber-cyan/50 text-xs font-medium text-cyber-text transition-colors"
        >
          <BookOpen className="w-4 h-4 text-cyber-cyan" />
          <span>Learning Center</span>
        </button>

        <div className="bg-cyber-bg border border-cyber-border rounded-lg px-3 py-2 text-[11px] font-mono text-cyber-subtext flex items-center justify-between">
          <span>Monitor</span>
          <span className="text-emerald-400 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 inline-block" aria-hidden="true" />
            Ready
          </span>
        </div>
      </div>
    </aside>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <div className="hidden lg:flex">{sidebarContent}</div>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10">{sidebarContent}</div>
        </div>
      )}
    </>
  );
};
