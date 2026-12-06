import React, { useEffect, useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Box,
  ChevronLeft,
  ChevronRight,
  Clock,
  GitBranch,
  HeartPulse,
  LayoutDashboard,
  Moon,
  Network,
  Pause,
  Play,
  RefreshCw,
  Shield,
  Sparkles,
  Sun,
} from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useClusters, useNamespaces, useSystemStatus } from '../../hooks/useApi';
import { cn } from '../../utils/cn';
import { formatRelativeTime } from '../../utils/format';
import { Badge, Button } from '../ui/Primitives';
import type { TimeRangeSelection } from '../../types/api';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/graph', label: 'Network Graph', icon: Network, end: false },
  { to: '/workloads', label: 'Workloads', icon: Box, end: false },
  { to: '/flows', label: 'Network Flows', icon: Activity, end: false },
  { to: '/policies', label: 'Policies', icon: Shield, end: false },
  { to: '/recommendations', label: 'AI Recommendations', icon: Sparkles, end: false },
  { to: '/drift', label: 'Drift Detection', icon: GitBranch, end: false },
  { to: '/health', label: 'System Health', icon: HeartPulse, end: false },
] as const;

const PRESET_OPTIONS: Array<{ value: NonNullable<TimeRangeSelection['preset']>; label: string }> = [
  { value: '5m', label: 'Last 5m' },
  { value: '15m', label: 'Last 15m' },
  { value: '1h', label: 'Last 1h' },
  { value: '6h', label: 'Last 6h' },
  { value: '24h', label: 'Last 24h' },
  { value: '7d', label: 'Last 7d' },
  { value: 'custom', label: 'Custom range' },
];

export const AppShell: React.FC = () => {
  const queryClient = useQueryClient();
  const {
    clusterId,
    setClusterId,
    namespace,
    setNamespace,
    timeRange,
    setTimeRange,
    autoRefresh,
    setAutoRefresh,
    theme,
    toggleTheme,
    sidebarCollapsed,
    setSidebarCollapsed,
  } = useDashboard();

  const clustersQuery = useClusters();
  const namespacesQuery = useNamespaces(clusterId);
  const statusQuery = useSystemStatus(clusterId, autoRefresh);

  const [customOpen, setCustomOpen] = useState(false);
  const [customStart, setCustomStart] = useState(() => {
    const d = new Date(Date.now() - 30 * 60 * 1000);
    return d.toISOString().slice(0, 16);
  });
  const [customEnd, setCustomEnd] = useState(() => new Date().toISOString().slice(0, 16));
  const [lastManualRefresh, setLastManualRefresh] = useState<number>(Date.now());

  // Automatically select first discovered cluster if current selection is not listed
  useEffect(() => {
    const list = clustersQuery.data?.clusters;
    if (list && list.length > 0 && !list.some((c) => c.cluster_id === clusterId)) {
      setClusterId(list[0]!.cluster_id);
    }
  }, [clustersQuery.data, clusterId, setClusterId]);

  const handlePresetChange = (preset: NonNullable<TimeRangeSelection['preset']>) => {
    if (preset === 'custom') {
      setCustomOpen(true);
      return;
    }
    setCustomOpen(false);
    setTimeRange({ preset, window: preset });
  };

  const applyCustomRange = () => {
    const s = new Date(`${customStart}:00Z`);
    const e = new Date(`${customEnd}:00Z`);
    if (Number.isNaN(s.getTime()) || Number.isNaN(e.getTime()) || s >= e) return;
    setTimeRange({
      preset: 'custom',
      start: s.toISOString(),
      end: e.toISOString(),
    });
    setCustomOpen(false);
  };

  const handleManualRefresh = () => {
    setLastManualRefresh(Date.now());
    void queryClient.invalidateQueries();
  };

  const statusData = statusQuery.data;
  const healthBadge = (() => {
    if (statusQuery.isError) {
      return { label: 'API Disconnected', tone: 'rose' as const };
    }
    if (!statusData) {
      return { label: 'Connecting…', tone: 'neutral' as const };
    }
    if (!statusData.database_connected) {
      return { label: 'DB Down', tone: 'rose' as const };
    }
    if (statusData.collection.status === 'disconnected') {
      return { label: 'Collector Disconnected', tone: 'rose' as const };
    }
    if (
      statusData.collection.status === 'stale' ||
      statusData.processing.status === 'backlog' ||
      statusData.storage.status === 'warning' ||
      statusData.storage.status === 'critical'
    ) {
      return { label: 'Degraded', tone: 'amber' as const };
    }
    if (statusData.collection.status === 'active' && statusData.processing.status === 'healthy') {
      return { label: 'Collection Active', tone: 'emerald' as const };
    }
    return { label: statusData.collection.status, tone: 'neutral' as const };
  })();

  const updatedAt = statusQuery.dataUpdatedAt || lastManualRefresh;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-surface text-fg">
      {/* Collapsible Sidebar */}
      <aside
        aria-label="Primary navigation"
        className={cn(
          'flex shrink-0 flex-col border-r border-border bg-surface-elevated transition-[width] duration-150',
          sidebarCollapsed ? 'w-14' : 'w-56',
        )}
      >
        <div className="flex h-12 items-center justify-between border-b border-border px-3">
          <div className="flex items-center gap-2 overflow-hidden">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded bg-accent/15 text-accent">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </div>
            {!sidebarCollapsed && (
              <div className="min-w-0">
                <div className="truncate text-xs font-bold tracking-tight text-fg">Argus</div>
                <div className="truncate text-[10px] text-fg-muted">Security Hardening</div>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="rounded p-1 text-fg-muted hover:bg-surface-subtle hover:text-fg"
          >
            {sidebarCollapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 p-2">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              title={sidebarCollapsed ? label : undefined}
              className={({ isActive }) =>
                cn(
                  'flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors',
                  isActive
                    ? 'bg-accent/15 text-accent'
                    : 'text-fg-muted hover:bg-surface-subtle hover:text-fg',
                  sidebarCollapsed && 'justify-center px-0',
                )
              }
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              {!sidebarCollapsed && <span className="truncate">{label}</span>}
            </NavLink>
          ))}
        </nav>

        {!sidebarCollapsed && (
          <div className="border-t border-border p-3 text-[11px] text-fg-muted space-y-1">
            <div className="flex items-center justify-between">
              <span>Mode</span>
              <Badge tone="sky">Advisory Only</Badge>
            </div>
            <div className="text-[10px] leading-snug opacity-80">
              AI recommendations require human review. Automated Kubernetes enforcement is disabled.
            </div>
          </div>
        )}
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Compact Top Navigation Bar */}
        <header className="flex h-12 shrink-0 items-center justify-between gap-2 border-b border-border bg-surface-elevated px-3">
          <div className="flex flex-wrap items-center gap-2">
            {/* Cluster Selector */}
            <label className="flex items-center gap-1.5 text-xs text-fg-muted">
              <span className="hidden sm:inline font-medium">Cluster</span>
              <select
                aria-label="Select cluster"
                value={clusterId}
                onChange={(e) => {
                  setClusterId(e.target.value);
                  setNamespace('');
                }}
                className="h-7 rounded border border-border bg-surface px-2 text-xs font-medium text-fg focus:border-accent focus:outline-none"
              >
                {(clustersQuery.data?.clusters ?? [{ cluster_id: clusterId }]).map((c) => (
                  <option key={c.cluster_id} value={c.cluster_id}>
                    {c.cluster_id}
                  </option>
                ))}
              </select>
            </label>

            {/* Namespace Selector */}
            <label className="flex items-center gap-1.5 text-xs text-fg-muted">
              <span className="hidden sm:inline font-medium">Namespace</span>
              <select
                aria-label="Select namespace"
                value={namespace}
                onChange={(e) => setNamespace(e.target.value)}
                className="h-7 rounded border border-border bg-surface px-2 text-xs font-medium text-fg focus:border-accent focus:outline-none"
              >
                <option value="">All namespaces</option>
                {(namespacesQuery.data?.namespaces ?? []).map((ns) => (
                  <option key={ns.name} value={ns.name}>
                    {ns.name} ({ns.active_workloads})
                  </option>
                ))}
              </select>
            </label>

            {/* Global Time Range Selector */}
            <div className="relative flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5 text-fg-muted" aria-hidden="true" />
              <select
                aria-label="Select observation window"
                value={timeRange.preset ?? '15m'}
                onChange={(e) => handlePresetChange(e.target.value as NonNullable<TimeRangeSelection['preset']>)}
                className="h-7 rounded border border-border bg-surface px-2 text-xs font-medium text-fg focus:border-accent focus:outline-none"
              >
                {PRESET_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>

              {timeRange.preset === 'custom' && timeRange.start && timeRange.end && (
                <button
                  type="button"
                  onClick={() => setCustomOpen((o) => !o)}
                  className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-300"
                >
                  {timeRange.start.slice(11, 16)}–{timeRange.end.slice(11, 16)} UTC
                </button>
              )}

              {customOpen && (
                <div className="absolute left-0 top-9 z-40 w-72 rounded-md border border-border bg-surface-elevated p-3 shadow-lg space-y-2.5">
                  <div className="text-xs font-semibold text-fg">Custom UTC Observation Range</div>
                  <label className="block text-[11px] text-fg-muted">
                    Start (UTC)
                    <input
                      type="datetime-local"
                      value={customStart}
                      onChange={(e) => setCustomStart(e.target.value)}
                      className="mt-1 w-full rounded border border-border bg-surface px-2 py-1 text-xs text-fg"
                    />
                  </label>
                  <label className="block text-[11px] text-fg-muted">
                    End (UTC)
                    <input
                      type="datetime-local"
                      value={customEnd}
                      onChange={(e) => setCustomEnd(e.target.value)}
                      className="mt-1 w-full rounded border border-border bg-surface px-2 py-1 text-xs text-fg"
                    />
                  </label>
                  <div className="flex justify-end gap-1.5 pt-1">
                    <Button variant="ghost" onClick={() => setCustomOpen(false)}>
                      Cancel
                    </Button>
                    <Button variant="primary" onClick={applyCustomRange}>
                      Apply UTC Range
                    </Button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Right Controls: System Status, Auto-Refresh, Manual Refresh, Theme */}
          <div className="flex items-center gap-2">
            <NavLink to="/health" className="hidden md:inline-flex">
              <Badge tone={healthBadge.tone} title="Click for full System Health diagnostics">
                <span
                  className={cn(
                    'h-1.5 w-1.5 rounded-full',
                    healthBadge.tone === 'emerald' && 'bg-emerald-500',
                    healthBadge.tone === 'amber' && 'bg-amber-500',
                    healthBadge.tone === 'rose' && 'bg-rose-500',
                    healthBadge.tone === 'neutral' && 'bg-slate-400',
                  )}
                />
                {healthBadge.label}
              </Badge>
            </NavLink>

            <span className="hidden lg:inline text-[11px] text-fg-muted font-mono" title="Last data update">
              Updated {formatRelativeTime(new Date(updatedAt).toISOString())}
            </span>

            <Button
              variant="secondary"
              onClick={() => setAutoRefresh(!autoRefresh)}
              aria-pressed={autoRefresh}
              title={autoRefresh ? 'Pause background polling for historical inspection' : 'Resume background polling'}
            >
              {autoRefresh ? (
                <>
                  <Pause className="h-3.5 w-3.5 text-emerald-500" />
                  <span className="hidden sm:inline">Live</span>
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5 text-amber-500" />
                  <span className="hidden sm:inline">Paused</span>
                </>
              )}
            </Button>

            <Button variant="secondary" onClick={handleManualRefresh} aria-label="Refresh now" title="Refresh now">
              <RefreshCw className="h-3.5 w-3.5" />
            </Button>

            <Button
              variant="ghost"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
          </div>
        </header>

        {/* Active Page Content */}
        <main className="min-h-0 flex-1 overflow-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
