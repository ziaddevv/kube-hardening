import React from 'react';
import {
  Activity,
  Database,
  HardDrive,
  HeartPulse,
  Layers,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useSystemStatus } from '../../hooks/useApi';
import { formatBytes, formatNumber, formatTimestamp } from '../../utils/format';
import { Badge, Card, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';

function statusTone(status: string): 'emerald' | 'amber' | 'rose' | 'neutral' {
  switch (status) {
    case 'active':
    case 'synced':
    case 'healthy':
    case 'ok':
      return 'emerald';
    case 'stale':
    case 'backlog':
    case 'warning':
      return 'amber';
    case 'disconnected':
    case 'unsynced':
    case 'critical':
      return 'rose';
    default:
      return 'neutral';
  }
}

export const SystemHealthPage: React.FC = () => {
  const { clusterId, autoRefresh } = useDashboard();
  const statusQuery = useSystemStatus(clusterId, autoRefresh);

  if (statusQuery.isLoading) return <LoadingState label="Fetching system and pipeline telemetry…" />;
  if (statusQuery.isError) {
    return (
      <div className="p-6">
        <ErrorState
          title="REST API Unreachable"
          message={(statusQuery.error as Error).message}
          onRetry={() => void statusQuery.refetch()}
        />
      </div>
    );
  }

  const st = statusQuery.data;
  if (!st) return null;

  const hasCollectionDegradation =
    st.collection.status !== 'active' ||
    st.processing.status === 'backlog' ||
    st.health_counters_24h.hubble_stream_interruptions > 0 ||
    st.health_counters_24h.hubble_lost_events > 0 ||
    st.health_counters_24h.collector_dropped_events > 0 ||
    st.health_counters_24h.retention_gaps > 0;

  return (
    <div className="mx-auto max-w-7xl space-y-5 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-fg">System Health &amp; Telemetry Integrity</h1>
          <p className="text-xs text-fg-muted">
            Explicitly separates API liveness, read-only PostgreSQL connectivity, Hubble collection freshness, inventory sync, processing backlog, and storage budget.
          </p>
        </div>
        <span className="font-mono text-[11px] text-fg-muted">Checked {formatTimestamp(st.checked_at)}</span>
      </div>

      {hasCollectionDegradation && (
        <NoticeBanner tone="warning" title="Telemetry or Pipeline Degradation Detected">
          Database connectivity alone does not guarantee complete telemetry. Inspect collection status, processing backlog, and 24-hour interruption/loss counters below before relying on observed network edges.
        </NoticeBanner>
      )}

      {/* Subsystem Status Grid */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4 space-y-2">
          <div className="flex items-center justify-between text-xs font-medium text-fg-muted">
            <span>API &amp; PostgreSQL</span>
            <Database className="h-4 w-4" />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone={st.api_available ? 'emerald' : 'rose'}>
              API: {st.api_available ? 'Available' : 'Down'}
            </Badge>
            <Badge tone={st.database_connected ? 'emerald' : 'rose'}>
              DB: {st.database_connected ? 'Connected' : 'Disconnected'}
            </Badge>
          </div>
          <div className="flex items-center gap-1.5 text-[11px] text-fg-muted">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
            <span>DB Role Read-Only: <strong className="text-fg">{st.database_read_only ? 'Yes (enforced)' : 'No'}</strong></span>
          </div>
        </Card>

        <Card className="p-4 space-y-2">
          <div className="flex items-center justify-between text-xs font-medium text-fg-muted">
            <span>Hubble Collection</span>
            <Activity className="h-4 w-4" />
          </div>
          <Badge tone={statusTone(st.collection.status)}>{st.collection.status}</Badge>
          <div className="space-y-0.5 text-[11px] text-fg-muted">
            <div>
              Latest event:{' '}
              <span className="font-mono text-fg">{formatTimestamp(st.collection.last_observed_event_at)}</span>
            </div>
            <div>
              Lag:{' '}
              <span className="font-mono text-fg">
                {st.collection.seconds_since_last_observation !== undefined
                  ? `${st.collection.seconds_since_last_observation}s`
                  : '—'}
              </span>
            </div>
          </div>
        </Card>

        <Card className="p-4 space-y-2">
          <div className="flex items-center justify-between text-xs font-medium text-fg-muted">
            <span>Kubernetes Inventory</span>
            <Layers className="h-4 w-4" />
          </div>
          <Badge tone={statusTone(st.inventory.status)}>{st.inventory.status}</Badge>
          <div className="space-y-0.5 text-[11px] text-fg-muted">
            <div>
              Resources: <strong className="font-mono text-fg">{formatNumber(st.inventory.active_resource_count)}</strong> · Workloads:{' '}
              <strong className="font-mono text-fg">{formatNumber(st.inventory.active_workload_count)}</strong>
            </div>
            <div>
              Last sync: <span className="font-mono text-fg">{formatTimestamp(st.inventory.last_successful_sync)}</span>
            </div>
          </div>
        </Card>

        <Card className="p-4 space-y-2">
          <div className="flex items-center justify-between text-xs font-medium text-fg-muted">
            <span>Processing Pipeline</span>
            <HeartPulse className="h-4 w-4" />
          </div>
          <Badge tone={statusTone(st.processing.status)}>{st.processing.status}</Badge>
          <div className="space-y-0.5 text-[11px] text-fg-muted font-mono">
            <div>Unnormalized raw: {formatNumber(st.processing.unnormalized_raw_flows)}</div>
            <div>Unaggregated norm: {formatNumber(st.processing.unaggregated_normalized_flows)}</div>
            <div>Unresolved identities: {formatNumber(st.processing.unresolved_identities)}</div>
          </div>
        </Card>
      </div>

      {/* 24h Counters & Historical Coverage */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="p-4 space-y-3">
          <div className="text-xs font-semibold text-fg">24-Hour Telemetry Reliability Counters</div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            {[
              { label: 'Hubble Stream Interruptions', val: st.health_counters_24h.hubble_stream_interruptions },
              { label: 'Hubble Lost-Event Signals', val: st.health_counters_24h.hubble_lost_events },
              { label: 'Collector-Side Dropped Records', val: st.health_counters_24h.collector_dropped_events },
              { label: 'Inventory Resyncs Triggered', val: st.health_counters_24h.inventory_resyncs_triggered },
              { label: 'Retention Gaps Recorded', val: st.health_counters_24h.retention_gaps },
            ].map((item) => (
              <div key={item.label} className="rounded border border-border bg-surface-subtle/40 p-2.5">
                <div className="text-[11px] text-fg-muted">{item.label}</div>
                <div className={`mt-1 font-mono text-base font-bold ${item.val > 0 ? 'text-amber-500' : 'text-fg'}`}>
                  {formatNumber(item.val)}
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="p-4 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-fg">
            <Server className="h-4 w-4 text-accent" />
            Available Historical Observation Coverage &amp; Configured Retention
          </div>
          <div className="space-y-1.5 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-fg-muted">Oldest Raw Event (network_events)</span>
              <span className="font-mono text-fg">{formatTimestamp(st.historical_coverage.oldest_raw_event_at)}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-muted">Oldest Normalized Flow (exact queries)</span>
              <span className="font-mono text-fg">{formatTimestamp(st.historical_coverage.oldest_normalized_flow_at)}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-muted">Oldest 5m Aggregated Bucket</span>
              <span className="font-mono text-fg">{formatTimestamp(st.historical_coverage.oldest_aggregated_edge_at)}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-muted">Newest Observation</span>
              <span className="font-mono text-fg">{formatTimestamp(st.historical_coverage.newest_observation_at)}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-muted">Oldest Resource History Entry</span>
              <span className="font-mono text-fg">{formatTimestamp(st.historical_coverage.oldest_resource_history_at)}</span>
            </div>
          </div>
          <div className="rounded border border-border bg-surface-subtle/50 p-2.5 text-[11px] text-fg-muted">
            <strong className="text-fg">Collector 2 GiB PVC Retention Profile:</strong> Raw events <code className="font-mono">1h</code> · Normalized flows <code className="font-mono">2h</code> · 5-minute aggregated edges &amp; resource history <code className="font-mono">7d</code> (168h).
          </div>
        </Card>
      </div>

      {/* Storage Usage Against Configured Budget */}
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-fg">
            <HardDrive className="h-4 w-4 text-accent" />
            PostgreSQL Storage Estimate vs. Configured Budget
          </div>
          <div className="flex items-center gap-2">
            <Badge tone={statusTone(st.storage.status)}>
              {st.storage.database_size_human} / {formatBytes(st.storage.budget_bytes)} ({st.storage.usage_pct.toFixed(1)}%)
            </Badge>
          </div>
        </div>

        <div className="h-2.5 w-full overflow-hidden rounded-full bg-surface-subtle">
          <div
            className={`h-full transition-all ${
              st.storage.status === 'critical'
                ? 'bg-rose-500'
                : st.storage.status === 'warning'
                  ? 'bg-amber-500'
                  : 'bg-accent'
            }`}
            style={{ width: `${Math.min(100, Math.max(1, st.storage.usage_pct))}%` }}
          />
        </div>

        <NoticeBanner tone="info" title="Storage Measurement Scope">
          {st.storage.note} Actual host filesystem / PVC available disk space is not directly measured by the read-only API.
        </NoticeBanner>

        <div className="overflow-x-auto rounded-md border border-border">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
              <tr>
                <th className="px-3 py-2 font-medium">Table</th>
                <th className="px-3 py-2 font-medium text-right">Size</th>
                <th className="px-3 py-2 font-medium text-right">Est. Live Rows</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border font-mono text-[11px]">
              {st.storage.tables.map((t) => (
                <tr key={t.table_name}>
                  <td className="px-3 py-1.5 text-fg">{t.table_name}</td>
                  <td className="px-3 py-1.5 text-right">{t.total_size}</td>
                  <td className="px-3 py-1.5 text-right text-fg-muted">{formatNumber(t.row_count)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Telemetry Limitations */}
      {st.health_counters_24h.telemetry_limitations?.length > 0 && (
        <NoticeBanner tone="info" title="Known Telemetry Limitations">
          <ul className="list-disc pl-4 space-y-0.5">
            {st.health_counters_24h.telemetry_limitations.map((lim) => (
              <li key={lim}>{lim}</li>
            ))}
          </ul>
        </NoticeBanner>
      )}
    </div>
  );
};
