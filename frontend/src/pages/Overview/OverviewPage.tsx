import React from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Box,
  Globe,
  Layers,
  Network,
  Server,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useClusterOverview, useClusters, useNamespaces, useSystemStatus } from '../../hooks/useApi';
import { formatNumber, formatTimestamp, resolutionLabel } from '../../utils/format';
import { Badge, Card, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();
  const { clusterId, setNamespace, timeRange, autoRefresh } = useDashboard();

  const clustersQuery = useClusters();
  const overviewQuery = useClusterOverview(clusterId, timeRange, autoRefresh);
  const namespacesQuery = useNamespaces(clusterId);
  const statusQuery = useSystemStatus(clusterId, autoRefresh);

  if (overviewQuery.isLoading) {
    return <LoadingState label="Loading cluster security overview…" />;
  }
  if (overviewQuery.isError) {
    return (
      <div className="p-6">
        <ErrorState
          title="Backend API Unavailable"
          message={(overviewQuery.error as Error).message}
          onRetry={() => void overviewQuery.refetch()}
        />
      </div>
    );
  }

  const ov = overviewQuery.data;
  if (!ov) return null;

  const resMeta = resolutionLabel(ov.observation_window.resolution);

  const statCards = [
    {
      label: 'Active Workloads',
      value: formatNumber(ov.active_workloads),
      sub: `${formatNumber(ov.active_pods)} active Pods · ${ov.namespaces.length} namespaces`,
      icon: Box,
      onClick: () => navigate('/workloads'),
    },
    {
      label: 'Observed Internal Relationships',
      value: formatNumber(ov.internal_relationships),
      sub: `${formatNumber(ov.infrastructure_relationships)} infrastructure · ${formatNumber(ov.observed_relationships)} total`,
      icon: Network,
      onClick: () => navigate('/graph'),
    },
    {
      label: 'Observed External Relationships',
      value: formatNumber(ov.external_relationships),
      sub: 'Egress/ingress involving reserved:world endpoints',
      icon: Globe,
      onClick: () => navigate('/graph?externalOnly=1'),
    },
    {
      label: 'Forwarded Observations',
      value: formatNumber(ov.forwarded_observations),
      sub: 'Hubble FORWARDED flow observations (not unique sessions)',
      icon: Activity,
      onClick: () => navigate('/flows?verdict=FORWARDED'),
    },
    {
      label: 'Dropped Observations',
      value: formatNumber(ov.dropped_observations),
      sub: 'Hubble DROPPED signals (not confirmed security incidents)',
      icon: ShieldAlert,
      tone: ov.dropped_observations > 0 ? 'rose' : 'neutral',
      onClick: () => navigate('/flows?verdict=DROPPED'),
    },
    {
      label: 'Existing Policy Resources',
      value: formatNumber(ov.existing_policy_count),
      sub: 'NetworkPolicy / CiliumNetworkPolicy objects in inventory',
      icon: Shield,
      onClick: () => navigate('/policies'),
    },
  ];

  return (
    <div className="mx-auto max-w-7xl space-y-5 p-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-fg">Cluster Overview</h1>
          <p className="text-xs text-fg-muted">
            Observed runtime communication and Kubernetes inventory for <span className="font-mono text-fg">{ov.cluster_id}</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={resMeta.tone} title={resMeta.description}>
            Resolution: {resMeta.label}
          </Badge>
          <Badge tone={ov.collection_status === 'active' ? 'emerald' : 'amber'}>
            Collection: {ov.collection_status}
          </Badge>
          <Badge tone={ov.processing_status === 'healthy' ? 'emerald' : 'amber'}>
            Processing: {ov.processing_status}
          </Badge>
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <button
              key={card.label}
              type="button"
              onClick={card.onClick}
              className="group rounded-md border border-border bg-surface-elevated p-4 text-left transition-colors hover:border-accent/60 hover:bg-surface-subtle/40"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-fg-muted">{card.label}</span>
                <Icon className="h-4 w-4 text-fg-muted group-hover:text-accent" />
              </div>
              <div
                className={`mt-2 text-2xl font-bold tracking-tight ${
                  card.tone === 'rose' ? 'text-rose-500' : 'text-fg'
                }`}
              >
                {card.value}
              </div>
              <div className="mt-1 flex items-center justify-between gap-2 text-[11px] text-fg-muted">
                <span className="truncate">{card.sub}</span>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 opacity-0 transition-opacity group-hover:opacity-100 text-accent" />
              </div>
            </button>
          );
        })}
      </div>

      {/* Two-Column Detail: Namespaces & Clusters / Historical Window */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Namespaces Table */}
        <Card className="lg:col-span-2 overflow-hidden">
          <div className="flex items-center justify-between border-b border-border px-4 py-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-fg">
              <Layers className="h-4 w-4 text-accent" />
              Active Namespaces ({namespacesQuery.data?.total ?? ov.namespaces.length})
            </div>
            <span className="text-[11px] text-fg-muted">Click a namespace to open its communication graph</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                <tr>
                  <th className="px-4 py-2 font-medium">Namespace</th>
                  <th className="px-4 py-2 font-medium text-right">Active Workloads</th>
                  <th className="px-4 py-2 font-medium text-right">Active Pods</th>
                  <th className="px-4 py-2 font-medium text-right">Policy Objects</th>
                  <th className="px-4 py-2 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {(namespacesQuery.data?.namespaces ?? []).map((ns) => (
                  <tr key={ns.name} className="hover:bg-surface-subtle/40">
                    <td className="px-4 py-2 font-mono font-medium text-fg">{ns.name}</td>
                    <td className="px-4 py-2 text-right font-mono">{formatNumber(ns.active_workloads)}</td>
                    <td className="px-4 py-2 text-right font-mono">{formatNumber(ns.active_pods)}</td>
                    <td className="px-4 py-2 text-right font-mono">{formatNumber(ns.active_policies)}</td>
                    <td className="px-4 py-2 text-right">
                      <button
                        type="button"
                        onClick={() => {
                          setNamespace(ns.name);
                          navigate('/graph');
                        }}
                        className="text-xs font-medium text-accent hover:underline"
                      >
                        View Graph
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        {/* Right Column: Clusters & Observation Bounds */}
        <div className="space-y-4">
          <Card className="p-4 space-y-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-fg">
              <Server className="h-4 w-4 text-accent" />
              Discovered Clusters ({clustersQuery.data?.total ?? 1})
            </div>
            <div className="space-y-2">
              {(clustersQuery.data?.clusters ?? []).map((c) => (
                <div key={c.cluster_id} className="rounded border border-border bg-surface-subtle/40 p-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-fg">{c.cluster_id}</span>
                    {c.cluster_id === clusterId && <Badge tone="emerald">Selected</Badge>}
                  </div>
                  <div className="text-[11px] text-fg-muted">
                    {c.active_workloads} workloads · {c.active_pods} pods · {c.active_policies} policies
                  </div>
                  <div className="font-mono text-[10px] text-fg-muted">
                    Latest obs: {formatTimestamp(c.latest_observation)}
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card className="p-4 space-y-2.5 text-xs">
            <div className="font-semibold text-fg">Observation &amp; Retention Bounds</div>
            <div className="space-y-1.5 text-[11px]">
              <div className="flex justify-between gap-2">
                <span className="text-fg-muted">Window Start</span>
                <span className="font-mono text-fg">{formatTimestamp(ov.observation_window.start)}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-fg-muted">Window End</span>
                <span className="font-mono text-fg">{formatTimestamp(ov.observation_window.end)}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-fg-muted">Latest Observation</span>
                <span className="font-mono text-fg">
                  {formatTimestamp(ov.available_observation_period?.end ?? statusQuery.data?.collection.last_observed_event_at)}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-fg-muted">Historical Coverage From</span>
                <span className="font-mono text-fg">
                  {formatTimestamp(ov.available_observation_period?.start)}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-fg-muted">Last K8s Sync</span>
                <span className="font-mono text-fg">{formatTimestamp(ov.last_resource_sync_at)}</span>
              </div>
            </div>
          </Card>
        </div>
      </div>

      {/* Explicit Metric Definitions & Telemetry Caveats */}
      <NoticeBanner tone="info" title="Telemetry Semantics & Caveats">
        <ul className="list-disc pl-4 space-y-0.5">
          {ov.caveats.map((c) => (
            <li key={c}>{c}</li>
          ))}
          {Object.entries(ov.count_definitions).map(([k, v]) => (
            <li key={k}>
              <span className="font-mono font-medium">{k}</span>: {v}
            </li>
          ))}
        </ul>
      </NoticeBanner>
    </div>
  );
};
