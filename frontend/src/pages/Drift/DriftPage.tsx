import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, GitBranch, KeyRound, Network, Plus, RefreshCw, Sparkles } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import {
  useAIStatus,
  useBaselines,
  useCheckDrift,
  useCheckRBACDrift,
  useCreateAnalysis,
  useCreateBaseline,
  useCreateRBACBaseline,
  useDriftEvents,
  useRBACBaselines,
  useRBACDriftEvents,
} from '../../hooks/useAiApi';
import { formatEndpointLabel, formatPort, formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';

export const DriftPage: React.FC = () => {
  const navigate = useNavigate();
  const { clusterId, namespace, timeRange } = useDashboard();
  const [domainTab, setDomainTab] = useState<'network' | 'rbac'>('network');

  const statusQuery = useAIStatus(true);
  const baselinesQuery = useBaselines({ clusterId, namespace: namespace || undefined });
  const eventsQuery = useDriftEvents({ clusterId, namespace: namespace || undefined });
  const rbacBaselinesQuery = useRBACBaselines({ clusterId, namespace: namespace || undefined });
  const rbacEventsQuery = useRBACDriftEvents({ clusterId, namespace: namespace || undefined });

  const createBaselineMut = useCreateBaseline();
  const checkDriftMut = useCheckDrift();
  const createRBACBaselineMut = useCreateRBACBaseline();
  const checkRBACDriftMut = useCheckRBACDrift();
  const investigateMut = useCreateAnalysis();

  const [baselineNs, setBaselineNs] = useState(namespace || 'boutique');
  const [rbacNs, setRbacNs] = useState(namespace || 'argus-rbac-test');
  const [baselineNotes, setBaselineNotes] = useState('');

  const baselines = baselinesQuery.data?.baselines ?? [];
  const events = eventsQuery.data?.events ?? [];
  const rbacBaselines = rbacBaselinesQuery.data?.baselines ?? [];
  const rbacEvents = rbacEventsQuery.data?.events ?? [];
  const aiStatus = statusQuery.data;

  const handleCreateBaseline = () => {
    if (domainTab === 'rbac') {
      if (!rbacNs.trim()) return;
      createRBACBaselineMut.mutate({
        cluster_id: clusterId,
        scope_type: 'namespace',
        namespace: rbacNs.trim(),
        observation_window: timeRange,
        notes: baselineNotes.trim(),
      });
      return;
    }
    if (!baselineNs.trim()) return;
    createBaselineMut.mutate({
      cluster_id: clusterId,
      scope_type: 'namespace',
      namespace: baselineNs.trim(),
      observation_window: timeRange,
      notes: baselineNotes.trim(),
    });
  };

  return (
    <div className="mx-auto max-w-7xl space-y-5 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3">
          <h1 className="text-lg font-semibold tracking-tight text-fg">Drift Detection</h1>
          <div className="flex items-center gap-1 rounded-md border border-border bg-surface p-0.5">
            <button
              type="button"
              onClick={() => setDomainTab('network')}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                domainTab === 'network' ? 'bg-accent/15 text-accent' : 'text-fg-muted hover:text-fg'
              }`}
            >
              <Network className="h-3.5 w-3.5" />
              Network ({events.length})
            </button>
            <button
              type="button"
              onClick={() => setDomainTab('rbac')}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                domainTab === 'rbac' ? 'bg-accent/15 text-accent' : 'text-fg-muted hover:text-fg'
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" />
              RBAC ({rbacEvents.length})
            </button>
          </div>
        </div>
        <Badge tone="neutral">
          {domainTab === 'network'
            ? `${baselines.length} baselines · ${events.length} drift events`
            : `${rbacBaselines.length} RBAC baselines · ${rbacEvents.length} drift events`}
        </Badge>
      </div>

      {/* Create Baseline Card */}
      <Card className="p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-fg">
          <GitBranch className="h-4 w-4 text-accent" />
          {domainTab === 'network' ? 'Capture Communication Baseline' : 'Capture RBAC Baseline'}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={domainTab === 'network' ? baselineNs : rbacNs}
            onChange={(e) => (domainTab === 'network' ? setBaselineNs(e.target.value) : setRbacNs(e.target.value))}
            placeholder={domainTab === 'network' ? 'Namespace (e.g. boutique)' : 'Namespace (e.g. argus-rbac-test)'}
            aria-label="Baseline namespace"
            className="h-8 w-48 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          />
          <input
            type="text"
            value={baselineNotes}
            onChange={(e) => setBaselineNotes(e.target.value)}
            placeholder="Optional notes"
            aria-label="Baseline notes"
            className="h-8 flex-1 min-w-[200px] rounded border border-border bg-surface px-2.5 text-xs text-fg"
          />
          <Button
            variant="primary"
            disabled={createBaselineMut.isPending || createRBACBaselineMut.isPending}
            onClick={handleCreateBaseline}
          >
            <Plus className="h-3.5 w-3.5" />
            Capture Baseline ({timeRange.window || 'custom'})
          </Button>
        </div>
        {(createBaselineMut.isError || createRBACBaselineMut.isError) && (
          <NoticeBanner tone="error">
            {((createBaselineMut.error || createRBACBaselineMut.error) as Error).message}
          </NoticeBanner>
        )}
      </Card>

      {domainTab === 'network' ? (
        <>
          <Card className="overflow-hidden">
            <div className="border-b border-border px-4 py-2.5 text-xs font-semibold text-fg">
              Stored Communication Baselines ({baselines.length})
            </div>
            {baselinesQuery.isLoading ? (
              <LoadingState label="Loading communication baselines…" />
            ) : baselinesQuery.isError ? (
              <div className="p-4">
                <ErrorState message={(baselinesQuery.error as Error).message} onRetry={() => void baselinesQuery.refetch()} />
              </div>
            ) : baselines.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No baselines captured yet" description="Capture a namespace baseline above." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">Baseline ID</th>
                      <th className="px-3 py-2 font-medium">Scope</th>
                      <th className="px-3 py-2 font-medium">Relationships</th>
                      <th className="px-3 py-2 font-medium">Resolution</th>
                      <th className="px-3 py-2 font-medium">Captured</th>
                      <th className="px-3 py-2 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {baselines.map((b) => (
                      <tr key={b.baseline_id} className="hover:bg-surface-subtle/40">
                        <td className="px-3 py-2 font-mono text-[11px] text-fg">{b.baseline_id}</td>
                        <td className="px-3 py-2 font-mono">
                          {b.scope_type}: {b.namespace}
                          {b.workload_name ? `/${b.workload_name}` : ''}
                        </td>
                        <td className="px-3 py-2 font-mono">{b.relationships.length}</td>
                        <td className="px-3 py-2"><Badge tone="sky">{b.window_resolution}</Badge></td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">{formatTimestamp(b.created_at)}</td>
                        <td className="px-3 py-2 text-right">
                          <Button
                            variant="secondary"
                            disabled={checkDriftMut.isPending}
                            onClick={() => checkDriftMut.mutate({ baseline_id: b.baseline_id, observation_window: timeRange })}
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                            Check Drift Now
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card className="overflow-hidden">
            <div className="border-b border-border px-4 py-2.5 text-xs font-semibold text-fg">
              Detected Communication Drift Events ({events.length})
            </div>
            {eventsQuery.isLoading ? (
              <LoadingState label="Loading drift events…" />
            ) : events.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No drift events recorded" description="Run 'Check Drift Now' on a stored baseline." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">Drift Type</th>
                      <th className="px-3 py-2 font-medium">Source → Destination</th>
                      <th className="px-3 py-2 font-medium">Proto / Port</th>
                      <th className="px-3 py-2 font-medium">Coverage Flags</th>
                      <th className="px-3 py-2 font-medium">Investigation</th>
                      <th className="px-3 py-2 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {events.map((ev) => (
                      <tr key={ev.drift_event_id} className="hover:bg-surface-subtle/40">
                        <td className="px-3 py-2">
                          <Badge tone={ev.drift_type.includes('dropped') ? 'rose' : ev.drift_type.includes('external') ? 'violet' : 'amber'}>
                            {ev.drift_type}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px]">
                          {formatEndpointLabel(ev.src_endpoint_key)} → {formatEndpointLabel(ev.dst_endpoint_key)}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px]">
                          {ev.protocol}/{formatPort(ev.destination_port)}
                        </td>
                        <td className="px-3 py-2">
                          {ev.misleading_flags.length > 0 ? (
                            <Badge tone="amber" title={ev.misleading_flags.join(' ')}>
                              <AlertTriangle className="h-3 w-3" /> {ev.misleading_flags.length}
                            </Badge>
                          ) : (
                            <span className="text-[11px] text-fg-muted">Clean</span>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone={ev.investigation_status === 'recommendation_available' ? 'emerald' : 'neutral'}>
                            {ev.investigation_status}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 text-right">
                          {ev.latest_recommendation_id ? (
                            <Button
                              variant="secondary"
                              onClick={() => navigate(`/recommendations?selected=${encodeURIComponent(ev.latest_recommendation_id!)}`)}
                            >
                              View Report
                            </Button>
                          ) : (
                            <Button
                              variant="primary"
                              disabled={!aiStatus?.provider_configured || !ev.workload_id || investigateMut.isPending}
                              onClick={() => {
                                if (!ev.workload_id) return;
                                investigateMut.mutate({
                                  workflow: 'drift_investigation',
                                  cluster_id: ev.cluster_id,
                                  workload_id: ev.workload_id,
                                  observation_window: timeRange,
                                  drift_event_id: ev.drift_event_id,
                                  confirm_cloud_submission: true,
                                });
                              }}
                            >
                              <Sparkles className="h-3.5 w-3.5" />
                              Investigate
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      ) : (
        <>
          <Card className="overflow-hidden">
            <div className="border-b border-border px-4 py-2.5 text-xs font-semibold text-fg">
              Stored RBAC Baselines ({rbacBaselines.length})
            </div>
            {rbacBaselinesQuery.isLoading ? (
              <LoadingState label="Loading RBAC baselines…" />
            ) : rbacBaselines.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No RBAC baselines captured yet" description="Capture a namespace RBAC baseline above." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">Baseline ID</th>
                      <th className="px-3 py-2 font-medium">Scope</th>
                      <th className="px-3 py-2 font-medium">Observed Ops</th>
                      <th className="px-3 py-2 font-medium">Granted Perms</th>
                      <th className="px-3 py-2 font-medium">Captured</th>
                      <th className="px-3 py-2 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {rbacBaselines.map((b) => (
                      <tr key={b.baseline_id} className="hover:bg-surface-subtle/40">
                        <td className="px-3 py-2 font-mono text-[11px] text-fg">{b.baseline_id}</td>
                        <td className="px-3 py-2 font-mono">
                          {b.scope_type}: {b.namespace}
                          {b.service_account_name ? `/${b.service_account_name}` : ''}
                        </td>
                        <td className="px-3 py-2 font-mono">{b.observed_operations.length}</td>
                        <td className="px-3 py-2 font-mono">{b.granted_permissions.length}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">{formatTimestamp(b.created_at)}</td>
                        <td className="px-3 py-2 text-right">
                          <Button
                            variant="secondary"
                            disabled={checkRBACDriftMut.isPending}
                            onClick={() => checkRBACDriftMut.mutate({ baseline_id: b.baseline_id, observation_window: timeRange })}
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                            Check RBAC Drift
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card className="overflow-hidden">
            <div className="border-b border-border px-4 py-2.5 text-xs font-semibold text-fg">
              Detected RBAC Drift Events ({rbacEvents.length})
            </div>
            {rbacEventsQuery.isLoading ? (
              <LoadingState label="Loading RBAC drift events…" />
            ) : rbacEvents.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No RBAC drift events recorded" description="Run 'Check RBAC Drift' on a stored RBAC baseline." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">Category</th>
                      <th className="px-3 py-2 font-medium">Drift Type</th>
                      <th className="px-3 py-2 font-medium">ServiceAccount</th>
                      <th className="px-3 py-2 font-medium">Operation / Permission</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {rbacEvents.map((ev) => (
                      <tr key={ev.drift_event_id} className="hover:bg-surface-subtle/40">
                        <td className="px-3 py-2">
                          <Badge tone={ev.drift_category === 'rbac_configuration' ? 'violet' : 'sky'}>
                            {ev.drift_category === 'rbac_configuration' ? 'Config' : 'Runtime'}
                          </Badge>
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone={ev.drift_type.includes('denied') || ev.drift_type.includes('wildcard') || ev.drift_type.includes('sensitive') ? 'rose' : 'amber'}>
                            {ev.drift_type}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg">
                          {ev.namespace}/{ev.service_account_name}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px]">
                          {ev.verb} {ev.api_group || 'core'}/{ev.resource}
                          {ev.subresource ? `/${ev.subresource}` : ''}
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone={ev.investigation_status === 'recommendation_available' ? 'emerald' : 'neutral'}>
                            {ev.investigation_status}
                          </Badge>
                        </td>
                        <td className="px-3 py-2 text-right">
                          {ev.latest_recommendation_id ? (
                            <Button
                              variant="secondary"
                              onClick={() => navigate(`/recommendations?selected=${encodeURIComponent(ev.latest_recommendation_id!)}`)}
                            >
                              View Report
                            </Button>
                          ) : (
                            <Button
                              variant="primary"
                              disabled={!aiStatus?.provider_configured || investigateMut.isPending}
                              onClick={() =>
                                investigateMut.mutate({
                                  workflow: 'rbac_drift_investigation',
                                  cluster_id: ev.cluster_id,
                                  service_account_id: ev.service_account_id,
                                  observation_window: timeRange,
                                  rbac_drift_event_id: ev.drift_event_id,
                                  confirm_cloud_submission: true,
                                })
                              }
                            >
                              <Sparkles className="h-3.5 w-3.5" />
                              Investigate
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
};
