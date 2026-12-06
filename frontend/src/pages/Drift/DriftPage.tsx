import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, GitBranch, Plus, RefreshCw, Sparkles } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import {
  useAIStatus,
  useBaselines,
  useCheckDrift,
  useCreateAnalysis,
  useCreateBaseline,
  useDriftEvents,
} from '../../hooks/useAiApi';
import { formatEndpointLabel, formatPort, formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';

export const DriftPage: React.FC = () => {
  const navigate = useNavigate();
  const { clusterId, namespace, timeRange } = useDashboard();

  const statusQuery = useAIStatus(true);
  const baselinesQuery = useBaselines({ clusterId, namespace: namespace || undefined });
  const eventsQuery = useDriftEvents({ clusterId, namespace: namespace || undefined });

  const createBaselineMut = useCreateBaseline();
  const checkDriftMut = useCheckDrift();
  const investigateMut = useCreateAnalysis();

  const [baselineNs, setBaselineNs] = useState(namespace || 'boutique');
  const [baselineNotes, setBaselineNotes] = useState('');
  const [confirmedCloud, setConfirmedCloud] = useState(false);

  const baselines = baselinesQuery.data?.baselines ?? [];
  const events = eventsQuery.data?.events ?? [];
  const aiStatus = statusQuery.data;

  const handleCreateBaseline = () => {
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
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-fg">Communication Drift Investigation</h1>
          <p className="text-xs text-fg-muted">
            Deterministic baseline comparison with user-triggered agentic investigation for newly observed or changed relationships.
          </p>
        </div>
        <Badge tone="neutral">{baselines.length} baselines · {events.length} drift events</Badge>
      </div>

      <NoticeBanner tone="info" title="Deterministic Detection & Honest Semantics">
        Baselines capture <strong>previously observed behavior</strong>, not an automatically authorized allowlist. Drift detection runs deterministically without LLM calls; new communication is neither automatically trusted nor automatically classified as malicious.
      </NoticeBanner>

      {/* Create Baseline Card */}
      <Card className="p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-fg">
          <GitBranch className="h-4 w-4 text-accent" />
          Capture New Observation Baseline
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={baselineNs}
            onChange={(e) => setBaselineNs(e.target.value)}
            placeholder="Namespace (e.g. boutique)"
            aria-label="Baseline namespace"
            className="h-8 w-44 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          />
          <input
            type="text"
            value={baselineNotes}
            onChange={(e) => setBaselineNotes(e.target.value)}
            placeholder="Optional notes (e.g. steady-state v0.10.7)"
            aria-label="Baseline notes"
            className="h-8 flex-1 min-w-[200px] rounded border border-border bg-surface px-2.5 text-xs text-fg"
          />
          <Button variant="primary" disabled={createBaselineMut.isPending} onClick={handleCreateBaseline}>
            <Plus className="h-3.5 w-3.5" />
            Capture Baseline ({timeRange.window || 'custom'})
          </Button>
        </div>
        {createBaselineMut.isError && (
          <NoticeBanner tone="error">{(createBaselineMut.error as Error).message}</NoticeBanner>
        )}
      </Card>

      {/* Baselines Table */}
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
            <EmptyState
              title="No baselines captured yet"
              description="Capture a namespace or workload baseline above, then run deterministic drift checks against later windows."
            />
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
                      {b.scope_type}: {b.namespace}{b.workload_name ? `/${b.workload_name}` : ''}
                    </td>
                    <td className="px-3 py-2 font-mono">{b.relationships.length}</td>
                    <td className="px-3 py-2"><Badge tone="sky">{b.window_resolution}</Badge></td>
                    <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">{formatTimestamp(b.created_at)}</td>
                    <td className="px-3 py-2 text-right">
                      <Button
                        variant="secondary"
                        disabled={checkDriftMut.isPending}
                        onClick={() =>
                          checkDriftMut.mutate({ baseline_id: b.baseline_id, observation_window: timeRange })
                        }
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

      {/* Drift Events Table */}
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
          <div className="text-xs font-semibold text-fg">Detected Communication Drift Events ({events.length})</div>
          <label className="flex items-center gap-1.5 text-[11px] text-fg-muted cursor-pointer">
            <input
              type="checkbox"
              checked={confirmedCloud}
              onChange={(e) => setConfirmedCloud(e.target.checked)}
            />
            Confirm cloud LLM submission for drift investigation ({aiStatus?.model || 'gpt-6.2-sol'})
          </label>
        </div>

        {eventsQuery.isLoading ? (
          <LoadingState label="Loading drift events…" />
        ) : events.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No drift events recorded"
              description="Run 'Check Drift Now' on a stored baseline to deterministically compare current observed relationships."
            />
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
                      <Badge
                        tone={
                          ev.drift_type.includes('dropped')
                            ? 'rose'
                            : ev.drift_type.includes('external')
                              ? 'violet'
                              : 'amber'
                        }
                      >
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
                          <AlertTriangle className="h-3 w-3" /> {ev.misleading_flags.length} caveats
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
                          onClick={() =>
                            navigate(`/recommendations?selected=${encodeURIComponent(ev.latest_recommendation_id!)}`)
                          }
                        >
                          View Report
                        </Button>
                      ) : (
                        <Button
                          variant="primary"
                          disabled={
                            !confirmedCloud ||
                            !aiStatus?.provider_configured ||
                            !ev.workload_id ||
                            investigateMut.isPending
                          }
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
    </div>
  );
};
