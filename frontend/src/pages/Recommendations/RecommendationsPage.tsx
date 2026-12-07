import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { CheckCircle2, Download, Play, RefreshCw, ShieldAlert, ShieldCheck, Sparkles, X, XCircle } from 'lucide-react';
import { useValidateRBAC } from '../../hooks/useGovApi';
import { useDashboard } from '../../context/DashboardContext';
import {
  useAIStatus,
  useAnalysisDetail,
  useCreateAnalysis,
  useRecommendations,
  useUpdateRecommendationReview,
} from '../../hooks/useAiApi';
import { useNamespaces, useServiceAccounts, useWorkloadPolicies, useWorkloads } from '../../hooks/useApi';
import type { RecommendationRecord, ReviewStatus, SecurityDomain, WorkflowType } from '../../types/ai';
import type { TimeRangeSelection } from '../../types/api';
import { formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';
import { ApiKeyBanner } from '../../components/ai/ApiKeyBanner';
import { CodeViewer } from '../../components/ui/CodeViewer';
import { DiffViewer } from '../../components/ui/DiffViewer';

const STAGE_LABELS: Record<string, string> = {
  queued: 'Queued for bounded worker',
  starting: 'Initializing LangGraph workflow',
  validating_request: 'Validating request & provider readiness',
  retrieving_context: 'Retrieving workload configuration & ANL',
  analyzing_context: 'Analyzing aggregated network logs',
  investigating_tools: 'Investigating additional evidence via Argus tools',
  generating_recommendation: 'Generating structured recommendation',
  validating_recommendation: 'Validating manifest & evidence references',
  completed: 'Completed (advisory only)',
  insufficient_evidence: 'Abstained — insufficient evidence',
  failed: 'Failed',
  interrupted: 'Interrupted by restart',
};

const REVIEW_OPTIONS: Array<{ value: ReviewStatus; label: string }> = [
  { value: 'pending_review', label: 'Pending review' },
  { value: 'reviewed', label: 'Reviewed' },
  { value: 'accepted_for_future_enforcement', label: 'Accepted for future enforcement' },
  { value: 'rejected', label: 'Rejected' },
  { value: 'requires_additional_investigation', label: 'Requires additional investigation' },
];

function shortenEndpointKey(ep: string): string {
  const cleaned = ep.replace(/^(k8s|infra):/, '');
  const parts = cleaned.split('/');
  if (parts.length === 3) {
    // namespace/Kind/name -> namespace/name
    return `${parts[0]}/${parts[2]}`;
  }
  return cleaned;
}

function formatEvidenceRefId(refId: string): string {
  if (!refId.startsWith('edge_')) return refId;
  try {
    const b64 = refId.slice(5).replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const decoded = atob(padded);
    const parts = decoded.split('|');
    if (parts.length >= 5) {
      const src = shortenEndpointKey(parts[1]!);
      const dst = shortenEndpointKey(parts[2]!);
      const proto = parts[3]!;
      const port = parts[4]!;
      return port && port !== '-1' ? `edge: ${src} → ${dst} (${proto}/${port})` : `edge: ${src} → ${dst} (${proto})`;
    }
  } catch {
    // fall back to raw ID
  }
  return refId;
}

function reviewTone(status: ReviewStatus): 'emerald' | 'amber' | 'rose' | 'sky' | 'neutral' {
  switch (status) {
    case 'accepted_for_future_enforcement':
      return 'emerald';
    case 'reviewed':
      return 'sky';
    case 'rejected':
      return 'rose';
    case 'requires_additional_investigation':
      return 'amber';
    default:
      return 'neutral';
  }
}

export const RecommendationsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { clusterId, namespace: globalNamespace, autoRefresh } = useDashboard();
  const [workflowFilter, setWorkflowFilter] = useState('');
  const [reviewFilter, setReviewFilter] = useState('');
  const [selected, setSelected] = useState<RecommendationRecord | null>(null);
  const [policyView, setPolicyView] = useState<'yaml' | 'json' | 'diff'>('yaml');
  const [reviewStatus, setReviewStatus] = useState<ReviewStatus>('pending_review');
  const [reviewNote, setReviewNote] = useState('');

  // Inline launcher state so users can start a Network or RBAC recommendation directly from this page
  const initialDomain: SecurityDomain = searchParams.get('domain') === 'rbac' ? 'rbac' : 'network';
  const initialSaParam = searchParams.get('sa') || '';
  const [launchDomain, setLaunchDomain] = useState<SecurityDomain>(initialDomain);
  const [domainFilter, setDomainFilter] = useState<string>('');
  const [launchNamespace, setLaunchNamespace] = useState<string>(
    initialDomain === 'rbac' ? 'argus-rbac-test' : globalNamespace || 'boutique',
  );
  const [launchWorkloadId, setLaunchWorkloadId] = useState<string>('');
  const [launchSaId, setLaunchSaId] = useState<string>(initialSaParam);
  const [launchWorkflow, setLaunchWorkflow] = useState<WorkflowType>(
    initialDomain === 'rbac' ? 'role_refinement' : 'policy_creation',
  );
  const [launchWindow, setLaunchWindow] = useState<string>(initialDomain === 'rbac' ? '1h' : '15m');
  const [launchPolicyId, setLaunchPolicyId] = useState<string>('');
  const [activeAnalysisId, setActiveAnalysisId] = useState<string | null>(null);

  const aiStatusQuery = useAIStatus(true);
  const namespacesQuery = useNamespaces(clusterId);
  const workloadsQuery = useWorkloads(
    { clusterId, namespace: launchNamespace || undefined, limit: 100 },
    false,
  );
  const serviceAccountsQuery = useServiceAccounts(
    { clusterId, namespace: launchNamespace || undefined, limit: 100 },
    false,
  );
  const candidatePoliciesQuery = useWorkloadPolicies(
    launchWorkloadId || null,
    Boolean(launchWorkloadId) && launchWorkflow === 'policy_refinement',
  );
  const createAnalysisMutation = useCreateAnalysis();
  const activeRunQuery = useAnalysisDetail(activeAnalysisId);

  const recsQuery = useRecommendations(
    {
      clusterId,
      securityDomain: (domainFilter || undefined) as SecurityDomain | undefined,
      workflow: workflowFilter || undefined,
      reviewStatus: reviewFilter || undefined,
      limit: 50,
    },
    autoRefresh,
  );
  const reviewMutation = useUpdateRecommendationReview();
  const navigate = useNavigate();
  const validateRBACMutation = useValidateRBAC();

  const items = recsQuery.data?.recommendations ?? [];
  const namespaces = namespacesQuery.data?.namespaces ?? [];
  const workloads = workloadsQuery.data?.workloads ?? [];
  const serviceAccounts = serviceAccountsQuery.data?.service_accounts ?? [];
  const candidatePolicies = candidatePoliciesQuery.data?.candidate_policies ?? [];
  const aiStatus = aiStatusQuery.data;
  const activeRun = activeRunQuery.data?.analysis;
  const selectedParam = searchParams.get('selected');

  // Auto-select first workload / ServiceAccount when namespace changes or loads
  useEffect(() => {
    if (workloads.length === 0) {
      setLaunchWorkloadId('');
      return;
    }
    if (!workloads.some((w) => w.id === launchWorkloadId)) {
      const preferred = workloads.find((w) => w.name === 'frontend') ?? workloads[0]!;
      setLaunchWorkloadId(preferred.id);
    }
  }, [workloads, launchWorkloadId]);

  useEffect(() => {
    if (serviceAccounts.length === 0) {
      if (!initialSaParam) setLaunchSaId('');
      return;
    }
    if (!serviceAccounts.some((s) => s.id === launchSaId)) {
      const preferred = serviceAccounts.find((s) => s.name === 'pod-observer') ?? serviceAccounts[0]!;
      setLaunchSaId(preferred.id);
    }
  }, [serviceAccounts, launchSaId, initialSaParam]);

  // Refresh recommendations immediately once the active run completes
  useEffect(() => {
    if (activeRun && (activeRun.status === 'completed' || activeRun.status === 'insufficient_evidence')) {
      void recsQuery.refetch();
    }
  }, [activeRun?.status]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleDomainSwitch = (d: SecurityDomain) => {
    setLaunchDomain(d);
    if (d === 'rbac') {
      setLaunchWorkflow('role_refinement');
      setLaunchWindow('1h');
      if (namespaces.some((n) => n.name === 'argus-rbac-test')) {
        setLaunchNamespace('argus-rbac-test');
      }
    } else {
      setLaunchWorkflow('policy_creation');
      setLaunchWindow('15m');
      if (namespaces.some((n) => n.name === 'boutique')) {
        setLaunchNamespace('boutique');
      }
    }
  };

  const handleStartAnalysis = () => {
    if (!aiStatus?.provider_configured) return;
    if (launchDomain === 'rbac') {
      if (!launchSaId) return;
      createAnalysisMutation.mutate(
        {
          workflow: launchWorkflow,
          cluster_id: clusterId,
          service_account_id: launchSaId,
          observation_window: { preset: launchWindow as TimeRangeSelection['preset'], window: launchWindow },
          confirm_cloud_submission: true,
        },
        {
          onSuccess: (res) => {
            setActiveAnalysisId(res.analysis.analysis_id);
          },
        },
      );
      return;
    }
    if (!launchWorkloadId) return;
    const polId =
      launchWorkflow === 'policy_refinement'
        ? launchPolicyId || (candidatePolicies[0]?.uid ? `${clusterId}:${candidatePolicies[0].uid}` : null)
        : null;

    createAnalysisMutation.mutate(
      {
        workflow: launchWorkflow,
        cluster_id: clusterId,
        workload_id: launchWorkloadId,
        observation_window: { preset: launchWindow as TimeRangeSelection['preset'], window: launchWindow },
        target_policy_id: polId,
        confirm_cloud_submission: true,
      },
      {
        onSuccess: (res) => {
          setActiveAnalysisId(res.analysis.analysis_id);
        },
      },
    );
  };

  useEffect(() => {
    if (selectedParam && items.length > 0 && !selected) {
      const found = items.find((r) => r.recommendation_id === selectedParam);
      if (found) {
        setSelected(found);
        setReviewStatus(found.review_status);
        setReviewNote(found.review_note || '');
      }
    }
  }, [selectedParam, items, selected]);

  const handleSelect = (rec: RecommendationRecord) => {
    setSelected(rec);
    setReviewStatus(rec.review_status);
    setReviewNote(rec.review_note || '');
    setPolicyView(rec.original_policy_yaml && rec.proposed_policy_yaml ? 'diff' : 'yaml');
  };

  const handleDownloadYaml = (rec: RecommendationRecord) => {
    if (!rec.proposed_policy_yaml) return;
    const blob = new Blob([rec.proposed_policy_yaml], { type: 'application/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${rec.workload_namespace || 'k8s'}-${rec.workload_name || rec.recommendation_id}-proposed.yaml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSaveReview = () => {
    if (!selected) return;
    reviewMutation.mutate(
      { recommendationId: selected.recommendation_id, review_status: reviewStatus, review_note: reviewNote },
      {
        onSuccess: (res) => {
          setSelected(res.recommendation);
        },
      },
    );
  };

  return (
    <div className="flex h-full min-h-0">
      <div className="min-w-0 flex-1 overflow-auto p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h1 className="text-lg font-semibold tracking-tight text-fg">AI Refinements</h1>
        </div>

        {/* Runtime API Key Setup */}
        <ApiKeyBanner aiStatus={aiStatus} />

        {/* Direct Recommendation Process Launcher */}
        <Card className="p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-fg">
              <Sparkles className="h-4 w-4 text-accent" />
              <span>Start Recommendation Process</span>
            </div>
            <div className="flex items-center gap-1 rounded-md border border-border bg-surface p-0.5">
              <button
                type="button"
                onClick={() => handleDomainSwitch('network')}
                className={`rounded px-2.5 py-1 text-[11px] font-medium ${
                  launchDomain === 'network' ? 'bg-accent/15 text-accent' : 'text-fg-muted hover:text-fg'
                }`}
              >
                NetworkPolicy
              </button>
              <button
                type="button"
                onClick={() => handleDomainSwitch('rbac')}
                className={`rounded px-2.5 py-1 text-[11px] font-medium ${
                  launchDomain === 'rbac' ? 'bg-accent/15 text-accent' : 'text-fg-muted hover:text-fg'
                }`}
              >
                RBAC
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <label className="space-y-1">
              <span className="text-[11px] text-fg-muted">Namespace</span>
              <select
                aria-label="Analysis namespace"
                value={launchNamespace}
                onChange={(e) => setLaunchNamespace(e.target.value)}
                className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                <option value="">All namespaces</option>
                {namespaces.map((ns) => (
                  <option key={ns.name} value={ns.name}>
                    {ns.name} ({ns.active_workloads})
                  </option>
                ))}
              </select>
            </label>

            {launchDomain === 'network' ? (
              <label className="space-y-1">
                <span className="text-[11px] text-fg-muted">Target Workload</span>
                <select
                  aria-label="Analysis workload"
                  value={launchWorkloadId}
                  onChange={(e) => setLaunchWorkloadId(e.target.value)}
                  className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs text-fg"
                >
                  {workloads.length === 0 ? (
                    <option value="">No workloads in scope</option>
                  ) : (
                    workloads.map((w) => (
                      <option key={w.id} value={w.id}>
                        {w.namespace}/{w.name} ({w.kind})
                      </option>
                    ))
                  )}
                </select>
              </label>
            ) : (
              <label className="space-y-1">
                <span className="text-[11px] text-fg-muted">Target ServiceAccount</span>
                <select
                  aria-label="Analysis ServiceAccount"
                  value={launchSaId}
                  onChange={(e) => setLaunchSaId(e.target.value)}
                  className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs font-mono text-fg"
                >
                  {serviceAccounts.length === 0 ? (
                    <option value="">No ServiceAccounts in scope</option>
                  ) : (
                    serviceAccounts.map((sa) => (
                      <option key={sa.id} value={sa.id}>
                        {sa.namespace}/{sa.name} ({sa.binding_count}b)
                      </option>
                    ))
                  )}
                </select>
              </label>
            )}

            <label className="space-y-1">
              <span className="text-[11px] text-fg-muted">Workflow</span>
              <select
                aria-label="Analysis workflow"
                value={launchWorkflow}
                onChange={(e) => setLaunchWorkflow(e.target.value as WorkflowType)}
                className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                {launchDomain === 'network' ? (
                  <>
                    <option value="policy_creation">Policy Creation</option>
                    <option value="policy_refinement">Policy Refinement</option>
                    <option value="drift_investigation">Drift Investigation</option>
                  </>
                ) : (
                  <>
                    <option value="role_creation">Role Creation</option>
                    <option value="role_refinement">Role Refinement</option>
                  </>
                )}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-[11px] text-fg-muted">Observation Window</span>
              <select
                aria-label="Analysis observation window"
                value={launchWindow}
                onChange={(e) => setLaunchWindow(e.target.value)}
                className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                <option value="5m">Last 5 minutes</option>
                <option value="15m">Last 15 minutes</option>
                <option value="1h">Last 1 hour</option>
                <option value="6h">Last 6 hours</option>
                <option value="24h">Last 24 hours</option>
              </select>
            </label>
          </div>

          {launchWorkflow === 'policy_refinement' && (
            <label className="block max-w-md space-y-1">
              <span className="text-[11px] text-fg-muted">Target Existing Policy</span>
              <select
                aria-label="Target existing policy"
                value={launchPolicyId}
                onChange={(e) => setLaunchPolicyId(e.target.value)}
                className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                <option value="">
                  {candidatePolicies.length > 0 ? `Auto (${candidatePolicies[0]!.name})` : 'No candidate policy found'}
                </option>
                {candidatePolicies.map((p) => (
                  <option key={p.uid} value={`${clusterId}:${p.uid}`}>
                    {p.name} ({p.kind})
                  </option>
                ))}
              </select>
            </label>
          )}

          <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
            <Button
              variant="primary"
              disabled={
                (launchDomain === 'network' ? !launchWorkloadId : !launchSaId) ||
                !aiStatus?.provider_configured ||
                createAnalysisMutation.isPending
              }
              onClick={handleStartAnalysis}
            >
              <Play className="h-3.5 w-3.5" />
              {createAnalysisMutation.isPending ? 'Starting…' : 'Start Recommendation Process'}
            </Button>
          </div>

          {createAnalysisMutation.isError && (
            <NoticeBanner tone="error">{(createAnalysisMutation.error as Error).message}</NoticeBanner>
          )}

          {activeRun && (
            <div className="rounded-md border border-accent/40 bg-accent/5 p-3 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-semibold text-fg">
                  {(activeRun.status === 'queued' || activeRun.status === 'running') && (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin text-accent" />
                  )}
                  <span className="font-mono">{activeRun.analysis_id}</span>
                  <span className="text-fg-muted font-normal">
                    ({activeRun.workload_namespace}/{activeRun.workload_name || activeRun.workload_id})
                  </span>
                </div>
                <Badge
                  tone={
                    activeRun.status === 'completed'
                      ? 'emerald'
                      : activeRun.status === 'failed' || activeRun.status === 'interrupted'
                        ? 'rose'
                        : 'amber'
                  }
                >
                  {activeRun.status}
                </Badge>
              </div>
              <div className="text-[11px] text-fg">
                Stage: <strong>{STAGE_LABELS[activeRun.progress_stage] || activeRun.progress_stage}</strong>
                {activeRun.tool_call_count > 0 && ` · ${activeRun.tool_call_count} read-only tool calls`}
              </div>
              {activeRun.error_message && (
                <div className="text-[11px] text-rose-500">{activeRun.error_message}</div>
              )}
              {activeRun.recommendation_id && (
                <Button
                  variant="primary"
                  onClick={() => {
                    const match = items.find((r) => r.recommendation_id === activeRun.recommendation_id);
                    if (match) handleSelect(match);
                  }}
                >
                  Inspect Generated Recommendation
                </Button>
              )}
            </div>
          )}
        </Card>

        <Card className="flex flex-wrap items-center gap-2 p-3">
          <select
            aria-label="Filter recommendations by domain"
            value={domainFilter}
            onChange={(e) => setDomainFilter(e.target.value)}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="">All domains</option>
            <option value="network">NetworkPolicy</option>
            <option value="rbac">RBAC</option>
          </select>

          <select
            aria-label="Filter recommendations by workflow"
            value={workflowFilter}
            onChange={(e) => setWorkflowFilter(e.target.value)}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="">All workflows</option>
            <option value="policy_creation">Policy Creation</option>
            <option value="policy_refinement">Policy Refinement</option>
            <option value="drift_investigation">Drift Investigation</option>
            <option value="role_creation">Role Creation</option>
            <option value="role_refinement">Role Refinement</option>
            <option value="rbac_drift_investigation">RBAC Drift Investigation</option>
          </select>

          <select
            aria-label="Filter recommendations by review status"
            value={reviewFilter}
            onChange={(e) => setReviewFilter(e.target.value)}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="">All review statuses</option>
            {REVIEW_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </Card>

        {recsQuery.isLoading && <LoadingState label="Loading persisted AI recommendations…" />}
        {recsQuery.isError && (
          <ErrorState
            title="Hardening Engine Unavailable"
            message={(recsQuery.error as Error).message}
            onRetry={() => void recsQuery.refetch()}
          />
        )}
        {!recsQuery.isLoading && !recsQuery.isError && items.length === 0 && (
          <EmptyState
            title="No AI recommendations generated yet"
            description="Connect your API key above, select a target workload, confirm sanitized cloud submission, and click Start Recommendation Process."
          />
        )}

        {items.length > 0 && (
          <Card className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                  <tr>
                    <th className="px-3 py-2 font-medium">Target Workload</th>
                    <th className="px-3 py-2 font-medium">Workflow</th>
                    <th className="px-3 py-2 font-medium">Outcome</th>
                    <th className="px-3 py-2 font-medium">Validation</th>
                    <th className="px-3 py-2 font-medium">Review Status</th>
                    <th className="px-3 py-2 font-medium">Model</th>
                    <th className="px-3 py-2 font-medium">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {items.map((rec) => (
                    <tr
                      key={rec.recommendation_id}
                      onClick={() => handleSelect(rec)}
                      className={`cursor-pointer ${
                        selected?.recommendation_id === rec.recommendation_id
                          ? 'bg-accent/10'
                          : 'hover:bg-surface-subtle/40'
                      }`}
                    >
                      <td className="px-3 py-2">
                        <div className="font-mono font-medium text-fg">
                          {rec.workload_namespace}/{rec.workload_name || rec.workload_id}
                        </div>
                        <div className="truncate max-w-xs text-[11px] text-fg-muted">{rec.summary}</div>
                      </td>
                      <td className="px-3 py-2">
                        <Badge tone="violet">{rec.workflow}</Badge>
                      </td>
                      <td className="px-3 py-2">
                        <Badge
                          tone={
                            rec.analysis_status === 'recommendation_generated'
                              ? 'emerald'
                              : rec.analysis_status === 'insufficient_evidence'
                                ? 'amber'
                                : rec.analysis_status === 'validation_failed'
                                  ? 'rose'
                                  : 'neutral'
                          }
                        >
                          {rec.analysis_status}
                        </Badge>
                      </td>
                      <td className="px-3 py-2">
                        <Badge tone={rec.validation_result.valid ? 'emerald' : 'rose'}>
                          {rec.validation_result.valid ? 'Passed' : 'Failed'}
                        </Badge>
                      </td>
                      <td className="px-3 py-2">
                        <Badge tone={reviewTone(rec.review_status)}>{rec.review_status}</Badge>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">{rec.model_name}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">
                        {formatTimestamp(rec.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>

      {/* Right Recommendation Inspection Panel */}
      {selected && (
        <aside
          aria-label="Recommendation details panel"
          className="flex h-full w-full max-w-[620px] shrink-0 flex-col overflow-hidden border-l border-border bg-surface-elevated"
        >
          <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <Sparkles className="h-4 w-4 shrink-0 text-accent" />
                <h2 className="truncate font-mono text-sm font-semibold text-fg">
                  {selected.workload_namespace}/{selected.workload_name || selected.workload_id}
                </h2>
                <Badge tone="violet">{selected.workflow}</Badge>
              </div>
              <div className="mt-0.5 truncate font-mono text-[11px] text-fg-muted">
                {selected.recommendation_id} · {selected.model_provider}/{selected.model_name}
              </div>
            </div>
            <Button variant="ghost" onClick={() => setSelected(null)} aria-label="Close recommendation details" className="shrink-0">
              <X className="h-4 w-4" />
            </Button>
          </div>

          <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden p-4 space-y-4">
            <div className="space-y-1">
              <div className="text-xs font-semibold text-fg">Summary</div>
              <p className="text-xs leading-relaxed text-fg break-words">{selected.summary}</p>
            </div>

            {selected.security_domain === 'rbac' && selected.permission_diff && (
              <div className="rounded-md border border-border bg-surface p-3 space-y-2 text-xs">
                <div className="font-semibold text-fg">Permission Diff</div>
                <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                  <div>
                    <span className="text-rose-500">Removed ({selected.permission_diff.removed?.length ?? 0})</span>
                    {(selected.permission_diff.removed ?? []).slice(0, 6).map((p) => (
                      <div key={p} className="truncate text-fg-muted">- {p}</div>
                    ))}
                  </div>
                  <div>
                    <span className="text-emerald-500">Retained ({selected.permission_diff.retained?.length ?? 0})</span>
                    {(selected.permission_diff.retained ?? []).slice(0, 6).map((p) => (
                      <div key={p} className="truncate text-fg-muted">✓ {p}</div>
                    ))}
                  </div>
                </div>
                {(selected.permission_diff.denied_not_granted?.length ?? 0) > 0 && (
                  <div className="text-[11px] text-amber-500">
                    Denied requests intentionally not granted:{' '}
                    <span className="font-mono">{selected.permission_diff.denied_not_granted!.join(', ')}</span>
                  </div>
                )}
                {(selected.affected_subjects?.length ?? 0) > 0 && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {selected.affected_subjects!.map((s) => (
                      <Badge key={s} tone="neutral">{s}</Badge>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Preliminary Validation Result */}
            <div className="rounded-md border border-border p-3 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-fg">Validation</span>
                <Badge tone={selected.validation_result.valid ? 'emerald' : 'rose'}>
                  {selected.validation_result.valid ? (
                    <span className="flex items-center gap-1"><CheckCircle2 className="h-3 w-3" /> Valid</span>
                  ) : (
                    <span className="flex items-center gap-1"><XCircle className="h-3 w-3" /> Validation Errors</span>
                  )}
                </Badge>
              </div>
              {selected.validation_result.errors.length > 0 && (
                <ul className="list-disc pl-4 text-rose-500 space-y-0.5 break-words">
                  {selected.validation_result.errors.map((e, i) => <li key={i} className="break-words">{e}</li>)}
                </ul>
              )}
              {selected.validation_result.warnings.length > 0 && (
                <ul className="list-disc pl-4 text-amber-500 space-y-0.5 break-words">
                  {selected.validation_result.warnings.map((w, i) => <li key={i} className="break-words">{w}</li>)}
                </ul>
              )}
            </div>

            {/* Proposed Policy Viewer + Download + Diff */}
            {selected.proposed_policy_yaml && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-fg">Proposed Policy Manifest (Advisory)</span>
                  <div className="flex items-center gap-1">
                    <Button variant={policyView === 'yaml' ? 'primary' : 'secondary'} onClick={() => setPolicyView('yaml')}>
                      YAML
                    </Button>
                    <Button variant={policyView === 'json' ? 'primary' : 'secondary'} onClick={() => setPolicyView('json')}>
                      JSON
                    </Button>
                    {selected.original_policy_yaml && (
                      <Button variant={policyView === 'diff' ? 'primary' : 'secondary'} onClick={() => setPolicyView('diff')}>
                        Diff
                      </Button>
                    )}
                    <Button variant="secondary" onClick={() => handleDownloadYaml(selected)}>
                      <Download className="h-3.5 w-3.5" />
                      Download
                    </Button>
                  </div>
                </div>

                {policyView === 'diff' && selected.original_policy_yaml ? (
                  <DiffViewer
                    leftLabel="Original Policy"
                    rightLabel="Proposed Policy"
                    leftText={selected.original_policy_yaml}
                    rightText={selected.proposed_policy_yaml}
                  />
                ) : policyView === 'json' ? (
                  <CodeViewer
                    content={JSON.stringify(selected.proposed_policy ?? {}, null, 2)}
                    language="json"
                    title="Proposed Policy JSON"
                    maxHeightClass="max-h-80"
                  />
                ) : (
                  <CodeViewer
                    content={selected.proposed_policy_yaml}
                    language="yaml"
                    title="Proposed Policy YAML"
                    maxHeightClass="max-h-80"
                  />
                )}
              </div>
            )}

            {/* Security Findings */}
            {selected.findings.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-fg">Security Findings ({selected.findings.length})</div>
                <div className="space-y-1.5">
                  {selected.findings.map((f, idx) => (
                    <div key={idx} className="rounded border border-border p-2.5 text-xs space-y-1">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <span className="min-w-0 flex-1 font-medium text-fg break-words">{f.title}</span>
                        <Badge
                          tone={f.severity === 'high' ? 'rose' : f.severity === 'medium' ? 'amber' : 'sky'}
                          className="shrink-0"
                        >
                          {f.severity} · {f.category}
                        </Badge>
                      </div>
                      <p className="text-[11px] leading-relaxed text-fg-muted break-words">{f.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Traceable Evidence References */}
            {selected.evidence_references.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-fg">
                  Traceable Evidence References ({selected.evidence_references.length})
                </div>
                <div className="max-h-72 overflow-y-auto divide-y divide-border rounded border border-border text-[11px]">
                  {selected.evidence_references.map((ref, idx) => (
                    <div key={idx} className="min-w-0 flex flex-col gap-0.5 px-2.5 py-2">
                      <span
                        title={ref.ref_id}
                        className="font-mono text-accent break-words"
                      >
                        {formatEvidenceRefId(ref.ref_id)}
                      </span>
                      <span className="leading-relaxed text-fg-muted break-words">{ref.summary}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Impact, Uncertainties & Missing Info */}
            {(selected.potential_impact.length > 0 || selected.uncertainties.length > 0 || selected.additional_information_required.length > 0) && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 space-y-2 text-xs">
                {selected.potential_impact.length > 0 && (
                  <div>
                    <div className="font-semibold text-fg flex items-center gap-1">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-500" /> Potential Application Impact
                    </div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] leading-relaxed text-fg-muted space-y-1 break-words">
                      {selected.potential_impact.map((x, i) => <li key={i} className="break-words">{x}</li>)}
                    </ul>
                  </div>
                )}
                {selected.uncertainties.length > 0 && (
                  <div>
                    <div className="font-semibold text-fg">Uncertainties</div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] leading-relaxed text-fg-muted space-y-1 break-words">
                      {selected.uncertainties.map((x, i) => <li key={i} className="break-words">{x}</li>)}
                    </ul>
                  </div>
                )}
                {selected.additional_information_required.length > 0 && (
                  <div>
                    <div className="font-semibold text-fg">Additional Information Required</div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] leading-relaxed text-fg-muted space-y-1 break-words">
                      {selected.additional_information_required.map((x, i) => <li key={i} className="break-words">{x}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {/* Human Review Controls */}
            <div className="rounded-md border border-border bg-surface-subtle/40 p-3 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-fg">Human Review Decision (Does Not Enforce)</div>
                {selected.security_domain === 'rbac' && selected.proposed_policy_yaml && (
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={validateRBACMutation.isPending}
                    onClick={async () => {
                      const saName =
                        selected.service_account_name ||
                        selected.workload_name ||
                        selected.service_account_id?.split(':').pop() ||
                        '';
                      const ns =
                        selected.service_account_namespace ||
                        selected.workload_namespace ||
                        'argus-rbac-test';
                      const yamlText = selected.proposed_policy_yaml || '';
                      if (!saName || !yamlText) return;
                      await validateRBACMutation.mutateAsync({
                        payload: {
                          recommendation_id: selected.recommendation_id,
                          cluster_id: selected.cluster_id,
                          namespace: ns,
                          service_account_name: saName,
                          proposed_policy_yaml: yamlText,
                        },
                      });
                      navigate('/governance');
                    }}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    Validate in Governance
                  </Button>
                )}
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  aria-label="Review decision"
                  value={reviewStatus}
                  onChange={(e) => setReviewStatus(e.target.value as ReviewStatus)}
                  className="h-8 flex-1 rounded border border-border bg-surface px-2 text-xs text-fg"
                >
                  {REVIEW_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
                <Button variant="primary" disabled={reviewMutation.isPending} onClick={handleSaveReview}>
                  Save Review
                </Button>
              </div>
              <textarea
                rows={2}
                value={reviewNote}
                onChange={(e) => setReviewNote(e.target.value)}
                placeholder="Optional review rationale or follow-up notes…"
                className="w-full rounded border border-border bg-surface p-2 text-xs text-fg placeholder:text-fg-muted"
              />
            </div>
          </div>
        </aside>
      )}
    </div>
  );
};
