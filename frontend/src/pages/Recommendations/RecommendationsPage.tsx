import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { CheckCircle2, Download, Play, RefreshCw, ShieldAlert, Sparkles, X, XCircle } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import {
  useAIStatus,
  useAnalysisDetail,
  useCreateAnalysis,
  useRecommendations,
  useUpdateRecommendationReview,
} from '../../hooks/useAiApi';
import { useNamespaces, useWorkloadPolicies, useWorkloads } from '../../hooks/useApi';
import type { RecommendationRecord, ReviewStatus, WorkflowType } from '../../types/ai';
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

  // Inline launcher state so users can start a recommendation directly from this page
  const [launchNamespace, setLaunchNamespace] = useState<string>(globalNamespace || 'boutique');
  const [launchWorkloadId, setLaunchWorkloadId] = useState<string>('');
  const [launchWorkflow, setLaunchWorkflow] = useState<WorkflowType>('policy_creation');
  const [launchWindow, setLaunchWindow] = useState<string>('15m');
  const [launchPolicyId, setLaunchPolicyId] = useState<string>('');
  const [confirmedCloud, setConfirmedCloud] = useState<boolean>(false);
  const [activeAnalysisId, setActiveAnalysisId] = useState<string | null>(null);

  const aiStatusQuery = useAIStatus(true);
  const namespacesQuery = useNamespaces(clusterId);
  const workloadsQuery = useWorkloads(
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
      workflow: workflowFilter || undefined,
      reviewStatus: reviewFilter || undefined,
      limit: 50,
    },
    autoRefresh,
  );
  const reviewMutation = useUpdateRecommendationReview();

  const items = recsQuery.data?.recommendations ?? [];
  const namespaces = namespacesQuery.data?.namespaces ?? [];
  const workloads = workloadsQuery.data?.workloads ?? [];
  const candidatePolicies = candidatePoliciesQuery.data?.candidate_policies ?? [];
  const aiStatus = aiStatusQuery.data;
  const activeRun = activeRunQuery.data?.analysis;
  const selectedParam = searchParams.get('selected');

  // Auto-select first workload when namespace changes or loads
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

  // Refresh recommendations immediately once the active run completes
  useEffect(() => {
    if (activeRun && (activeRun.status === 'completed' || activeRun.status === 'insufficient_evidence')) {
      void recsQuery.refetch();
    }
  }, [activeRun?.status]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleStartAnalysis = () => {
    if (!launchWorkloadId || !confirmedCloud || !aiStatus?.provider_configured) return;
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
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-fg">AI Security Recommendations</h1>
            <p className="text-xs text-fg-muted">
              Advisory-only least-privilege policy recommendations generated by the Argus LangGraph Hardening Engine.
            </p>
          </div>
          <Badge tone="neutral">{items.length} recommendations</Badge>
        </div>

        <NoticeBanner tone="warning" title="Advisory Only — Recommendations Have NOT Been Enforced">
          Accepting a recommendation records your human review decision in PostgreSQL (<code className="font-mono">argus_ai</code>) only.
          Kubernetes policy enforcement and GitOps synchronization are deferred to Phase 7.
        </NoticeBanner>

        {/* Runtime API Key Setup */}
        <ApiKeyBanner aiStatus={aiStatus} />

        {/* Direct Recommendation Process Launcher */}
        <Card className="p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-fg">
              <Sparkles className="h-4 w-4 text-accent" />
              <span>Start Recommendation Process</span>
            </div>
            <span className="text-[11px] text-fg-muted">
              Select any workload to run a user-confirmed LangGraph hardening analysis
            </span>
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

            <label className="space-y-1">
              <span className="text-[11px] text-fg-muted">Workflow</span>
              <select
                aria-label="Analysis workflow"
                value={launchWorkflow}
                onChange={(e) => setLaunchWorkflow(e.target.value as WorkflowType)}
                className="h-8 w-full rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                <option value="policy_creation">Policy Creation</option>
                <option value="policy_refinement">Policy Refinement</option>
                <option value="drift_investigation">Drift Investigation</option>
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

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="flex items-start gap-2 text-[11px] text-fg cursor-pointer">
              <input
                type="checkbox"
                checked={confirmedCloud}
                onChange={(e) => setConfirmedCloud(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                I confirm submitting <strong>sanitized</strong> workload config &amp; ANL context to{' '}
                <code className="font-mono">{aiStatus?.model || 'gpt-6.2-sol'}</code> (advisory only; never auto-enforced).
              </span>
            </label>

            <Button
              variant="primary"
              disabled={
                !launchWorkloadId ||
                !confirmedCloud ||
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
            aria-label="Filter recommendations by workflow"
            value={workflowFilter}
            onChange={(e) => setWorkflowFilter(e.target.value)}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="">All workflows</option>
            <option value="policy_creation">Policy Creation</option>
            <option value="policy_refinement">Policy Refinement</option>
            <option value="drift_investigation">Drift Investigation</option>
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
          className="flex h-full w-full max-w-[620px] flex-col border-l border-border bg-surface-elevated"
        >
          <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <Sparkles className="h-4 w-4 text-accent" />
                <h2 className="truncate font-mono text-sm font-semibold text-fg">
                  {selected.workload_namespace}/{selected.workload_name || selected.workload_id}
                </h2>
                <Badge tone="violet">{selected.workflow}</Badge>
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-fg-muted">
                {selected.recommendation_id} · {selected.model_provider}/{selected.model_name} · {selected.prompt_version}
              </div>
            </div>
            <Button variant="ghost" onClick={() => setSelected(null)} aria-label="Close recommendation details">
              <X className="h-4 w-4" />
            </Button>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4">
            <NoticeBanner tone="warning">{selected.enforcement_notice}</NoticeBanner>

            <div className="space-y-1">
              <div className="text-xs font-semibold text-fg">Summary</div>
              <p className="text-xs leading-relaxed text-fg">{selected.summary}</p>
            </div>

            {/* Preliminary Validation Result */}
            <div className="rounded-md border border-border p-3 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-fg">Preliminary Deterministic Validation</span>
                <Badge tone={selected.validation_result.valid ? 'emerald' : 'rose'}>
                  {selected.validation_result.valid ? (
                    <span className="flex items-center gap-1"><CheckCircle2 className="h-3 w-3" /> Valid</span>
                  ) : (
                    <span className="flex items-center gap-1"><XCircle className="h-3 w-3" /> Validation Errors</span>
                  )}
                </Badge>
              </div>
              <p className="text-[11px] text-fg-muted">{selected.validation_result.preliminary_notice}</p>
              {selected.validation_result.errors.length > 0 && (
                <ul className="list-disc pl-4 text-rose-500 space-y-0.5">
                  {selected.validation_result.errors.map((e, i) => <li key={i}>{e}</li>)}
                </ul>
              )}
              {selected.validation_result.warnings.length > 0 && (
                <ul className="list-disc pl-4 text-amber-500 space-y-0.5">
                  {selected.validation_result.warnings.map((w, i) => <li key={i}>{w}</li>)}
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
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-fg">{f.title}</span>
                        <Badge tone={f.severity === 'high' ? 'rose' : f.severity === 'medium' ? 'amber' : 'sky'}>
                          {f.severity} · {f.category}
                        </Badge>
                      </div>
                      <p className="text-[11px] text-fg-muted">{f.description}</p>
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
                <div className="divide-y divide-border rounded border border-border text-[11px]">
                  {selected.evidence_references.map((ref, idx) => (
                    <div key={idx} className="flex items-start justify-between gap-2 px-2.5 py-1.5">
                      <span className="font-mono text-accent">{ref.ref_id}</span>
                      <span className="text-right text-fg-muted">{ref.summary}</span>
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
                      <ShieldAlert className="h-3.5 w-3.5 text-amber-500" /> Potential Application Impact
                    </div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] text-fg-muted space-y-0.5">
                      {selected.potential_impact.map((x, i) => <li key={i}>{x}</li>)}
                    </ul>
                  </div>
                )}
                {selected.uncertainties.length > 0 && (
                  <div>
                    <div className="font-semibold text-fg">Uncertainties</div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] text-fg-muted space-y-0.5">
                      {selected.uncertainties.map((x, i) => <li key={i}>{x}</li>)}
                    </ul>
                  </div>
                )}
                {selected.additional_information_required.length > 0 && (
                  <div>
                    <div className="font-semibold text-fg">Additional Information Required</div>
                    <ul className="mt-1 list-disc pl-4 text-[11px] text-fg-muted space-y-0.5">
                      {selected.additional_information_required.map((x, i) => <li key={i}>{x}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {/* Human Review Controls */}
            <div className="rounded-md border border-border bg-surface-subtle/40 p-3 space-y-2.5 text-xs">
              <div className="font-semibold text-fg">Human Review Decision (Does Not Enforce)</div>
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
