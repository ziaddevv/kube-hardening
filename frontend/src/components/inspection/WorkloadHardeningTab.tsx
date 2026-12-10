import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert, Sparkles } from 'lucide-react';
import { useAIStatus, useAnalyses, useAnalysisDetail, useCreateAnalysis } from '../../hooks/useAiApi';
import { useWorkloadPolicies } from '../../hooks/useApi';
import type { WorkflowType } from '../../types/ai';
import type { TimeRangeSelection } from '../../types/api';
import { formatNumber, formatTimestamp } from '../../utils/format';
import { Badge, Button, NoticeBanner } from '../ui/Primitives';
import { ApiKeyBanner } from '../ai/ApiKeyBanner';
import { AnalysisProgressFeed } from '../ai/AnalysisProgressFeed';

interface WorkloadHardeningTabProps {
  clusterId: string;
  workloadId: string;
  workloadName: string;
  workloadNamespace: string;
  timeRange: TimeRangeSelection;
}

export const WorkloadHardeningTab: React.FC<WorkloadHardeningTabProps> = ({
  clusterId,
  workloadId,
  workloadNamespace,
  timeRange,
}) => {
  const navigate = useNavigate();
  const statusQuery = useAIStatus(true);
  const policiesQuery = useWorkloadPolicies(workloadId, true);
  const analysesQuery = useAnalyses({ clusterId, workloadId, limit: 10 }, true);
  const createMutation = useCreateAnalysis();

  const [selectedWindow, setSelectedWindow] = useState<string>(timeRange.window || '15m');
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>('');
  const [activeAnalysisId, setActiveAnalysisId] = useState<string | null>(null);

  const activeQuery = useAnalysisDetail(activeAnalysisId);

  const aiStatus = statusQuery.data;
  const candidatePolicies = policiesQuery.data?.candidate_policies ?? [];
  const runs = analysesQuery.data?.analyses ?? [];

  const triggerWorkflow = (workflow: WorkflowType) => {
    const polId =
      workflow === 'policy_refinement'
        ? selectedPolicyId || (candidatePolicies[0]?.uid ? `${clusterId}:${candidatePolicies[0].uid}` : null)
        : null;

    createMutation.mutate(
      {
        workflow,
        cluster_id: clusterId,
        workload_id: workloadId,
        observation_window: { preset: selectedWindow as TimeRangeSelection['preset'], window: selectedWindow },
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

  return (
    <div className="space-y-4">
      {/* Provider Status & Runtime UI API Key Connection */}
      {statusQuery.isError ? (
        <NoticeBanner tone="error" title="Hardening Engine Service Unreachable">
          Start the Phase 6 hardening-engine service (`make ai-run` or `make ai-deploy`) to enable AI workflows.
        </NoticeBanner>
      ) : (
        <ApiKeyBanner aiStatus={aiStatus} compact />
      )}

      {/* Trigger Form */}
      <div className="rounded-md border border-border p-3 space-y-3 text-xs">
        <div className="grid grid-cols-2 gap-2">
          <label className="block space-y-1">
            <span className="text-[11px] text-fg-muted">Observation Window</span>
            <select
              aria-label="AI analysis observation window"
              value={selectedWindow}
              onChange={(e) => setSelectedWindow(e.target.value)}
              className="h-8 w-full rounded border border-border bg-surface px-2 text-xs text-fg"
            >
              <option value="5m">Last 5 minutes</option>
              <option value="15m">Last 15 minutes</option>
              <option value="1h">Last 1 hour</option>
              <option value="6h">Last 6 hours</option>
              <option value="24h">Last 24 hours</option>
            </select>
          </label>

          <label className="block space-y-1">
            <span className="text-[11px] text-fg-muted">Target Policy (for Refinement)</span>
            <select
              aria-label="Target policy for refinement"
              value={selectedPolicyId}
              onChange={(e) => setSelectedPolicyId(e.target.value)}
              className="h-8 w-full rounded border border-border bg-surface px-2 text-xs text-fg"
            >
              <option value="">
                {candidatePolicies.length > 0 ? `Auto (${candidatePolicies[0]!.name})` : 'No candidate policy'}
              </option>
              {candidatePolicies.map((p) => (
                <option key={p.uid} value={`${clusterId}:${p.uid}`}>
                  {p.name} ({p.kind})
                </option>
              ))}
            </select>
          </label>
        </div>

        {createMutation.isError && (
          <NoticeBanner tone="error">{(createMutation.error as Error).message}</NoticeBanner>
        )}

        <div className="flex flex-wrap gap-2">
          <Button
            variant="primary"
            disabled={!aiStatus?.provider_configured || createMutation.isPending}
            onClick={() => triggerWorkflow('policy_creation')}
          >
            <Sparkles className="h-3.5 w-3.5" />
            Generate Network Policy
          </Button>
          <Button
            variant="secondary"
            disabled={!aiStatus?.provider_configured || createMutation.isPending}
            onClick={() => triggerWorkflow('policy_refinement')}
          >
            Analyze Existing Policies
          </Button>
          <Button
            variant="secondary"
            onClick={() => navigate(`/drift?namespace=${encodeURIComponent(workloadNamespace)}`)}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            Investigate Communication Drift
          </Button>
        </div>
      </div>

      {/* Live Analysis Execution Progress (Vertical Top-to-Bottom Task Feed) */}
      {activeQuery.data?.analysis && (
        <AnalysisProgressFeed
          run={activeQuery.data.analysis}
          onInspectRecommendation={(recId) =>
            navigate(`/recommendations?selected=${encodeURIComponent(recId)}`)
          }
        />
      )}

      {/* Recent Analyses for This Workload */}
      <div className="space-y-1.5">
        <div className="text-xs font-semibold text-fg">Recent Analysis Runs ({runs.length})</div>
        {runs.length === 0 ? (
          <div className="text-xs text-fg-muted">No AI analyses recorded for this workload yet.</div>
        ) : (
          <div className="divide-y divide-border rounded-md border border-border">
            {runs.map((r) => (
              <div key={r.analysis_id} className="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-[11px] font-medium text-fg">{r.workflow}</span>
                    <Badge
                      tone={
                        r.status === 'completed'
                          ? 'emerald'
                          : r.status === 'failed' || r.status === 'interrupted'
                            ? 'rose'
                            : 'amber'
                      }
                    >
                      {r.status}
                    </Badge>
                  </div>
                  <div className="font-mono text-[10px] text-fg-muted">
                    {formatTimestamp(r.created_at)} · {formatNumber(r.total_tokens)} tok · ${r.estimated_cost_usd.toFixed(4)} · {r.tool_call_count} tools
                  </div>
                </div>
                {r.recommendation_id && (
                  <Button
                    variant="ghost"
                    onClick={() =>
                      navigate(`/recommendations?selected=${encodeURIComponent(r.recommendation_id!)}`)
                    }
                  >
                    View
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
