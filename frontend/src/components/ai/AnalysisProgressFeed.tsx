import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, ExternalLink, Loader2, Wrench, XCircle } from 'lucide-react';
import type { AnalysisRunRecord } from '../../types/ai';
import { Badge, Button } from '../ui/Primitives';

interface AnalysisProgressFeedProps {
  run: AnalysisRunRecord;
  onInspectRecommendation?: (recommendationId: string) => void;
  inspectLabel?: string;
}

type TaskStatus = 'completed' | 'running' | 'failed' | 'abstained';

interface FeedTask {
  id: string;
  label: string;
  status: TaskStatus;
  detail?: string;
}

const RBAC_WORKFLOWS = new Set(['role_creation', 'role_refinement', 'rbac_drift_investigation']);

function isRbacRun(run: AnalysisRunRecord): boolean {
  return run.security_domain === 'rbac' || RBAC_WORKFLOWS.has(run.workflow);
}

function getStageTitle(stage: string, rbac: boolean): string {
  switch (stage) {
    case 'queued':
      return 'Queued analysis task';
    case 'starting':
      return 'Initializing workflow';
    case 'validating_request':
      return 'Validating request & provider readiness';
    case 'retrieving_context':
      return rbac
        ? 'Retrieving ServiceAccount RBAC inventory, AAL & audit health'
        : 'Retrieving workload configuration, ANL & collection health';
    case 'analyzing_context':
      return rbac
        ? 'Analyzing RBAC permissions & Aggregated Audit Logs'
        : 'Analyzing workload context & Aggregated Network Logs';
    case 'investigating_tools':
      return rbac
        ? 'Investigating RBAC evidence via read-only Argus tools'
        : 'Investigating cluster evidence via read-only Argus tools';
    case 'generating_recommendation':
      return rbac
        ? 'Synthesizing evidence & generating RBAC recommendation'
        : 'Synthesizing evidence & generating policy recommendation';
    case 'validating_recommendation':
      return rbac
        ? 'Compiling RBAC manifests & validating evidence references'
        : 'Compiling policy manifest & validating evidence references';
    case 'completed':
      return 'Recommendation ready for review';
    case 'insufficient_evidence':
      return 'Abstained — insufficient evidence';
    case 'failed':
      return 'Analysis failed';
    case 'interrupted':
      return 'Interrupted by service restart';
    case 'cancelled':
      return 'Analysis cancelled';
    default:
      return stage.replace(/_/g, ' ');
  }
}

const CANONICAL_ORDER = [
  'validating_request',
  'retrieving_context',
  'analyzing_context',
  'investigating_tools',
  'generating_recommendation',
  'validating_recommendation',
] as const;

export const AnalysisProgressFeed: React.FC<AnalysisProgressFeedProps> = ({
  run,
  onInspectRecommendation,
  inspectLabel = 'Inspect Recommendation',
}) => {
  const rbac = isRbacRun(run);
  const seenDetailsRef = useRef<Record<string, Record<string, string>>>({});
  const seenStagesRef = useRef<Record<string, Set<string>>>({});
  const [, setTick] = useState(0);

  useEffect(() => {
    const id = run.analysis_id;
    if (!seenDetailsRef.current[id]) seenDetailsRef.current[id] = {};
    if (!seenStagesRef.current[id]) seenStagesRef.current[id] = new Set();

    const stagesSet = seenStagesRef.current[id]!;
    const detailsMap = seenDetailsRef.current[id]!;
    let changed = false;

    if (run.progress_stage && !stagesSet.has(run.progress_stage)) {
      stagesSet.add(run.progress_stage);
      changed = true;
    }
    if (run.progress_stage && run.progress_detail && detailsMap[run.progress_stage] !== run.progress_detail) {
      detailsMap[run.progress_stage] = run.progress_detail;
      changed = true;
    }
    if (changed) setTick((t) => t + 1);
  }, [run.analysis_id, run.progress_stage, run.progress_detail]);

  const seenStages = seenStagesRef.current[run.analysis_id] ?? new Set<string>();
  const seenDetails = seenDetailsRef.current[run.analysis_id] ?? {};

  const isTerminalSuccess = run.status === 'completed';
  const isAbstained = run.status === 'insufficient_evidence';
  const isError = run.status === 'failed' || run.status === 'interrupted';
  const isActive = run.status === 'queued' || run.status === 'running';

  const hasToolInvestigation =
    run.progress_stage === 'investigating_tools' ||
    seenStages.has('investigating_tools') ||
    run.tool_call_count > 0 ||
    (run.tool_calls?.length ?? 0) > 0;

  const hasSynthesisStage =
    run.progress_stage === 'generating_recommendation' ||
    seenStages.has('generating_recommendation') ||
    hasToolInvestigation;

  const pipelineStages = CANONICAL_ORDER.filter((st) => {
    if (st === 'investigating_tools') return hasToolInvestigation;
    if (st === 'generating_recommendation') return hasSynthesisStage;
    return true;
  });

  const tasks: FeedTask[] = [];
  const currentStage = run.progress_stage;

  if (currentStage === 'queued' || currentStage === 'starting') {
    tasks.push({
      id: currentStage,
      label: getStageTitle(currentStage, rbac),
      status: isError ? 'failed' : 'running',
      detail: run.progress_detail || undefined,
    });
  } else if (isTerminalSuccess || isAbstained) {
    for (const st of pipelineStages) {
      tasks.push({
        id: st,
        label: getStageTitle(st, rbac),
        status: 'completed',
        detail: seenDetails[st],
      });
    }
    tasks.push({
      id: run.status,
      label: getStageTitle(run.status, rbac),
      status: isAbstained ? 'abstained' : 'completed',
      detail: run.progress_detail || undefined,
    });
  } else {
    const activeIdx = pipelineStages.indexOf(currentStage as (typeof CANONICAL_ORDER)[number]);

    if (activeIdx >= 0) {
      for (let i = 0; i < activeIdx; i++) {
        const st = pipelineStages[i]!;
        tasks.push({
          id: st,
          label: getStageTitle(st, rbac),
          status: 'completed',
          detail: seenDetails[st],
        });
      }
      tasks.push({
        id: currentStage,
        label: getStageTitle(currentStage, rbac),
        status: isError ? 'failed' : 'running',
        detail: run.progress_detail || undefined,
      });
    } else {
      // Failed / interrupted / unknown stage — show stages previously completed, then terminal failure row
      for (const st of pipelineStages) {
        if (seenStages.has(st)) {
          tasks.push({
            id: st,
            label: getStageTitle(st, rbac),
            status: 'completed',
            detail: seenDetails[st],
          });
        }
      }
      tasks.push({
        id: currentStage || run.status,
        label: getStageTitle(currentStage || run.status, rbac),
        status: isError ? 'failed' : isActive ? 'running' : 'completed',
        detail: run.error_message || run.progress_detail || undefined,
      });
    }
  }

  const targetLabel = rbac
    ? `${run.service_account_namespace || run.workload_namespace}/${run.service_account_name || run.workload_name || run.service_account_id || run.workload_id}`
    : `${run.workload_namespace}/${run.workload_name || run.workload_id}`;

  return (
    <div className="rounded-md border border-accent/40 bg-accent/5 p-3 space-y-2.5 text-xs">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-fg min-w-0">
          {isActive && <Loader2 className="h-3.5 w-3.5 animate-spin text-accent shrink-0" />}
          {isTerminalSuccess && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />}
          {isAbstained && <AlertTriangle className="h-3.5 w-3.5 text-amber-500 shrink-0" />}
          {isError && <XCircle className="h-3.5 w-3.5 text-rose-500 shrink-0" />}
          <span className="font-mono truncate">{run.analysis_id}</span>
          <span className="text-fg-muted font-normal truncate">({targetLabel})</span>
        </div>
        <Badge
          tone={
            isTerminalSuccess
              ? 'emerald'
              : isError
                ? 'rose'
                : 'amber'
          }
        >
          {run.status === 'completed' ? 'completed' : run.status}
        </Badge>
      </div>

      {/* Vertical Top-to-Bottom Task Message Feed */}
      <div className="space-y-1.5" role="log" aria-label="Analysis task progress">
        {tasks.map((task) => {
          const isTaskRunning = task.status === 'running';
          const isTaskDone = task.status === 'completed';
          const isTaskFailed = task.status === 'failed';
          const isTaskAbstained = task.status === 'abstained';
          const showToolsUnderRow =
            task.id === 'investigating_tools' &&
            ((run.tool_calls?.length ?? 0) > 0 || run.tool_call_count > 0);

          return (
            <div
              key={task.id}
              className={`rounded-md border px-2.5 py-2 transition-colors ${
                isTaskRunning
                  ? 'border-accent/50 bg-surface shadow-sm'
                  : isTaskFailed
                    ? 'border-rose-500/40 bg-rose-500/5'
                    : isTaskAbstained
                      ? 'border-amber-500/40 bg-amber-500/5'
                      : 'border-border/70 bg-surface/60'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-start gap-2 min-w-0">
                  {isTaskDone && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 mt-0.5 shrink-0" />}
                  {isTaskRunning && <Loader2 className="h-3.5 w-3.5 animate-spin text-accent mt-0.5 shrink-0" />}
                  {isTaskFailed && <XCircle className="h-3.5 w-3.5 text-rose-500 mt-0.5 shrink-0" />}
                  {isTaskAbstained && <AlertTriangle className="h-3.5 w-3.5 text-amber-500 mt-0.5 shrink-0" />}

                  <div className="min-w-0 space-y-0.5">
                    <div
                      className={`text-[11px] leading-snug ${
                        isTaskRunning ? 'font-semibold text-fg' : 'font-medium text-fg'
                      }`}
                    >
                      {task.label}
                    </div>
                    {task.detail && (
                      <div
                        className={`text-[10.5px] leading-snug break-words ${
                          isTaskFailed ? 'text-rose-500' : 'text-fg-muted'
                        }`}
                      >
                        {task.detail}
                      </div>
                    )}
                  </div>
                </div>

                <span
                  className={`shrink-0 text-[10px] font-medium px-1.5 py-0.5 rounded ${
                    isTaskDone
                      ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                      : isTaskRunning
                        ? 'bg-accent/15 text-accent'
                        : isTaskFailed
                          ? 'bg-rose-500/10 text-rose-600 dark:text-rose-400'
                          : 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {isTaskDone
                    ? 'Completed'
                    : isTaskRunning
                      ? 'Running…'
                      : isTaskFailed
                        ? 'Failed'
                        : 'Abstained'}
                </span>
              </div>

              {showToolsUnderRow && (
                <div className="mt-1.5 ml-5 pl-2 border-l border-border/80 space-y-1">
                  {run.tool_calls && run.tool_calls.length > 0 ? (
                    run.tool_calls.map((tc) => (
                      <div
                        key={tc.sequence_no}
                        className="flex items-center justify-between gap-2 text-[10px] text-fg-muted"
                      >
                        <span className="flex items-center gap-1 min-w-0">
                          <Wrench className="h-2.5 w-2.5 shrink-0 text-fg-subtle" />
                          <span className="font-mono text-fg truncate">{tc.tool_name}</span>
                          {tc.result_summary && (
                            <span className="truncate">— {tc.result_summary}</span>
                          )}
                        </span>
                        <span className="font-mono shrink-0 text-fg-subtle">{tc.duration_ms}ms</span>
                      </div>
                    ))
                  ) : (
                    <div className="text-[10px] text-fg-muted">
                      {run.tool_call_count} read-only tool call{run.tool_call_count === 1 ? '' : 's'} executed
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Standalone error message if not already rendered inside the failed task */}
      {run.error_message && !tasks.some((t) => t.detail === run.error_message) && (
        <div className="text-[11px] text-rose-500 break-words">{run.error_message}</div>
      )}

      {run.recommendation_id && onInspectRecommendation && (
        <Button
          variant="primary"
          onClick={() => onInspectRecommendation(run.recommendation_id!)}
        >
          <ExternalLink className="h-3.5 w-3.5" />
          {inspectLabel}
        </Button>
      )}
    </div>
  );
};
