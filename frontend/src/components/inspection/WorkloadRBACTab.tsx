import React from 'react';
import { useNavigate } from 'react-router-dom';
import { KeyRound, Sparkles } from 'lucide-react';
import { useWorkloadRBAC } from '../../hooks/useApi';
import type { TimeRangeSelection } from '../../types/api';
import { Badge, Button, EmptyState, ErrorState, LoadingState } from '../ui/Primitives';

interface WorkloadRBACTabProps {
  workloadId: string;
  timeRange: TimeRangeSelection;
}

export const WorkloadRBACTab: React.FC<WorkloadRBACTabProps> = ({ workloadId, timeRange }) => {
  const navigate = useNavigate();
  const rbacQuery = useWorkloadRBAC(workloadId, timeRange, true);

  if (rbacQuery.isLoading) return <LoadingState label="Loading workload RBAC context…" />;
  if (rbacQuery.isError) {
    return (
      <ErrorState
        title="RBAC data unavailable"
        message={(rbacQuery.error as Error).message}
        onRetry={() => void rbacQuery.refetch()}
      />
    );
  }

  const ctx = rbacQuery.data?.security_context;
  if (!ctx) {
    return <EmptyState title="No ServiceAccount resolved" description="No RBAC identity linked to this workload yet." />;
  }

  const id = ctx.identity;
  const cmp = ctx.permission_comparison;
  const aal = ctx.aggregated_audit_logs;

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-2 rounded border border-border bg-surface p-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <KeyRound className="h-3.5 w-3.5 text-accent" />
            <span className="font-mono text-xs font-semibold text-fg">
              {id.namespace}/{id.name}
            </span>
            {id.shared_workload_ambiguity && <Badge tone="amber">Shared SA</Badge>}
          </div>
          <div className="font-mono text-[11px] text-fg-muted break-all">{id.principal_name}</div>
          {id.associated_workloads.length > 1 && (
            <div className="flex flex-wrap gap-1 pt-0.5">
              {id.associated_workloads.map((w) => (
                <Badge key={w.workload_id} tone="neutral">
                  {w.kind}/{w.name}
                </Badge>
              ))}
            </div>
          )}
        </div>
        <Button
          variant="primary"
          onClick={() => navigate(`/recommendations?domain=rbac&sa=${encodeURIComponent(id.id)}`)}
        >
          <Sparkles className="h-3.5 w-3.5" />
          Refine RBAC
        </Button>
      </div>

      {/* 3-Way Permission Comparison */}
      <div className="grid grid-cols-3 gap-2 text-center">
        <div className="rounded border border-border bg-surface p-2">
          <div className="text-[10px] text-fg-muted">Granted &amp; Used</div>
          <div className="font-mono text-base font-bold text-emerald-500">{cmp.granted_and_observed.length}</div>
        </div>
        <div className="rounded border border-border bg-surface p-2">
          <div className="text-[10px] text-fg-muted">Granted Unused</div>
          <div className="font-mono text-base font-bold text-amber-500">{cmp.granted_not_observed.length}</div>
        </div>
        <div className="rounded border border-border bg-surface p-2">
          <div className="text-[10px] text-fg-muted">Denied Ops</div>
          <div className="font-mono text-base font-bold text-rose-500">{cmp.observed_denied.length}</div>
        </div>
      </div>

      {/* Bound Roles & Bindings */}
      <div className="space-y-1.5">
        <div className="text-xs font-semibold text-fg">
          Bound Roles ({ctx.permission_inventory.roles.length})
        </div>
        {ctx.permission_inventory.roles.length === 0 ? (
          <div className="rounded border border-border bg-surface p-2.5 text-xs text-fg-muted">
            No Roles or ClusterRoles bound to this ServiceAccount.
          </div>
        ) : (
          <div className="space-y-1">
            {ctx.permission_inventory.roles.map((r) => (
              <div
                key={r.id}
                className="flex items-center justify-between rounded border border-border bg-surface px-2.5 py-1.5 text-xs"
              >
                <span className="font-mono text-fg">
                  {r.kind}/{r.name}
                </span>
                <div className="flex items-center gap-1">
                  {(r.bound_subjects_count ?? 0) > 1 && <Badge tone="amber">Shared</Badge>}
                  <Badge tone="neutral">{r.rules.length} rules</Badge>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Observed API Activity (AAL) */}
      <div className="rounded border border-border bg-surface p-3 space-y-2">
        <div className="flex items-center justify-between text-xs font-semibold text-fg">
          <span>Observed API Operations (AAL)</span>
          <span className="font-mono text-[11px] text-emerald-500">
            {aal.reduction_stats.byte_reduction_pct.toFixed(1)}% compressed
          </span>
        </div>
        {aal.authorized_operations.length === 0 && aal.denied_operations.length === 0 ? (
          <div className="text-xs text-fg-muted">No Kubernetes API calls observed in this window.</div>
        ) : (
          <div className="space-y-1">
            {aal.authorized_operations.map((op, idx) => (
              <div key={`a-${idx}`} className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-fg">
                  {op.verb} {op.api_group || 'core'}/{op.resource}
                  {op.subresource ? `/${op.subresource}` : ''}
                </span>
                <Badge tone="emerald">{op.authorized_count} allowed</Badge>
              </div>
            ))}
            {aal.denied_operations.map((op, idx) => (
              <div key={`d-${idx}`} className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-fg">
                  {op.verb} {op.api_group || 'core'}/{op.resource}
                  {op.subresource ? `/${op.subresource}` : ''}
                </span>
                <Badge tone="rose">{op.denied_count} denied</Badge>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
