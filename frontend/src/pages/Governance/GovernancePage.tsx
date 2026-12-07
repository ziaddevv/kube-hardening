import React, { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  GitCommit,
  History,
  KeyRound,
  Lock,
  RotateCcw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  useDecideApproval,
  useEnforceRBAC,
  useGovApprovals,
  useGovAudit,
  useGovEnforcements,
  useGovRollbacks,
  useGovStatus,
  useGovValidations,
  useRollbackRBAC,
} from '../../hooks/useGovApi';
import { Badge, Button, Card, type BadgeTone } from '../../components/ui/Primitives';
import type {
  EffectivePermissionEntry,
  PermissionQuery,
  SARBatchReport,
  ValidationRecord,
} from '../../types/gov';
import { formatRelativeTime } from '../../utils/format';

type GovTab = 'validations' | 'approvals' | 'enforcements' | 'audit';

function formatTuple(q: PermissionQuery): string {
  if (q.non_resource_url) {
    return `${q.verb} ${q.non_resource_url}`;
  }
  const grp = q.api_group || 'core';
  const res = q.subresource ? `${q.resource}/${q.subresource}` : q.resource;
  const rn = q.resource_name ? ` [${q.resource_name}]` : '';
  return `${q.verb} ${grp}/${res}${rn}`;
}

function tupleKey(q: PermissionQuery): string {
  return `${q.target_namespace}|${q.api_group}|${q.resource}|${q.subresource ?? ''}|${q.verb}|${q.resource_name ?? ''}`;
}

function statusTone(status: string): BadgeTone {
  switch (status) {
    case 'valid':
    case 'approved':
    case 'verified':
    case 'completed':
    case 'passed':
    case 'success':
      return 'emerald';
    case 'valid_with_warnings':
    case 'needs_investigation':
    case 'applying':
    case 'verifying':
    case 'ready':
      return 'amber';
    case 'invalid':
    case 'rejected':
    case 'invalidated':
    case 'failed':
    case 'denied':
    case 'interrupted':
      return 'rose';
    case 'rolled_back':
      return 'sky';
    default:
      return 'neutral';
  }
}

interface ComparisonRow {
  key: string;
  query: PermissionQuery;
  before: boolean;
  after: boolean;
  sarLive: boolean | null;
  sarClass?: string;
  sourcesAfter: string[];
  change: 'unchanged' | 'removed' | 'added';
}

function extractSourceLabels(e: EffectivePermissionEntry): string[] {
  if (e.after_sources && e.after_sources.length > 0) {
    return e.after_sources.map((s) => `${s.binding_name} → ${s.role_name}`);
  }
  return e.granting_sources || [];
}

function buildComparisonRows(v: ValidationRecord): ComparisonRow[] {
  const map = new Map<string, ComparisonRow>();
  const ensure = (e: EffectivePermissionEntry): ComparisonRow => {
    const k = tupleKey(e.query);
    let row = map.get(k);
    if (!row) {
      row = {
        key: k,
        query: e.query,
        before: false,
        after: false,
        sarLive: null,
        sourcesAfter: [],
        change: 'unchanged',
      };
      map.set(k, row);
    }
    return row;
  };
  for (const e of v.permissions_before || []) {
    const r = ensure(e);
    r.before = e.before_allowed ?? e.allowed ?? true;
    if (e.after_allowed !== undefined) r.after = e.after_allowed;
  }
  for (const e of v.permissions_after || []) {
    const r = ensure(e);
    r.after = e.after_allowed ?? e.allowed ?? true;
    if (e.before_allowed !== undefined) r.before = e.before_allowed;
    r.sourcesAfter = extractSourceLabels(e);
  }
  for (const e of v.removed_permissions || []) {
    const r = ensure(e);
    r.before = true;
    r.after = false;
  }
  for (const e of v.newly_granted || []) {
    const r = ensure(e);
    r.after = true;
    if (r.sourcesAfter.length === 0) {
      r.sourcesAfter = extractSourceLabels(e);
    }
  }
  for (const e of v.remaining_excessive_permissions || []) {
    const r = ensure(e);
    r.before = true;
    r.after = true;
    const srcs = extractSourceLabels(e);
    if (srcs.length > 0) r.sourcesAfter = srcs;
  }

  const baseline = v.authorization_baseline as SARBatchReport | undefined;
  if (baseline && Array.isArray(baseline.results)) {
    for (const sr of baseline.results) {
      const k = tupleKey(sr.query);
      let row = map.get(k);
      if (!row) {
        row = {
          key: k,
          query: sr.query,
          before: Boolean(sr.modeled_allowed),
          after: Boolean(sr.modeled_allowed),
          sarLive: sr.allowed,
          sarClass: sr.classification,
          sourcesAfter: [],
          change: 'unchanged',
        };
        map.set(k, row);
      } else {
        row.sarLive = sr.allowed;
        row.sarClass = sr.classification;
      }
    }
  }

  return Array.from(map.values())
    .map((r) => ({
      ...r,
      change:
        r.before && !r.after
          ? ('removed' as const)
          : !r.before && r.after
            ? ('added' as const)
            : ('unchanged' as const),
    }))
    .sort((a, b) => {
      const order = { added: 0, removed: 1, unchanged: 2 };
      if (order[a.change] !== order[b.change]) return order[a.change] - order[b.change];
      return formatTuple(a.query).localeCompare(formatTuple(b.query));
    });
}

export const GovernancePage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialTab = searchParams.get('tab');
  const [tab, setTab] = useState<GovTab>(
    initialTab === 'approvals' || initialTab === 'enforcements' || initialTab === 'audit'
      ? initialTab
      : 'validations',
  );
  const [selectedValId, setSelectedValId] = useState<string | null>(null);
  // Operator token stays in React memory ONLY (never stored in localStorage/sessionStorage)
  const [operatorToken, setOperatorToken] = useState('');
  const [operatorName, setOperatorName] = useState('security-operator');
  const [decisionNote, setDecisionNote] = useState('');
  const [actionBanner, setActionBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(
    null,
  );

  const statusQuery = useGovStatus();
  const validationsQuery = useGovValidations('rbac');
  const approvalsQuery = useGovApprovals('rbac');
  const enforcementsQuery = useGovEnforcements('rbac');
  const rollbacksQuery = useGovRollbacks('rbac');
  const auditQuery = useGovAudit(60);

  const decideMutation = useDecideApproval();
  const enforceMutation = useEnforceRBAC();
  const rollbackMutation = useRollbackRBAC();

  const validations = validationsQuery.data?.validations ?? [];
  const approvals = approvalsQuery.data?.approvals ?? [];
  const enforcements = enforcementsQuery.data?.enforcements ?? [];
  const rollbacks = rollbacksQuery.data?.rollbacks ?? [];
  const auditEvents = auditQuery.data?.events ?? [];

  const selectedValidation = useMemo(() => {
    if (validations.length === 0) return null;
    return validations.find((v) => v.validation_id === selectedValId) ?? validations[0]!;
  }, [validations, selectedValId]);

  const comparisonRows = useMemo(
    () => (selectedValidation ? buildComparisonRows(selectedValidation) : []),
    [selectedValidation],
  );

  const handleDecision = async (decision: 'approved' | 'rejected') => {
    if (!selectedValidation || !operatorToken.trim()) return;
    setActionBanner(null);
    try {
      const res = await decideMutation.mutateAsync({
        payload: {
          validation_id: selectedValidation.validation_id,
          decision,
          decided_by: operatorName.trim() || 'security-operator',
          decision_note: decisionNote.trim() || `${decision} via Argus Governance UI`,
        },
        operatorToken,
      });
      setActionBanner({
        kind: 'ok',
        text: `Recorded ${res.approval.decision} (${res.approval.approval_id})`,
      });
      setDecisionNote('');
    } catch (err) {
      setActionBanner({ kind: 'err', text: (err as Error).message });
    }
  };

  const handleEnforce = async (approvalId: string) => {
    if (!operatorToken.trim()) return;
    setActionBanner(null);
    try {
      const res = await enforceMutation.mutateAsync({
        payload: {
          approval_id: approvalId,
          requested_by: operatorName.trim() || 'security-operator',
          skip_app_wait: false,
        },
        operatorToken,
      });
      setActionBanner({
        kind: 'ok',
        text: `Enforcement ${res.enforcement.enforcement_id}: ${res.enforcement.status} (git ${res.enforcement.git_commit_sha?.slice(0, 8)})`,
      });
      setTab('enforcements');
    } catch (err) {
      setActionBanner({ kind: 'err', text: (err as Error).message });
    }
  };

  const handleRollback = async (enforcementId: string) => {
    if (!operatorToken.trim()) return;
    setActionBanner(null);
    try {
      const res = await rollbackMutation.mutateAsync({
        payload: {
          enforcement_id: enforcementId,
          reason: 'Operator rollback triggered via Argus Governance UI',
          requested_by: operatorName.trim() || 'security-operator',
          skip_app_wait: true,
        },
        operatorToken,
      });
      setActionBanner({
        kind: 'ok',
        text: `Rollback ${res.rollback.rollback_id}: ${res.rollback.status} (revert ${res.rollback.rollback_commit_sha?.slice(0, 8)})`,
      });
    } catch (err) {
      setActionBanner({ kind: 'err', text: (err as Error).message });
    }
  };

  const govStatus = statusQuery.data;
  const hasToken = operatorToken.trim().length > 0;

  const tabs: Array<{ key: GovTab; label: string }> = [
    { key: 'validations', label: `Validations & Diff (${validations.length})` },
    { key: 'approvals', label: `Approvals (${approvals.length})` },
    {
      key: 'enforcements',
      label: `Enforcements & Rollbacks (${enforcements.length}/${rollbacks.length})`,
    },
    { key: 'audit', label: `Audit Trail (${auditEvents.length})` },
  ];

  return (
    <div className="h-full overflow-auto p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-emerald-500" />
          <h1 className="text-lg font-semibold tracking-tight text-fg">RBAC Governance</h1>
          {govStatus && (
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={govStatus.database_connected ? 'emerald' : 'rose'}>
                {govStatus.database_connected ? 'Connected' : 'Offline'}
              </Badge>
              <Badge tone="sky">
                Allowlist: {(govStatus.allowed_namespaces || []).join(', ')}
              </Badge>
              <Badge tone="neutral">Argo CD: {govStatus.argocd_rbac_app}</Badge>
              <Badge tone={govStatus.sar_available ? 'emerald' : 'amber'}>
                SAR {govStatus.sar_available ? 'Ready' : 'Unavailable'}
              </Badge>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 rounded border border-border bg-surface-elevated px-2.5 h-7 text-xs">
            <Lock className="h-3.5 w-3.5 text-fg-muted" />
            <input
              type="password"
              value={operatorToken}
              onChange={(e) => setOperatorToken(e.target.value)}
              placeholder="Operator token (in-memory)"
              aria-label="Operator token"
              className="w-44 bg-transparent text-xs text-fg placeholder:text-fg-muted focus:outline-none"
            />
          </div>
          <input
            type="text"
            value={operatorName}
            onChange={(e) => setOperatorName(e.target.value)}
            placeholder="Operator ID"
            aria-label="Operator ID"
            className="w-36 h-7 rounded border border-border bg-surface-elevated px-2.5 text-xs text-fg"
          />
        </div>
      </div>

      {actionBanner && (
        <div
          className={`flex items-center justify-between rounded border px-3 py-2 text-xs ${
            actionBanner.kind === 'ok'
              ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
              : 'border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300'
          }`}
        >
          <span>{actionBanner.text}</span>
          <button
            type="button"
            onClick={() => setActionBanner(null)}
            className="ml-3 text-[11px] underline"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1 border-b border-border pb-2">
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => setTab(t.key)}
            className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
              tab === t.key
                ? 'bg-accent/15 text-accent border border-accent/30'
                : 'text-fg-muted hover:text-fg hover:bg-surface-subtle border border-transparent'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'validations' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <Card className="lg:col-span-4 overflow-hidden">
            <div className="border-b border-border px-3 py-2 text-[11px] font-semibold uppercase tracking-wide text-fg-muted">
              RBAC Validations
            </div>
            <div className="max-h-[640px] divide-y divide-border overflow-y-auto">
              {validations.length === 0 ? (
                <div className="p-4 text-xs text-fg-muted">No RBAC validations recorded yet.</div>
              ) : (
                validations.map((v) => {
                  const active = selectedValidation?.validation_id === v.validation_id;
                  return (
                    <button
                      key={v.validation_id}
                      type="button"
                      onClick={() => setSelectedValId(v.validation_id)}
                      className={`w-full px-3 py-2.5 text-left transition ${
                        active ? 'bg-accent/10' : 'hover:bg-surface-subtle'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-xs font-semibold text-fg">
                          {v.target_namespace}/{v.target_name}
                        </span>
                        <Badge tone={statusTone(v.validation_status)}>{v.validation_status}</Badge>
                      </div>
                      <div className="mt-1 flex items-center justify-between text-[11px] text-fg-muted">
                        <span className="truncate font-mono">{v.validation_id}</span>
                        <span>{formatRelativeTime(v.validated_at)}</span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-2 text-[10px]">
                        <span className="text-emerald-600 dark:text-emerald-400">
                          -{v.removed_permissions?.length ?? 0} removed
                        </span>
                        {(v.remaining_excessive_permissions?.length ?? 0) > 0 && (
                          <span className="text-amber-600 dark:text-amber-400">
                            {v.remaining_excessive_permissions.length} overlapping
                          </span>
                        )}
                        {(v.blocking_errors?.length ?? 0) > 0 && (
                          <span className="text-rose-600 dark:text-rose-400">
                            {v.blocking_errors.length} blocking
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </Card>

          <div className="lg:col-span-8 space-y-4">
            {!selectedValidation ? (
              <Card className="p-6 text-xs text-fg-muted">
                Select a validation record to inspect its effective permission diff and approval
                status.
              </Card>
            ) : (
              <>
                <Card className="p-4 space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <KeyRound className="h-4 w-4 text-accent" />
                        <h2 className="text-sm font-semibold text-fg break-all">
                          {selectedValidation.principal_id}
                        </h2>
                        <Badge tone={statusTone(selectedValidation.validation_status)}>
                          {selectedValidation.validation_status}
                        </Badge>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-3 font-mono text-[11px] text-fg-muted">
                        <span>rec: {selectedValidation.recommendation_id || 'manual'}</span>
                        <span>bundle: {selectedValidation.manifest_bundle_hash.slice(0, 19)}</span>
                        <span>snap: {selectedValidation.configuration_snapshot_id}</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="text"
                        value={decisionNote}
                        onChange={(e) => setDecisionNote(e.target.value)}
                        placeholder="Decision note..."
                        className="w-40 h-7 rounded border border-border bg-surface px-2 text-xs text-fg"
                      />
                      <Button
                        size="sm"
                        variant="primary"
                        disabled={
                          !hasToken ||
                          selectedValidation.validation_status === 'invalid' ||
                          decideMutation.isPending
                        }
                        onClick={() => void handleDecision('approved')}
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Approve
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!hasToken || decideMutation.isPending}
                        onClick={() => void handleDecision('rejected')}
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        Reject
                      </Button>
                    </div>
                  </div>

                  {selectedValidation.blocking_errors?.length > 0 && (
                    <div className="rounded border border-rose-500/35 bg-rose-500/10 p-2.5 text-xs text-rose-800 dark:text-rose-200">
                      <div className="font-semibold mb-1">Blocking Validation Errors</div>
                      <ul className="list-disc pl-4 space-y-0.5">
                        {selectedValidation.blocking_errors.map((e, i) => (
                          <li key={i}>{e}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {selectedValidation.warnings?.length > 0 && (
                    <div className="rounded border border-amber-500/35 bg-amber-500/10 p-2.5 text-xs text-amber-800 dark:text-amber-200">
                      <div className="font-semibold mb-1 flex items-center gap-1.5">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        Warnings ({selectedValidation.warnings.length})
                      </div>
                      <ul className="list-disc pl-4 space-y-0.5 max-h-28 overflow-y-auto">
                        {selectedValidation.warnings.slice(0, 6).map((w, i) => (
                          <li key={i}>{w}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {selectedValidation.affected_subjects?.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <span className="text-fg-muted">Affected Identities:</span>
                      {selectedValidation.affected_subjects.map((s, idx) => {
                        const subjNs = s.subject?.namespace ?? s.namespace ?? '';
                        const subjName = s.subject?.name ?? s.name ?? 'unknown';
                        const isSibling = s.target_principal === false || Boolean(s.impact);
                        return (
                          <Badge key={idx} tone={isSibling ? 'rose' : 'sky'}>
                            {subjNs ? `${subjNs}/${subjName}` : subjName}
                            {isSibling ? ' (sibling)' : ''}
                          </Badge>
                        );
                      })}
                    </div>
                  )}
                </Card>

                <Card className="overflow-hidden">
                  <div className="flex items-center justify-between border-b border-border px-3 py-2">
                    <span className="text-xs font-semibold text-fg">
                      Effective Permission Comparison ({comparisonRows.length})
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Badge tone="neutral">Modeled RBAC</Badge>
                      <Badge tone="emerald">Live SAR Verified</Badge>
                    </div>
                  </div>
                  <div className="overflow-x-auto max-h-80 overflow-y-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-surface-subtle text-[11px] uppercase text-fg-muted">
                        <tr>
                          <th className="px-3 py-2">Permission Tuple</th>
                          <th className="px-3 py-2">Before (Modeled)</th>
                          <th className="px-3 py-2">Proposed (Modeled)</th>
                          <th className="px-3 py-2">Verified (Live SAR)</th>
                          <th className="px-3 py-2">Granting Sources (After)</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {comparisonRows.map((r) => (
                          <tr
                            key={r.key}
                            className={
                              r.change === 'removed'
                                ? 'bg-emerald-500/5'
                                : r.change === 'added'
                                  ? 'bg-amber-500/5'
                                  : ''
                            }
                          >
                            <td className="px-3 py-1.5 font-mono text-[11px] text-fg">
                              {formatTuple(r.query)}
                            </td>
                            <td className="px-3 py-1.5">
                              <Badge tone={r.before ? 'sky' : 'neutral'}>
                                {r.before ? 'Allow' : 'Deny'}
                              </Badge>
                            </td>
                            <td className="px-3 py-1.5">
                              <Badge
                                tone={
                                  r.change === 'removed'
                                    ? 'emerald'
                                    : r.change === 'added'
                                      ? 'amber'
                                      : r.after
                                        ? 'sky'
                                        : 'neutral'
                                }
                              >
                                {r.after ? 'Allow' : 'Deny'}
                                {r.change === 'removed'
                                  ? ' (-)'
                                  : r.change === 'added'
                                    ? ' (+)'
                                    : ''}
                              </Badge>
                            </td>
                            <td className="px-3 py-1.5">
                              {r.sarLive === null ? (
                                <span className="text-fg-muted">—</span>
                              ) : (
                                <Badge tone={r.sarLive ? 'emerald' : 'neutral'}>
                                  {r.sarLive ? 'SAR Allow' : 'SAR Deny'}
                                </Badge>
                              )}
                            </td>
                            <td className="px-3 py-1.5 font-mono text-[10px] text-fg-muted">
                              {r.sourcesAfter.length > 0 ? r.sourcesAfter.join(', ') : '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Card>

                {selectedValidation.ordered_change_plan?.length > 0 && (
                  <Card className="p-3">
                    <div className="mb-2 text-xs font-semibold text-fg">Ordered Change Plan</div>
                    <div className="space-y-1.5">
                      {selectedValidation.ordered_change_plan.map((step, idx) => {
                        const stepNum = step.order ?? step.step ?? idx + 1;
                        const detail = step.rationale || step.reason || '';
                        return (
                          <div
                            key={`${stepNum}-${step.kind}-${step.name}`}
                            className="flex flex-wrap items-center gap-2 text-xs"
                          >
                            <span className="flex h-5 w-5 items-center justify-center rounded-full bg-surface-subtle font-mono text-[10px] font-semibold">
                              {stepNum}
                            </span>
                            <Badge
                              tone={
                                step.operation === 'delete'
                                  ? 'rose'
                                  : step.operation === 'create'
                                    ? 'emerald'
                                    : 'sky'
                              }
                            >
                              {step.operation}
                            </Badge>
                            <span className="font-mono text-fg">
                              {step.kind}/{step.namespace}/{step.name}
                            </span>
                            {detail && (
                              <span className="text-[11px] text-fg-muted">— {detail}</span>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </Card>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {tab === 'approvals' && (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-surface-subtle text-[11px] uppercase text-fg-muted">
                <tr>
                  <th className="px-3 py-2">Approval</th>
                  <th className="px-3 py-2">Principal</th>
                  <th className="px-3 py-2">Decision</th>
                  <th className="px-3 py-2">Decided By</th>
                  <th className="px-3 py-2">Snapshot / Hash</th>
                  <th className="px-3 py-2">When</th>
                  <th className="px-3 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {approvals.map((a) => (
                  <tr key={a.approval_id}>
                    <td className="px-3 py-2 font-mono">{a.approval_id}</td>
                    <td className="px-3 py-2 font-mono">{a.principal_id}</td>
                    <td className="px-3 py-2">
                      <Badge tone={statusTone(a.decision)}>{a.decision}</Badge>
                      {a.invalidated_reason && (
                        <div className="mt-0.5 text-[10px] text-rose-600 dark:text-rose-400">
                          {a.invalidated_reason}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2">{a.decided_by}</td>
                    <td className="px-3 py-2 font-mono text-[10px] text-fg-muted">
                      {a.configuration_snapshot_id} · {a.manifest_bundle_hash.slice(0, 14)}
                    </td>
                    <td className="px-3 py-2 text-fg-muted">{formatRelativeTime(a.decided_at)}</td>
                    <td className="px-3 py-2 text-right">
                      <Button
                        size="sm"
                        variant="primary"
                        disabled={
                          !hasToken || a.decision !== 'approved' || enforceMutation.isPending
                        }
                        onClick={() => void handleEnforce(a.approval_id)}
                      >
                        <GitCommit className="h-3.5 w-3.5" />
                        Enforce
                      </Button>
                    </td>
                  </tr>
                ))}
                {approvals.length === 0 && (
                  <tr>
                    <td colSpan={7} className="px-3 py-6 text-center text-fg-muted">
                      No approvals recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {tab === 'enforcements' && (
        <div className="space-y-4">
          <Card className="overflow-hidden">
            <div className="border-b border-border px-3 py-2 text-xs font-semibold text-fg">
              GitOps Enforcement Runs
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-surface-subtle text-[11px] uppercase text-fg-muted">
                  <tr>
                    <th className="px-3 py-2">Enforcement</th>
                    <th className="px-3 py-2">Principal</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Git Commit</th>
                    <th className="px-3 py-2">Argo CD</th>
                    <th className="px-3 py-2">Post-SAR</th>
                    <th className="px-3 py-2">Started</th>
                    <th className="px-3 py-2 text-right">Rollback</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {enforcements.map((e) => (
                    <tr key={e.enforcement_id}>
                      <td className="px-3 py-2 font-mono">{e.enforcement_id}</td>
                      <td className="px-3 py-2 font-mono">{e.principal_id}</td>
                      <td className="px-3 py-2">
                        <Badge tone={statusTone(e.status)}>{e.status}</Badge>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px]">
                        {e.git_commit_sha ? e.git_commit_sha.slice(0, 10) : '—'}
                      </td>
                      <td className="px-3 py-2">
                        {e.argocd_sync_status ? (
                          <Badge tone={e.argocd_sync_status === 'Synced' ? 'emerald' : 'amber'}>
                            {e.argocd_sync_status}
                          </Badge>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px]">
                        {e.post_authz_run_id || '—'}
                      </td>
                      <td className="px-3 py-2 text-fg-muted">
                        {formatRelativeTime(e.started_at)}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={
                            !hasToken || e.status === 'rolled_back' || rollbackMutation.isPending
                          }
                          onClick={() => void handleRollback(e.enforcement_id)}
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          Rollback
                        </Button>
                      </td>
                    </tr>
                  ))}
                  {enforcements.length === 0 && (
                    <tr>
                      <td colSpan={8} className="px-3 py-6 text-center text-fg-muted">
                        No RBAC enforcements recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>

          <Card className="overflow-hidden">
            <div className="border-b border-border px-3 py-2 text-xs font-semibold text-fg flex items-center gap-1.5">
              <History className="h-3.5 w-3.5 text-accent" />
              Rollback History
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-surface-subtle text-[11px] uppercase text-fg-muted">
                  <tr>
                    <th className="px-3 py-2">Rollback</th>
                    <th className="px-3 py-2">Enforcement</th>
                    <th className="px-3 py-2">Principal</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Revert SHA</th>
                    <th className="px-3 py-2">Reason</th>
                    <th className="px-3 py-2">When</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {rollbacks.map((r) => (
                    <tr key={r.rollback_id}>
                      <td className="px-3 py-2 font-mono">{r.rollback_id}</td>
                      <td className="px-3 py-2 font-mono">{r.enforcement_id}</td>
                      <td className="px-3 py-2 font-mono">{r.principal_id}</td>
                      <td className="px-3 py-2">
                        <Badge tone={statusTone(r.status)}>{r.status}</Badge>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px]">
                        {r.rollback_commit_sha ? r.rollback_commit_sha.slice(0, 10) : '—'}
                      </td>
                      <td className="px-3 py-2 max-w-xs truncate">{r.reason}</td>
                      <td className="px-3 py-2 text-fg-muted">
                        {formatRelativeTime(r.started_at)}
                      </td>
                    </tr>
                  ))}
                  {rollbacks.length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-3 py-6 text-center text-fg-muted">
                        No rollbacks recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      {tab === 'audit' && (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-surface-subtle text-[11px] uppercase text-fg-muted">
                <tr>
                  <th className="px-3 py-2">Time</th>
                  <th className="px-3 py-2">Actor</th>
                  <th className="px-3 py-2">Action</th>
                  <th className="px-3 py-2">Entity</th>
                  <th className="px-3 py-2">Outcome</th>
                  <th className="px-3 py-2">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {auditEvents.map((ev) => (
                  <tr key={ev.event_id}>
                    <td className="px-3 py-1.5 text-fg-muted whitespace-nowrap">
                      {formatRelativeTime(ev.created_at)}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[11px]">{ev.actor}</td>
                    <td className="px-3 py-1.5 font-mono text-[11px]">{ev.action}</td>
                    <td className="px-3 py-1.5 font-mono text-[11px]">
                      {ev.entity_type}/{ev.entity_id}
                    </td>
                    <td className="px-3 py-1.5">
                      <Badge tone={statusTone(ev.outcome)}>{ev.outcome}</Badge>
                    </td>
                    <td className="px-3 py-1.5 text-fg">{ev.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
};
