import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  KeyRound,
  Link2,
  Network,
  Search,
  Shield,
  Sparkles,
  Users,
  X,
} from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import {
  useRBACBindings,
  useRBACFindings,
  useRBACRoles,
  useRBACRoleYaml,
  useServiceAccountSecurityContext,
  useServiceAccounts,
} from '../../hooks/useApi';
import type { RBACRoleResource, ServiceAccountSummary } from '../../types/api';
import { formatNumber } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState } from '../../components/ui/Primitives';
import { CodeViewer } from '../../components/ui/CodeViewer';
import { IdentityGraphCanvas } from '../../components/graph/IdentityGraphCanvas';

type RBACTab = 'serviceaccounts' | 'roles' | 'bindings' | 'findings' | 'graph';

function severityTone(sev: string): 'rose' | 'amber' | 'sky' | 'neutral' {
  switch (sev.toLowerCase()) {
    case 'high':
    case 'critical':
      return 'rose';
    case 'medium':
      return 'amber';
    case 'low':
      return 'sky';
    default:
      return 'neutral';
  }
}

export const RBACPage: React.FC = () => {
  const navigate = useNavigate();
  const { clusterId, namespace, timeRange, autoRefresh, theme } = useDashboard();

  const [tab, setTab] = useState<RBACTab>('serviceaccounts');
  const [search, setSearch] = useState('');
  const [roleKind, setRoleKind] = useState('');
  const [includeSystem, setIncludeSystem] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('');
  const [selectedSa, setSelectedSa] = useState<ServiceAccountSummary | null>(null);
  const [selectedRole, setSelectedRole] = useState<RBACRoleResource | null>(null);

  const sasQuery = useServiceAccounts(
    { clusterId, namespace: namespace || undefined, search: search || undefined, timeRange, limit: 100 },
    autoRefresh,
  );
  const rolesQuery = useRBACRoles(
    {
      clusterId,
      namespace: namespace || undefined,
      kind: roleKind || undefined,
      search: search || undefined,
      includeSystem,
    },
    tab === 'roles',
  );
  const bindingsQuery = useRBACBindings(
    { clusterId, namespace: namespace || undefined, search: search || undefined, includeSystem },
    tab === 'bindings',
  );
  const findingsQuery = useRBACFindings(
    { clusterId, namespace: namespace || undefined, severity: severityFilter || undefined, timeRange },
    tab === 'findings',
  );

  const sas = sasQuery.data?.service_accounts ?? [];

  useEffect(() => {
    if (!selectedSa && sas.length > 0 && tab === 'graph') {
      const preferred = sas.find((s) => s.observed_authorized_ops > 0) ?? sas[0]!;
      setSelectedSa(preferred);
    }
  }, [sas, selectedSa, tab]);

  const saContextQuery = useServiceAccountSecurityContext(
    selectedSa?.id ?? null,
    timeRange,
    Boolean(selectedSa),
  );
  const roleYamlQuery = useRBACRoleYaml(selectedRole?.id ?? null, Boolean(selectedRole));

  const ctx = saContextQuery.data;

  return (
    <div className="flex h-full min-h-0">
      <div className="min-w-0 flex-1 overflow-auto p-5 space-y-4">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="h-5 w-5 text-accent" />
            <h1 className="text-lg font-semibold tracking-tight text-fg">RBAC Explorer</h1>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-fg-muted" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by name…"
                aria-label="Filter RBAC resources"
                className="h-8 w-48 rounded border border-border bg-surface pl-8 pr-2.5 text-xs text-fg focus:border-accent focus:outline-none"
              />
            </div>
            {(tab === 'roles' || tab === 'bindings') && (
              <label className="flex items-center gap-1.5 text-xs text-fg-muted">
                <input
                  type="checkbox"
                  checked={includeSystem}
                  onChange={(e) => setIncludeSystem(e.target.checked)}
                />
                Include system:*
              </label>
            )}
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex flex-wrap items-center gap-1 border-b border-border pb-2">
          {(
            [
              { id: 'serviceaccounts', label: `ServiceAccounts (${sas.length})`, icon: Users },
              { id: 'roles', label: 'Roles & ClusterRoles', icon: Shield },
              { id: 'bindings', label: 'Bindings', icon: Link2 },
              { id: 'findings', label: 'Findings', icon: AlertTriangle },
              { id: 'graph', label: 'Identity Graph', icon: Network },
            ] as const
          ).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setTab(id);
                setSelectedRole(null);
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                tab === id
                  ? 'bg-accent/15 text-accent'
                  : 'text-fg-muted hover:bg-surface-subtle hover:text-fg'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
        </div>

        {/* ServiceAccounts Tab */}
        {tab === 'serviceaccounts' && (
          <Card className="overflow-hidden">
            {sasQuery.isLoading ? (
              <LoadingState label="Loading ServiceAccounts…" />
            ) : sasQuery.isError ? (
              <div className="p-4">
                <ErrorState message={(sasQuery.error as Error).message} onRetry={() => void sasQuery.refetch()} />
              </div>
            ) : sas.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No ServiceAccounts found" description="Adjust namespace or search filter." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">ServiceAccount</th>
                      <th className="px-3 py-2 font-medium">Workloads</th>
                      <th className="px-3 py-2 font-medium text-right">Bindings</th>
                      <th className="px-3 py-2 font-medium text-right">Allowed Ops</th>
                      <th className="px-3 py-2 font-medium text-right">Denied Ops</th>
                      <th className="px-3 py-2 font-medium text-right">Findings</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {sas.map((sa) => (
                      <tr
                        key={sa.id}
                        onClick={() => setSelectedSa(sa)}
                        className={`cursor-pointer hover:bg-surface-subtle/50 ${
                          selectedSa?.id === sa.id ? 'bg-accent/10' : ''
                        }`}
                      >
                        <td className="px-3 py-2">
                          <div className="font-mono font-medium text-fg">
                            {sa.namespace}/{sa.name}
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          <div className="flex flex-wrap items-center gap-1">
                            {(sa.associated_workloads ?? []).slice(0, 2).map((w) => (
                              <Badge key={w.workload_id} tone="sky">
                                {w.name}
                              </Badge>
                            ))}
                            {(sa.associated_workloads?.length ?? 0) > 2 && (
                              <Badge tone="neutral">+{(sa.associated_workloads?.length ?? 0) - 2}</Badge>
                            )}
                            {sa.shared_workload_ambiguity && <Badge tone="amber">Shared SA</Badge>}
                            {(sa.associated_workloads?.length ?? 0) === 0 && (
                              <span className="text-fg-muted">—</span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2 text-right font-mono">{sa.binding_count}</td>
                        <td className="px-3 py-2 text-right font-mono text-emerald-500">
                          {formatNumber(sa.observed_authorized_ops)}
                        </td>
                        <td className="px-3 py-2 text-right font-mono">
                          <span className={sa.observed_denied_ops > 0 ? 'font-semibold text-rose-500' : 'text-fg-muted'}>
                            {formatNumber(sa.observed_denied_ops)}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right">
                          {sa.finding_count > 0 ? (
                            <Badge tone={sa.high_risk_finding_count > 0 ? 'rose' : 'amber'}>
                              {sa.finding_count}
                            </Badge>
                          ) : (
                            <span className="text-fg-muted">0</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        )}

        {/* Roles Tab */}
        {tab === 'roles' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <select
                aria-label="Filter role kind"
                value={roleKind}
                onChange={(e) => setRoleKind(e.target.value)}
                className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                <option value="">All kinds</option>
                <option value="Role">Role</option>
                <option value="ClusterRole">ClusterRole</option>
              </select>
            </div>
            <Card className="overflow-hidden">
              {rolesQuery.isLoading ? (
                <LoadingState label="Loading RBAC roles…" />
              ) : (rolesQuery.data?.roles ?? []).length === 0 ? (
                <div className="p-4">
                  <EmptyState title="No roles found" description="Adjust filters or enable system:* roles." />
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                      <tr>
                        <th className="px-3 py-2 font-medium">Kind</th>
                        <th className="px-3 py-2 font-medium">Name</th>
                        <th className="px-3 py-2 font-medium">Namespace</th>
                        <th className="px-3 py-2 font-medium text-right">Rules</th>
                        <th className="px-3 py-2 font-medium text-right">Bindings</th>
                        <th className="px-3 py-2 font-medium">Flags</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {(rolesQuery.data?.roles ?? []).map((r) => (
                        <tr
                          key={r.id}
                          onClick={() => setSelectedRole(r)}
                          className={`cursor-pointer hover:bg-surface-subtle/50 ${
                            selectedRole?.id === r.id ? 'bg-accent/10' : ''
                          }`}
                        >
                          <td className="px-3 py-2">
                            <Badge tone={r.kind === 'ClusterRole' ? 'amber' : 'emerald'}>{r.kind}</Badge>
                          </td>
                          <td className="px-3 py-2 font-mono font-medium text-fg">{r.name}</td>
                          <td className="px-3 py-2 font-mono text-fg-muted">{r.namespace || 'cluster'}</td>
                          <td className="px-3 py-2 text-right font-mono">{r.rules?.length ?? 0}</td>
                          <td className="px-3 py-2 text-right font-mono">{r.binding_count ?? 0}</td>
                          <td className="px-3 py-2">
                            <div className="flex flex-wrap gap-1">
                              {r.is_aggregated && <Badge tone="sky">Aggregated</Badge>}
                              {(r.bound_subjects_count ?? 0) > 1 && <Badge tone="amber">Shared</Badge>}
                              {r.is_system_managed && <Badge tone="neutral">System</Badge>}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>
        )}

        {/* Bindings Tab */}
        {tab === 'bindings' && (
          <Card className="overflow-hidden">
            {bindingsQuery.isLoading ? (
              <LoadingState label="Loading RBAC bindings…" />
            ) : (bindingsQuery.data?.bindings ?? []).length === 0 ? (
              <div className="p-4">
                <EmptyState title="No bindings found" description="Adjust filters or enable system:* bindings." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">Kind</th>
                      <th className="px-3 py-2 font-medium">Binding</th>
                      <th className="px-3 py-2 font-medium">RoleRef</th>
                      <th className="px-3 py-2 font-medium">Subjects</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {(bindingsQuery.data?.bindings ?? []).map((b) => (
                      <tr key={b.id} className="hover:bg-surface-subtle/40">
                        <td className="px-3 py-2">
                          <Badge tone={b.kind === 'ClusterRoleBinding' ? 'amber' : 'sky'}>{b.kind}</Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-fg">
                          {b.namespace ? `${b.namespace}/${b.name}` : b.name}
                        </td>
                        <td className="px-3 py-2 font-mono text-fg-muted">
                          {b.role_ref.kind}/{b.role_ref.name}
                        </td>
                        <td className="px-3 py-2">
                          <div className="flex flex-wrap gap-1">
                            {(b.subjects ?? []).slice(0, 4).map((s, idx) => (
                              <Badge key={`${s.kind}-${s.name}-${idx}`} tone="neutral">
                                {s.kind}:{s.namespace ? `${s.namespace}/` : ''}{s.name}
                              </Badge>
                            ))}
                            {(b.subjects?.length ?? 0) > 4 && (
                              <Badge tone="neutral">+{(b.subjects?.length ?? 0) - 4}</Badge>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        )}

        {/* Findings Tab */}
        {tab === 'findings' && (
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <select
                aria-label="Filter severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
              >
                <option value="">All severities</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <Card className="overflow-hidden">
              {findingsQuery.isLoading ? (
                <LoadingState label="Evaluating RBAC findings…" />
              ) : (findingsQuery.data?.findings ?? []).length === 0 ? (
                <div className="p-4">
                  <EmptyState title="No RBAC findings" description="No preliminary RBAC findings in this scope." />
                </div>
              ) : (
                <div className="divide-y divide-border">
                  {(findingsQuery.data?.findings ?? []).map((f) => (
                    <div key={f.id} className="p-3.5 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <Badge tone={severityTone(f.severity)}>{f.severity}</Badge>
                          <span className="text-xs font-semibold text-fg">{f.title}</span>
                        </div>
                        <span className="font-mono text-[11px] text-fg-muted">{f.category}</span>
                      </div>
                      <p className="text-xs text-fg-muted">{f.description}</p>
                      <div className="flex flex-wrap gap-2 font-mono text-[10px] text-fg-muted">
                        {f.service_account_id && <span>SA: {f.service_account_id}</span>}
                        {f.role_ref && <span>Role: {f.role_ref}</span>}
                        {f.binding_ref && <span>Binding: {f.binding_ref}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        )}

        {/* Identity Relationship Graph Tab */}
        {tab === 'graph' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-xs text-fg-muted">ServiceAccount</label>
              <select
                aria-label="Select ServiceAccount for identity graph"
                value={selectedSa?.id ?? ''}
                onChange={(e) => {
                  const match = sas.find((s) => s.id === e.target.value) ?? null;
                  setSelectedSa(match);
                }}
                className="h-8 rounded border border-border bg-surface px-2.5 text-xs font-mono text-fg"
              >
                {sas.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.namespace}/{s.name} ({s.binding_count} bindings)
                  </option>
                ))}
              </select>
            </div>
            {saContextQuery.isLoading ? (
              <LoadingState label="Building identity graph…" />
            ) : ctx ? (
              <IdentityGraphCanvas context={ctx} theme={theme} />
            ) : (
              <EmptyState title="Select a ServiceAccount" description="Choose a ServiceAccount above to inspect its identity graph." />
            )}
          </div>
        )}
      </div>

      {/* Right Inspection Drawer: ServiceAccount Security Context */}
      {selectedSa && tab !== 'graph' && !selectedRole && (
        <aside className="flex h-full w-full max-w-[500px] shrink-0 flex-col border-l border-border bg-surface-elevated">
          <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <h2 className="truncate font-mono text-sm font-semibold text-fg">
                  {selectedSa.namespace}/{selectedSa.name}
                </h2>
                {selectedSa.shared_workload_ambiguity && <Badge tone="amber">Shared SA</Badge>}
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-fg-muted">{selectedSa.principal_name}</div>
            </div>
            <button
              type="button"
              onClick={() => setSelectedSa(null)}
              aria-label="Close ServiceAccount drawer"
              className="rounded p-1 text-fg-muted hover:bg-surface-subtle hover:text-fg"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="flex-1 overflow-auto p-4 space-y-4">
            <div className="flex items-center gap-2">
              <Button
                variant="primary"
                onClick={() => navigate(`/recommendations?domain=rbac&sa=${encodeURIComponent(selectedSa.id)}`)}
              >
                <Sparkles className="h-3.5 w-3.5" />
                Run RBAC Refinement
              </Button>
              <Button variant="secondary" onClick={() => setTab('graph')}>
                <Network className="h-3.5 w-3.5" />
                Identity Graph
              </Button>
            </div>

            {saContextQuery.isLoading ? (
              <LoadingState label="Loading RBAC security context…" />
            ) : ctx ? (
              <>
                {/* 3-Way Permission Comparison */}
                <div className="grid grid-cols-3 gap-2 text-center">
                  <div className="rounded border border-border bg-surface p-2">
                    <div className="text-[10px] text-fg-muted">Granted &amp; Used</div>
                    <div className="font-mono text-base font-bold text-emerald-500">
                      {ctx.permission_comparison.granted_and_observed.length}
                    </div>
                  </div>
                  <div className="rounded border border-border bg-surface p-2">
                    <div className="text-[10px] text-fg-muted">Granted Unused</div>
                    <div className="font-mono text-base font-bold text-amber-500">
                      {ctx.permission_comparison.granted_not_observed.length}
                    </div>
                  </div>
                  <div className="rounded border border-border bg-surface p-2">
                    <div className="text-[10px] text-fg-muted">Denied Ops</div>
                    <div className="font-mono text-base font-bold text-rose-500">
                      {ctx.permission_comparison.observed_denied.length}
                    </div>
                  </div>
                </div>

                {/* AAL Summary + Compression Stats */}
                <div className="rounded border border-border bg-surface p-3 space-y-2">
                  <div className="flex items-center justify-between text-xs font-semibold text-fg">
                    <span>Aggregated Audit Log (AAL)</span>
                    <span className="font-mono text-[11px] text-emerald-500">
                      {ctx.aggregated_audit_logs.reduction_stats.byte_reduction_pct.toFixed(1)}% smaller
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-fg-muted">
                    {ctx.aggregated_audit_logs.reduction_stats.raw_audit_records} raw →{' '}
                    {ctx.aggregated_audit_logs.reduction_stats.aggregated_tuples} tuples (
                    {ctx.aggregated_audit_logs.reduction_stats.estimated_raw_tokens} →{' '}
                    {ctx.aggregated_audit_logs.reduction_stats.estimated_aggregated_tokens} est. tokens)
                  </div>

                  {ctx.aggregated_audit_logs.authorized_operations.length > 0 && (
                    <div className="space-y-1 pt-1">
                      <div className="text-[11px] font-medium text-emerald-500">Allowed Operations</div>
                      {ctx.aggregated_audit_logs.authorized_operations.map((op, i) => (
                        <div key={i} className="flex items-center justify-between font-mono text-[11px]">
                          <span className="text-fg">
                            {op.verb} {op.api_group || 'core'}/{op.resource}
                            {op.subresource ? `/${op.subresource}` : ''}
                            {op.resource_name ? ` (${op.resource_name})` : ''}
                          </span>
                          <Badge tone="emerald">{op.authorized_count}</Badge>
                        </div>
                      ))}
                    </div>
                  )}

                  {ctx.aggregated_audit_logs.denied_operations.length > 0 && (
                    <div className="space-y-1 pt-1">
                      <div className="text-[11px] font-medium text-rose-500">Denied Operations</div>
                      {ctx.aggregated_audit_logs.denied_operations.map((op, i) => (
                        <div key={i} className="flex items-center justify-between font-mono text-[11px]">
                          <span className="text-fg">
                            {op.verb} {op.api_group || 'core'}/{op.resource}
                            {op.subresource ? `/${op.subresource}` : ''}
                          </span>
                          <Badge tone="rose">{op.denied_count}</Badge>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Bound Roles */}
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold text-fg">
                    Bound Roles ({ctx.permission_inventory.roles.length})
                  </div>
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
                </div>

                {/* Findings */}
                {ctx.security_findings.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-xs font-semibold text-fg">
                      Findings ({ctx.security_findings.length})
                    </div>
                    {ctx.security_findings.map((f) => (
                      <div key={f.id} className="rounded border border-border bg-surface p-2.5 space-y-1">
                        <div className="flex items-center gap-1.5">
                          <Badge tone={severityTone(f.severity)}>{f.severity}</Badge>
                          <span className="text-xs font-medium text-fg">{f.title}</span>
                        </div>
                        <p className="text-[11px] text-fg-muted">{f.description}</p>
                      </div>
                    ))}
                  </div>
                )}
              </>
            ) : null}
          </div>
        </aside>
      )}

      {/* Right Inspection Drawer: Role YAML */}
      {selectedRole && (
        <aside className="flex h-full w-full max-w-[500px] shrink-0 flex-col border-l border-border bg-surface-elevated">
          <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <Badge tone={selectedRole.kind === 'ClusterRole' ? 'amber' : 'emerald'}>{selectedRole.kind}</Badge>
                <h2 className="truncate font-mono text-sm font-semibold text-fg">{selectedRole.name}</h2>
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-fg-muted">
                {selectedRole.namespace || 'cluster-scoped'}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSelectedRole(null)}
              aria-label="Close role drawer"
              className="rounded p-1 text-fg-muted hover:bg-surface-subtle hover:text-fg"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="flex-1 overflow-auto p-4">
            {roleYamlQuery.isLoading ? (
              <LoadingState label="Loading role manifest…" />
            ) : roleYamlQuery.data ? (
              <CodeViewer content={roleYamlQuery.data} language="yaml" title={`${selectedRole.kind} YAML`} />
            ) : (
              <EmptyState title="Manifest unavailable" description="Role configuration not present." />
            )}
          </div>
        </aside>
      )}
    </div>
  );
};
