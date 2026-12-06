import React, { useMemo, useState } from 'react';
import { Search, Shield, X } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { usePolicies, usePolicyYaml } from '../../hooks/useApi';
import type { PolicyItem } from '../../types/api';
import { formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';
import { CodeViewer } from '../../components/ui/CodeViewer';

function summarizeRuleSummary(rules: unknown): { ports: string[]; protocols: string[]; cidrs: string[]; count: number } {
  const ports = new Set<string>();
  const protocols = new Set<string>();
  const cidrs = new Set<string>();
  if (!Array.isArray(rules)) return { ports: [], protocols: [], cidrs: [], count: 0 };

  for (const r of rules) {
    if (!r || typeof r !== 'object') continue;
    const obj = r as Record<string, unknown>;
    if (Array.isArray(obj.ports)) {
      for (const p of obj.ports) {
        if (p && typeof p === 'object') {
          const po = p as Record<string, unknown>;
          if (po.port !== undefined) ports.add(String(po.port));
          if (po.protocol) protocols.add(String(po.protocol));
        }
      }
    }
    if (Array.isArray(obj.toPorts)) {
      for (const tp of obj.toPorts) {
        if (tp && typeof tp === 'object' && Array.isArray((tp as Record<string, unknown>).ports)) {
          for (const p of (tp as Record<string, unknown>).ports as Array<Record<string, unknown>>) {
            if (p.port !== undefined) ports.add(String(p.port));
            if (p.protocol) protocols.add(String(p.protocol));
          }
        }
      }
    }
    for (const peerKey of ['from', 'to']) {
      const peers = obj[peerKey];
      if (Array.isArray(peers)) {
        for (const peer of peers) {
          if (peer && typeof peer === 'object') {
            const ipBlock = (peer as Record<string, unknown>).ipBlock as Record<string, unknown> | undefined;
            if (ipBlock?.cidr) cidrs.add(String(ipBlock.cidr));
          }
        }
      }
    }
    if (Array.isArray(obj.toCIDR)) {
      for (const c of obj.toCIDR) cidrs.add(String(c));
    }
  }
  return {
    ports: Array.from(ports),
    protocols: Array.from(protocols),
    cidrs: Array.from(cidrs),
    count: rules.length,
  };
}

export const PoliciesPage: React.FC = () => {
  const { clusterId, namespace, autoRefresh } = useDashboard();
  const [kindFilter, setKindFilter] = useState('');
  const [search, setSearch] = useState('');
  const [selectedPolicy, setSelectedPolicy] = useState<PolicyItem | null>(null);
  const [format, setFormat] = useState<'yaml' | 'json'>('yaml');

  const policiesQuery = usePolicies(
    {
      clusterId,
      namespace: namespace || undefined,
      kind: kindFilter || undefined,
      limit: 100,
      offset: 0,
    },
    autoRefresh,
  );

  const policyYamlQuery = usePolicyYaml(
    selectedPolicy?.id ?? null,
    Boolean(selectedPolicy) && format === 'yaml',
  );

  const filteredPolicies = useMemo(() => {
    const all = policiesQuery.data?.policies ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        (p.namespace || '').toLowerCase().includes(q) ||
        p.kind.toLowerCase().includes(q),
    );
  }, [policiesQuery.data?.policies, search]);

  return (
    <div className="flex h-full min-h-0">
      <div className="min-w-0 flex-1 overflow-auto p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-fg">Policy Explorer (Read-Only)</h1>
            <p className="text-xs text-fg-muted">
              Existing Kubernetes NetworkPolicies, CiliumNetworkPolicies, and CiliumClusterwideNetworkPolicies.
            </p>
          </div>
          <Badge tone="neutral">{filteredPolicies.length} policies</Badge>
        </div>

        <NoticeBanner tone="warning" title="Candidate Policy Associations Only — Not Effective Permission Analysis">
          {policiesQuery.data?.candidate_association_notice ||
            'Candidate workload associations are derived from namespace and label selector hints only; the presence of a policy does not prove a workload is protected or least-privileged. Policy creation, editing, and enforcement are intentionally excluded in Phase 5.'}
        </NoticeBanner>

        {/* Filters */}
        <Card className="flex flex-wrap items-center gap-2 p-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search policy name or namespace…"
              aria-label="Search policies"
              className="h-8 w-full rounded border border-border bg-surface pl-8 pr-2.5 text-xs text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
            />
          </div>
          <select
            aria-label="Filter by policy kind"
            value={kindFilter}
            onChange={(e) => setKindFilter(e.target.value)}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="">All policy kinds</option>
            <option value="NetworkPolicy">NetworkPolicy</option>
            <option value="CiliumNetworkPolicy">CiliumNetworkPolicy</option>
            <option value="CiliumClusterwideNetworkPolicy">CiliumClusterwideNetworkPolicy</option>
          </select>
        </Card>

        {policiesQuery.isLoading && <LoadingState label="Loading Kubernetes & Cilium network policies…" />}
        {policiesQuery.isError && (
          <ErrorState message={(policiesQuery.error as Error).message} onRetry={() => void policiesQuery.refetch()} />
        )}
        {!policiesQuery.isLoading && !policiesQuery.isError && filteredPolicies.length === 0 && (
          <EmptyState
            title="No network policies found"
            description="No NetworkPolicy, CiliumNetworkPolicy, or CiliumClusterwideNetworkPolicy objects match the current filter."
          />
        )}

        {filteredPolicies.length > 0 && (
          <Card className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                  <tr>
                    <th className="px-3 py-2 font-medium">Policy Name</th>
                    <th className="px-3 py-2 font-medium">Namespace</th>
                    <th className="px-3 py-2 font-medium">Kind</th>
                    <th className="px-3 py-2 font-medium">Policy Types</th>
                    <th className="px-3 py-2 font-medium">Rules Summary</th>
                    <th className="px-3 py-2 font-medium text-right">Candidate Workloads</th>
                    <th className="px-3 py-2 font-medium">Last Updated</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {filteredPolicies.map((pol) => {
                    const ing = summarizeRuleSummary(pol.ingress_rules);
                    const egr = summarizeRuleSummary(pol.egress_rules);
                    const allPorts = Array.from(new Set([...ing.ports, ...egr.ports]));
                    const allCidrs = Array.from(new Set([...ing.cidrs, ...egr.cidrs]));
                    const isSelected = selectedPolicy?.id === pol.id;

                    return (
                      <tr
                        key={pol.id}
                        onClick={() => setSelectedPolicy(pol)}
                        className={`cursor-pointer ${isSelected ? 'bg-accent/10' : 'hover:bg-surface-subtle/40'}`}
                      >
                        <td className="px-3 py-2 font-mono font-medium text-fg">
                          <div className="flex items-center gap-1.5">
                            <Shield className="h-3.5 w-3.5 text-violet-500 shrink-0" />
                            <span>{pol.name}</span>
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono text-fg-muted">{pol.namespace || '(cluster-wide)'}</td>
                        <td className="px-3 py-2">
                          <Badge tone="violet">{pol.kind}</Badge>
                        </td>
                        <td className="px-3 py-2">
                          <div className="flex flex-wrap gap-1">
                            {(pol.policy_types ?? []).length > 0 ? (
                              pol.policy_types!.map((t) => (
                                <Badge key={t} tone="sky">
                                  {t}
                                </Badge>
                              ))
                            ) : (
                              <span className="text-fg-muted">—</span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">
                          <div>
                            In: {ing.count} · Out: {egr.count}
                            {allPorts.length > 0 ? ` · Ports: ${allPorts.join(',')}` : ''}
                          </div>
                          {allCidrs.length > 0 && (
                            <div className="text-[10px] text-amber-600 dark:text-amber-300">
                              CIDRs: {allCidrs.join(', ')}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2 text-right font-mono">{pol.candidate_workloads.length}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">
                          {formatTimestamp(pol.last_updated_at)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>

      {/* Right-Side Policy Detail Drawer */}
      {selectedPolicy && (
        <aside
          aria-label="Policy details panel"
          className="flex h-full w-full max-w-[540px] flex-col border-l border-border bg-surface-elevated"
        >
          <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <h2 className="truncate font-mono text-sm font-semibold text-fg">{selectedPolicy.name}</h2>
                <Badge tone="violet">{selectedPolicy.kind}</Badge>
              </div>
              <div className="mt-0.5 font-mono text-[11px] text-fg-muted">
                {selectedPolicy.namespace ? `ns/${selectedPolicy.namespace}` : 'Cluster-wide'} · {selectedPolicy.api_version}
              </div>
            </div>
            <Button variant="ghost" onClick={() => setSelectedPolicy(null)} aria-label="Close policy details">
              <X className="h-4 w-4" />
            </Button>
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4">
            <NoticeBanner tone="warning">{selectedPolicy.candidate_association_notice}</NoticeBanner>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-fg">
                Candidate Associated Workloads ({selectedPolicy.candidate_workloads.length})
              </div>
              {selectedPolicy.candidate_workloads.length === 0 ? (
                <div className="text-xs text-fg-muted">No candidate workloads matched by selector hint.</div>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {selectedPolicy.candidate_workloads.map((wl) => (
                    <Badge key={wl.id} tone="sky" className="font-mono">
                      {wl.namespace}/{wl.name} ({wl.kind})
                    </Badge>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-fg">Selector</div>
              <CodeViewer
                content={JSON.stringify(selectedPolicy.selector ?? {}, null, 2)}
                language="json"
                maxHeightClass="max-h-36"
              />
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-fg">Policy Configuration (Read-Only)</span>
                <div className="flex items-center gap-1">
                  <Button variant={format === 'yaml' ? 'primary' : 'secondary'} onClick={() => setFormat('yaml')}>
                    YAML
                  </Button>
                  <Button variant={format === 'json' ? 'primary' : 'secondary'} onClick={() => setFormat('json')}>
                    JSON
                  </Button>
                </div>
              </div>
              {format === 'yaml' ? (
                policyYamlQuery.isLoading ? (
                  <LoadingState label="Loading YAML policy…" />
                ) : (
                  <CodeViewer
                    content={policyYamlQuery.data || ''}
                    language="yaml"
                    title={`${selectedPolicy.kind}/${selectedPolicy.name}`}
                  />
                )
              ) : (
                <CodeViewer
                  content={JSON.stringify(selectedPolicy.configuration ?? {}, null, 2)}
                  language="json"
                  title={`${selectedPolicy.kind}/${selectedPolicy.name}`}
                />
              )}
            </div>
          </div>
        </aside>
      )}
    </div>
  );
};
