import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Box, ExternalLink, Search } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useWorkloads } from '../../hooks/useApi';
import { formatNumber, formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState } from '../../components/ui/Primitives';
import { WorkloadInspectionPanel, type WorkloadTab } from '../../components/inspection/WorkloadInspectionPanel';

const PAGE_SIZE = 25;

export const WorkloadsPage: React.FC = () => {
  const navigate = useNavigate();
  const { clusterId, namespace, setNamespace, timeRange, autoRefresh } = useDashboard();

  const [search, setSearch] = useState('');
  const [kindFilter, setKindFilter] = useState('');
  const [stateFilter, setStateFilter] = useState<'active' | 'deleted' | 'all'>('active');
  const [sortBy, setSortBy] = useState<'name' | 'last_seen' | 'kind'>('name');
  const [offset, setOffset] = useState(0);
  const [selectedWorkload, setSelectedWorkload] = useState<{ id: string; tab: WorkloadTab } | null>(null);

  const workloadsQuery = useWorkloads(
    {
      clusterId,
      namespace: namespace || undefined,
      kind: kindFilter || undefined,
      search: search.trim() || undefined,
      state: stateFilter,
      sort: sortBy,
      limit: PAGE_SIZE,
      offset,
    },
    autoRefresh,
  );

  const items = workloadsQuery.data?.workloads ?? [];
  const pagination = workloadsQuery.data?.pagination;

  return (
    <div className="flex h-full min-h-0">
      <div className="min-w-0 flex-1 overflow-auto p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-fg">Workloads Explorer</h1>
            <p className="text-xs text-fg-muted">
              Logical Kubernetes controllers and standalone Pods tracked by stable workload IDs.
            </p>
          </div>
          {pagination && (
            <Badge tone="neutral">{formatNumber(pagination.total)} workloads</Badge>
          )}
        </div>

        {/* Filter Bar */}
        <Card className="flex flex-wrap items-center gap-2 p-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setOffset(0);
              }}
              placeholder="Search workload name, namespace, or kind…"
              aria-label="Search workloads"
              className="h-8 w-full rounded border border-border bg-surface pl-8 pr-2.5 text-xs text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by workload kind"
            value={kindFilter}
            onChange={(e) => {
              setKindFilter(e.target.value);
              setOffset(0);
            }}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="">All kinds</option>
            <option value="Deployment">Deployment</option>
            <option value="StatefulSet">StatefulSet</option>
            <option value="DaemonSet">DaemonSet</option>
            <option value="Job">Job</option>
            <option value="CronJob">CronJob</option>
            <option value="Pod">Pod</option>
          </select>

          <select
            aria-label="Filter by lifecycle status"
            value={stateFilter}
            onChange={(e) => {
              setStateFilter(e.target.value as 'active' | 'deleted' | 'all');
              setOffset(0);
            }}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="active">Active only</option>
            <option value="deleted">Deleted only</option>
            <option value="all">Active + Deleted</option>
          </select>

          <select
            aria-label="Sort workloads"
            value={sortBy}
            onChange={(e) => {
              setSortBy(e.target.value as 'name' | 'last_seen' | 'kind');
              setOffset(0);
            }}
            className="h-8 rounded border border-border bg-surface px-2.5 text-xs text-fg"
          >
            <option value="name">Sort: Namespace / Name</option>
            <option value="last_seen">Sort: Last Observed</option>
            <option value="kind">Sort: Kind</option>
          </select>
        </Card>

        {workloadsQuery.isLoading && <LoadingState label="Loading Kubernetes workloads…" />}
        {workloadsQuery.isError && (
          <ErrorState message={(workloadsQuery.error as Error).message} onRetry={() => void workloadsQuery.refetch()} />
        )}

        {!workloadsQuery.isLoading && !workloadsQuery.isError && items.length === 0 && (
          <EmptyState
            title="No workloads match the current filters"
            description="Try clearing the search query or switching namespace / lifecycle status filters."
          />
        )}

        {items.length > 0 && (
          <Card className="overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                  <tr>
                    <th className="px-3 py-2 font-medium">Workload</th>
                    <th className="px-3 py-2 font-medium">Namespace</th>
                    <th className="px-3 py-2 font-medium">Kind</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium text-right">Active Pods</th>
                    <th className="px-3 py-2 font-medium">First Observed</th>
                    <th className="px-3 py-2 font-medium">Last Observed</th>
                    <th className="px-3 py-2 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {items.map((wl) => {
                    const isSelected = selectedWorkload?.id === wl.id;
                    return (
                      <tr
                        key={wl.id}
                        className={isSelected ? 'bg-accent/10' : 'hover:bg-surface-subtle/40'}
                      >
                        <td className="px-3 py-2">
                          <button
                            type="button"
                            onClick={() => setSelectedWorkload({ id: wl.id, tab: 'overview' })}
                            className="flex items-center gap-1.5 font-medium text-fg hover:text-accent"
                          >
                            <Box className="h-3.5 w-3.5 text-fg-muted" />
                            <span>{wl.name}</span>
                          </button>
                          <div className="font-mono text-[10px] text-fg-muted">{wl.id}</div>
                        </td>
                        <td className="px-3 py-2 font-mono text-fg">{wl.namespace}</td>
                        <td className="px-3 py-2">
                          <Badge tone="sky">{wl.kind}</Badge>
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone={wl.status === 'active' ? 'emerald' : 'rose'}>{wl.status}</Badge>
                        </td>
                        <td className="px-3 py-2 text-right font-mono">{formatNumber(wl.active_pod_count)}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">
                          {formatTimestamp(wl.first_observed_at)}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">
                          {formatTimestamp(wl.last_observed_at)}
                        </td>
                        <td className="px-3 py-2 text-right">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              variant="ghost"
                              onClick={() => setSelectedWorkload({ id: wl.id, tab: 'configuration' })}
                            >
                              Config
                            </Button>
                            <Button
                              variant="ghost"
                              onClick={() => setSelectedWorkload({ id: wl.id, tab: 'history' })}
                            >
                              History
                            </Button>
                            <Button
                              variant="secondary"
                              onClick={() => {
                                setNamespace(wl.namespace);
                                navigate(`/graph?workload=${encodeURIComponent(wl.name)}&focusId=${encodeURIComponent(wl.id)}`);
                              }}
                              title="Focus this workload in Network Graph"
                            >
                              <ExternalLink className="h-3 w-3" />
                              Graph
                            </Button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {pagination && (
              <div className="flex items-center justify-between border-t border-border px-4 py-2.5 text-xs">
                <Button disabled={offset === 0} onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}>
                  Previous
                </Button>
                <span className="font-mono text-[11px] text-fg-muted">
                  Showing {offset + 1}–{offset + items.length} of {formatNumber(pagination.total)}
                </span>
                <Button disabled={!pagination.has_more} onClick={() => setOffset((o) => o + PAGE_SIZE)}>
                  Next
                </Button>
              </div>
            )}
          </Card>
        )}
      </div>

      {selectedWorkload && (
        <WorkloadInspectionPanel
          key={`${selectedWorkload.id}-${selectedWorkload.tab}`}
          workloadId={selectedWorkload.id}
          initialTab={selectedWorkload.tab}
          timeRange={timeRange}
          autoRefresh={autoRefresh}
          onClose={() => setSelectedWorkload(null)}
        />
      )}
    </div>
  );
};
