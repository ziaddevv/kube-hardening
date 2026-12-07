import React, { useState } from 'react';
import { ChevronLeft, ChevronRight, FileSearch, Search, X } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useAuditEventDetail, useAuditEvents } from '../../hooks/useApi';
import { formatNumber, formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState } from '../../components/ui/Primitives';
import { CodeViewer } from '../../components/ui/CodeViewer';

function decisionTone(decision: string): 'emerald' | 'rose' | 'amber' | 'neutral' {
  switch (decision.toLowerCase()) {
    case 'allowed':
      return 'emerald';
    case 'denied':
      return 'rose';
    case 'auth_failed':
      return 'amber';
    default:
      return 'neutral';
  }
}

export const AuditLogsPage: React.FC = () => {
  const { clusterId, namespace, timeRange, autoRefresh } = useDashboard();

  const [saFilter, setSaFilter] = useState('');
  const [resourceFilter, setResourceFilter] = useState('');
  const [verbFilter, setVerbFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const limit = 30;

  const eventsQuery = useAuditEvents(
    {
      clusterId,
      namespace: namespace || undefined,
      serviceAccount: saFilter || undefined,
      resource: resourceFilter || undefined,
      verb: verbFilter || undefined,
      decision: decisionFilter || undefined,
      search: search || undefined,
      timeRange,
      limit,
      offset,
    },
    autoRefresh,
  );
  const detailQuery = useAuditEventDetail(selectedId);

  const events = eventsQuery.data?.events ?? [];
  const pagination = eventsQuery.data?.pagination;

  return (
    <div className="flex h-full min-h-0">
      <div className="min-w-0 flex-1 overflow-auto p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileSearch className="h-5 w-5 text-accent" />
            <h1 className="text-lg font-semibold tracking-tight text-fg">Audit Logs</h1>
          </div>
          {pagination && (
            <Badge tone="neutral">{formatNumber(pagination.total)} events</Badge>
          )}
        </div>

        {/* Filters */}
        <Card className="p-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-fg-muted" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setOffset(0);
                }}
                placeholder="Search principal / resource…"
                aria-label="Search audit events"
                className="h-8 w-48 rounded border border-border bg-surface pl-8 pr-2.5 text-xs text-fg"
              />
            </div>
            <input
              type="text"
              value={saFilter}
              onChange={(e) => {
                setSaFilter(e.target.value);
                setOffset(0);
              }}
              placeholder="ServiceAccount"
              aria-label="Filter by ServiceAccount"
              className="h-8 w-36 rounded border border-border bg-surface px-2.5 text-xs text-fg"
            />
            <input
              type="text"
              value={resourceFilter}
              onChange={(e) => {
                setResourceFilter(e.target.value);
                setOffset(0);
              }}
              placeholder="Resource (e.g. pods)"
              aria-label="Filter by resource"
              className="h-8 w-36 rounded border border-border bg-surface px-2.5 text-xs text-fg"
            />
            <select
              aria-label="Filter by verb"
              value={verbFilter}
              onChange={(e) => {
                setVerbFilter(e.target.value);
                setOffset(0);
              }}
              className="h-8 rounded border border-border bg-surface px-2 text-xs text-fg"
            >
              <option value="">All verbs</option>
              {['get', 'list', 'watch', 'create', 'update', 'patch', 'delete'].map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by decision"
              value={decisionFilter}
              onChange={(e) => {
                setDecisionFilter(e.target.value);
                setOffset(0);
              }}
              className="h-8 rounded border border-border bg-surface px-2 text-xs text-fg"
            >
              <option value="">All decisions</option>
              <option value="allowed">Allowed</option>
              <option value="denied">Denied</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>
        </Card>

        {/* Events Table */}
        <Card className="overflow-hidden">
          {eventsQuery.isLoading ? (
            <LoadingState label="Loading normalized audit events…" />
          ) : eventsQuery.isError ? (
            <div className="p-4">
              <ErrorState message={(eventsQuery.error as Error).message} onRetry={() => void eventsQuery.refetch()} />
            </div>
          ) : events.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No audit events matched" description="Try widening the observation window or clearing filters." />
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-border bg-surface-subtle/70 text-[11px] text-fg-muted">
                    <tr>
                      <th className="px-3 py-2 font-medium">Time</th>
                      <th className="px-3 py-2 font-medium">Principal</th>
                      <th className="px-3 py-2 font-medium">Verb</th>
                      <th className="px-3 py-2 font-medium">Target Resource</th>
                      <th className="px-3 py-2 font-medium">Decision</th>
                      <th className="px-3 py-2 font-medium text-right">HTTP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {events.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedId(ev.id)}
                        className={`cursor-pointer hover:bg-surface-subtle/50 ${
                          selectedId === ev.id ? 'bg-accent/10' : ''
                        }`}
                      >
                        <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-fg-muted">
                          {formatTimestamp(ev.observed_at)}
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg">
                          {ev.service_account_namespace && ev.service_account_name
                            ? `sa:${ev.service_account_namespace}/${ev.service_account_name}`
                            : ev.principal_name}
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone="sky">{ev.verb}</Badge>
                        </td>
                        <td className="px-3 py-2 font-mono text-[11px] text-fg">
                          {ev.is_non_resource
                            ? ev.non_resource_url || 'non-resource'
                            : `${ev.target_namespace ? `${ev.target_namespace}/` : ''}${ev.api_group ? `${ev.api_group}/` : ''}${ev.resource}${ev.subresource ? `/${ev.subresource}` : ''}${ev.resource_name ? `/${ev.resource_name}` : ''}`}
                        </td>
                        <td className="px-3 py-2">
                          <Badge tone={decisionTone(ev.authorization_decision)}>{ev.authorization_decision}</Badge>
                        </td>
                        <td className="px-3 py-2 text-right font-mono text-[11px] text-fg-muted">
                          {ev.response_code || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {pagination && (
                <div className="flex items-center justify-between border-t border-border px-3 py-2 text-xs text-fg-muted">
                  <span>
                    Showing {offset + 1}–{Math.min(offset + events.length, pagination.total)} of{' '}
                    {formatNumber(pagination.total)}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      variant="secondary"
                      disabled={offset === 0}
                      onClick={() => setOffset(Math.max(0, offset - limit))}
                    >
                      <ChevronLeft className="h-3.5 w-3.5" />
                      Prev
                    </Button>
                    <Button
                      variant="secondary"
                      disabled={!pagination.has_more}
                      onClick={() => setOffset(offset + limit)}
                    >
                      Next
                      <ChevronRight className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </Card>
      </div>

      {/* Audit Event Sanitized Detail Drawer */}
      {selectedId !== null && (
        <aside className="flex h-full w-full max-w-[480px] shrink-0 flex-col border-l border-border bg-surface-elevated">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <h2 className="font-mono text-sm font-semibold text-fg">Audit Event #{selectedId}</h2>
            <button
              type="button"
              onClick={() => setSelectedId(null)}
              aria-label="Close audit detail drawer"
              className="rounded p-1 text-fg-muted hover:bg-surface-subtle hover:text-fg"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="flex-1 overflow-auto p-4 space-y-3">
            {detailQuery.isLoading ? (
              <LoadingState label="Loading event details…" />
            ) : detailQuery.data?.event ? (
              <>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="rounded border border-border bg-surface p-2">
                    <div className="text-[10px] text-fg-muted">Decision</div>
                    <Badge tone={decisionTone(detailQuery.data.event.authorization_decision)}>
                      {detailQuery.data.event.authorization_decision}
                    </Badge>
                  </div>
                  <div className="rounded border border-border bg-surface p-2">
                    <div className="text-[10px] text-fg-muted">HTTP Status / Stage</div>
                    <div className="font-mono text-fg">
                      {detailQuery.data.event.response_code} · {detailQuery.data.event.stage}
                    </div>
                  </div>
                </div>
                {detailQuery.data.event.authorization_reason && (
                  <div className="rounded border border-border bg-surface p-2.5 text-xs">
                    <div className="text-[10px] text-fg-muted">Authorization Reason</div>
                    <div className="mt-0.5 font-mono text-[11px] text-fg break-words">
                      {detailQuery.data.event.authorization_reason}
                    </div>
                  </div>
                )}
                {detailQuery.data.event.original_event ? (
                  <CodeViewer
                    content={JSON.stringify(detailQuery.data.event.original_event, null, 2)}
                    language="json"
                    title="Sanitized Metadata Audit Event"
                  />
                ) : (
                  <EmptyState title="Raw event expired" description="Raw audit payload retention window elapsed; normalized fields remain available." />
                )}
              </>
            ) : null}
          </div>
        </aside>
      )}
    </div>
  );
};
