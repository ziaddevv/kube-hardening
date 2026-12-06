import React, { useState } from 'react';
import { ArrowRight, Globe, ShieldAlert, X } from 'lucide-react';
import { useEdgeDetail, useEdgeFlows } from '../../hooks/useApi';
import type { TimeRangeSelection } from '../../types/api';
import {
  formatNumber,
  formatPort,
  formatTimestamp,
  resolutionLabel,
} from '../../utils/format';
import { Badge, Button, EmptyState, ErrorState, KeyValueGrid, LoadingState, NoticeBanner } from '../ui/Primitives';

interface EdgeInspectionPanelProps {
  edgeId: string;
  timeRange: TimeRangeSelection;
  autoRefresh: boolean;
  onClose: () => void;
  onSelectWorkload?: (workloadId: string) => void;
}

export const EdgeInspectionPanel: React.FC<EdgeInspectionPanelProps> = ({
  edgeId,
  timeRange,
  autoRefresh,
  onClose,
  onSelectWorkload,
}) => {
  const [flowsOffset, setFlowsOffset] = useState(0);
  const [verdictFilter, setVerdictFilter] = useState<string>('');

  const detailQuery = useEdgeDetail(edgeId, timeRange, autoRefresh);
  const flowsQuery = useEdgeFlows(
    edgeId,
    { timeRange, limit: 20, offset: flowsOffset, verdict: verdictFilter || undefined },
    true,
  );

  const edge = detailQuery.data?.edge;
  const src = detailQuery.data?.source_node;
  const dst = detailQuery.data?.target_node;

  return (
    <aside
      aria-label="Communication edge inspection panel"
      className="flex h-full w-full max-w-[540px] flex-col border-l border-border bg-surface-elevated"
    >
      <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
        <div className="min-w-0">
          <div className="text-[11px] font-medium uppercase tracking-wide text-fg-muted">
            Observed Communication Edge
          </div>
          {src && dst ? (
            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
              {src.workload_id && onSelectWorkload ? (
                <button
                  type="button"
                  onClick={() => onSelectWorkload(src.workload_id!)}
                  className="text-accent hover:underline"
                >
                  {src.name}
                </button>
              ) : (
                <span>{src.name}</span>
              )}
              <ArrowRight className="h-3.5 w-3.5 text-fg-muted" />
              {dst.workload_id && onSelectWorkload ? (
                <button
                  type="button"
                  onClick={() => onSelectWorkload(dst.workload_id!)}
                  className="text-accent hover:underline"
                >
                  {dst.name}
                </button>
              ) : (
                <span>{dst.name}</span>
              )}
            </div>
          ) : (
            <div className="mt-0.5 truncate font-mono text-xs text-fg">{edgeId}</div>
          )}
        </div>
        <Button variant="ghost" onClick={onClose} aria-label="Close edge inspection panel">
          <X className="h-4 w-4" />
        </Button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4">
        {detailQuery.isLoading && <LoadingState label="Loading edge telemetry…" />}
        {detailQuery.isError && (
          <ErrorState
            message={(detailQuery.error as Error).message}
            onRetry={() => void detailQuery.refetch()}
          />
        )}

        {detailQuery.data && edge && src && dst && (
          <>
            <NoticeBanner tone="info">
              {detailQuery.data.notice}
            </NoticeBanner>

            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="sky">
                {edge.protocol} / Port {formatPort(edge.destination_port)}
              </Badge>
              <Badge tone={resolutionLabel(detailQuery.data.observation_window.resolution).tone}>
                {resolutionLabel(detailQuery.data.observation_window.resolution).label}
              </Badge>
              {edge.is_external && (
                <Badge tone="violet">
                  <Globe className="h-3 w-3" /> External
                </Badge>
              )}
              {edge.cross_namespace && <Badge tone="sky">Cross-Namespace</Badge>}
              {edge.has_uncertain_origin && <Badge tone="amber">Uncertain Identity</Badge>}
            </div>

            <KeyValueGrid
              items={[
                { label: 'Source Endpoint', value: src.id, mono: true },
                { label: 'Destination Endpoint', value: dst.id, mono: true },
                { label: 'Source Namespace', value: src.namespace || '—', mono: true },
                { label: 'Destination Namespace', value: dst.namespace || '—', mono: true },
                { label: 'Transport Protocol', value: edge.protocol, mono: true },
                { label: 'Destination Port', value: formatPort(edge.destination_port), mono: true },
                { label: 'First Observed', value: formatTimestamp(edge.first_seen), mono: true },
                { label: 'Last Observed', value: formatTimestamp(edge.last_seen), mono: true },
              ]}
            />

            {/* Observation Counts */}
            <div className="grid grid-cols-2 gap-2.5">
              <div className="rounded-md border border-border bg-surface-subtle/50 p-3">
                <div className="text-[11px] text-fg-muted">Forwarded Observations</div>
                <div className="mt-0.5 text-lg font-bold text-emerald-600 dark:text-emerald-400">
                  {formatNumber(edge.forwarded_observations)}
                </div>
                <div className="text-[10px] text-fg-muted">Not a unique TCP session count</div>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle/50 p-3">
                <div className="text-[11px] text-fg-muted">Dropped Observations</div>
                <div className="mt-0.5 text-lg font-bold text-rose-600 dark:text-rose-400">
                  {formatNumber(edge.dropped_observations)}
                </div>
                <div className="text-[10px] text-fg-muted">Not by itself a confirmed attack</div>
              </div>
            </div>

            {/* Drop Reasons */}
            {edge.drop_reasons && Object.keys(edge.drop_reasons).length > 0 && (
              <div className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-rose-700 dark:text-rose-300">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Observed Drop Reasons
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(edge.drop_reasons).map(([reason, count]) => (
                    <Badge key={reason} tone="rose" className="font-mono">
                      {reason}: {formatNumber(count)}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            {/* External Endpoint IP & DNS Evidence (explicitly separated) */}
            {edge.is_external && (
              <div className="rounded-md border border-border bg-surface-subtle/40 p-3 space-y-1.5 text-xs">
                <div className="font-semibold text-fg">External Destination Evidence</div>
                <div>
                  <span className="text-fg-muted">Observed IP: </span>
                  <span className="font-mono text-fg">{dst.external_ip || '—'}</span>
                </div>
                <div>
                  <span className="text-fg-muted">Observed DNS Names: </span>
                  {edge.observed_dns_names && edge.observed_dns_names.length > 0 ? (
                    <span className="font-mono text-fg">{edge.observed_dns_names.join(', ')}</span>
                  ) : (
                    <span className="text-fg-muted italic">
                      None observed (Hubble runs at L3/L4 without DNS proxy; domains are never inferred from IPs)
                    </span>
                  )}
                </div>
              </div>
            )}

            {/* Individual Flow Observations */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-semibold text-fg">Related Individual Observations</div>
                <select
                  aria-label="Filter edge flows by verdict"
                  value={verdictFilter}
                  onChange={(e) => {
                    setVerdictFilter(e.target.value);
                    setFlowsOffset(0);
                  }}
                  className="h-7 rounded border border-border bg-surface px-2 text-xs text-fg"
                >
                  <option value="">All verdicts</option>
                  <option value="FORWARDED">FORWARDED</option>
                  <option value="DROPPED">DROPPED</option>
                </select>
              </div>

              {flowsQuery.isLoading && <LoadingState label="Loading edge flow observations…" />}
              {flowsQuery.data && flowsQuery.data.flows.length === 0 && (
                <EmptyState
                  title="No individual flow records retained for this window"
                  description={
                    detailQuery.data.observation_window.resolution !== 'exact_flows'
                      ? 'This edge is backed by 5-minute aggregated buckets; individual normalized/raw flows older than the ~2h retention horizon have already been pruned.'
                      : 'No matching flow observations were returned for the selected filters.'
                  }
                />
              )}
              {flowsQuery.data && flowsQuery.data.flows.length > 0 && (
                <>
                  <div className="overflow-x-auto rounded-md border border-border">
                    <table className="w-full text-left text-[11px]">
                      <thead className="border-b border-border bg-surface-subtle text-fg-muted">
                        <tr>
                          <th className="px-2 py-1.5 font-medium">Time (UTC)</th>
                          <th className="px-2 py-1.5 font-medium">Src IP:Port</th>
                          <th className="px-2 py-1.5 font-medium">Dst IP:Port</th>
                          <th className="px-2 py-1.5 font-medium">Verdict</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border font-mono">
                        {flowsQuery.data.flows.map((f) => (
                          <tr key={f.id}>
                            <td className="whitespace-nowrap px-2 py-1.5 text-fg-muted">
                              {f.observed_at.slice(11, 19)}
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5">
                              {f.src_ip || '—'}:{formatPort(f.src_port)}
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5">
                              {f.dst_ip || '—'}:{formatPort(f.dst_port)}
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5">
                              <Badge tone={f.verdict === 'DROPPED' ? 'rose' : 'emerald'}>
                                {f.verdict}
                              </Badge>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="flex items-center justify-between text-xs">
                    <Button
                      disabled={flowsOffset === 0}
                      onClick={() => setFlowsOffset((o) => Math.max(0, o - 20))}
                    >
                      Previous
                    </Button>
                    <span className="font-mono text-[11px] text-fg-muted">
                      {flowsOffset + 1}–{flowsOffset + flowsQuery.data.flows.length} of{' '}
                      {formatNumber(flowsQuery.data.pagination.total)}
                    </span>
                    <Button
                      disabled={!flowsQuery.data.pagination.has_more}
                      onClick={() => setFlowsOffset((o) => o + 20)}
                    >
                      Next
                    </Button>
                  </div>
                </>
              )}
            </div>
          </>
        )}
      </div>
    </aside>
  );
};
