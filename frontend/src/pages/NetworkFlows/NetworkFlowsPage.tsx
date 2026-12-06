import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useFlowDetail, useFlows } from '../../hooks/useApi';
import { formatEndpointLabel, formatNumber, formatPort, formatTimestamp } from '../../utils/format';
import { Badge, Button, Card, EmptyState, ErrorState, LoadingState, NoticeBanner } from '../../components/ui/Primitives';
import { CodeViewer } from '../../components/ui/CodeViewer';

const PAGE_SIZE = 30;

const ExpandedFlowRawJson: React.FC<{ flowId: number }> = ({ flowId }) => {
  const detailQuery = useFlowDetail(flowId);
  if (detailQuery.isLoading) return <LoadingState label="Loading original sanitized Hubble event JSON…" className="py-4" />;
  if (detailQuery.isError) {
    return <ErrorState message={(detailQuery.error as Error).message} onRetry={() => void detailQuery.refetch()} />;
  }
  const d = detailQuery.data;
  if (!d) return null;

  return (
    <div className="space-y-2 p-3 bg-surface-subtle/40">
      {!d.raw_event_retained ? (
        <NoticeBanner tone="warning" title="Original Raw Event Aged Out">
          {d.retention_notice || 'Original raw Hubble event JSON is no longer available due to bounded raw event retention (~1h).'}
        </NoticeBanner>
      ) : (
        <CodeViewer
          content={JSON.stringify(d.original_event, null, 2)}
          language="json"
          title={`Sanitized Hubble Event #${d.flow.network_event_id}`}
          maxHeightClass="max-h-72"
        />
      )}
    </div>
  );
};

export const NetworkFlowsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { clusterId, namespace, timeRange, autoRefresh } = useDashboard();

  const [workload, setWorkload] = useState(searchParams.get('workload') || '');
  const [protocol, setProtocol] = useState(searchParams.get('protocol') || '');
  const [verdict, setVerdict] = useState(searchParams.get('verdict') || '');
  const [direction, setDirection] = useState<'INGRESS' | 'EGRESS' | ''>('');
  const [dstPort, setDstPort] = useState('');
  const [search, setSearch] = useState('');
  const [includeReplies, setIncludeReplies] = useState(false);
  const [offset, setOffset] = useState(0);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  useEffect(() => {
    setOffset(0);
  }, [clusterId, namespace, timeRange]);

  const parsedPort = dstPort.trim() === '' ? undefined : Number(dstPort);
  const validPort = parsedPort !== undefined && !Number.isNaN(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : undefined;

  const flowsQuery = useFlows(
    {
      clusterId,
      namespace: namespace || undefined,
      workload: workload.trim() || undefined,
      protocol: protocol || undefined,
      verdict: verdict || undefined,
      direction,
      destinationPort: validPort,
      search: search.trim() || undefined,
      includeReplies,
      timeRange,
      limit: PAGE_SIZE,
      offset,
    },
    autoRefresh,
  );

  const flows = flowsQuery.data?.flows ?? [];
  const pagination = flowsQuery.data?.pagination;

  return (
    <div className="mx-auto max-w-[1600px] space-y-4 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-fg">Network Flow Explorer</h1>
          <p className="text-xs text-fg-muted">
            Individual normalized Hubble observations with server-side pagination and raw sanitized event inspection.
          </p>
        </div>
        {pagination && (
          <Badge tone="neutral">{formatNumber(pagination.total)} matching observations</Badge>
        )}
      </div>

      <NoticeBanner tone="info">
        Each row is a single Hubble flow observation (not a unique TCP session or transferred byte count). Missing fields are rendered as <code className="font-mono">—</code>, distinct from numeric <code className="font-mono">0</code>.
      </NoticeBanner>

      {/* Filters */}
      <Card className="flex flex-wrap items-center gap-2 p-3">
        <div className="relative flex-1 min-w-[180px]">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-muted" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setOffset(0);
            }}
            placeholder="Filter by endpoint key, IP, or drop reason…"
            aria-label="Search network flows"
            className="h-8 w-full rounded border border-border bg-surface pl-8 pr-2 text-xs text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
          />
        </div>

        <input
          type="text"
          value={workload}
          onChange={(e) => {
            setWorkload(e.target.value);
            setOffset(0);
          }}
          placeholder="Workload name"
          aria-label="Filter by workload name"
          className="h-8 w-36 rounded border border-border bg-surface px-2.5 text-xs text-fg placeholder:text-fg-muted"
        />

        <input
          type="number"
          min={0}
          max={65535}
          value={dstPort}
          onChange={(e) => {
            setDstPort(e.target.value);
            setOffset(0);
          }}
          placeholder="Dst port"
          aria-label="Filter by destination port"
          className="h-8 w-24 rounded border border-border bg-surface px-2.5 text-xs text-fg placeholder:text-fg-muted"
        />

        <select
          aria-label="Filter by protocol"
          value={protocol}
          onChange={(e) => {
            setProtocol(e.target.value);
            setOffset(0);
          }}
          className="h-8 rounded border border-border bg-surface px-2 text-xs text-fg"
        >
          <option value="">All protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="SCTP">SCTP</option>
          <option value="ICMP">ICMP</option>
          <option value="ICMPV6">ICMPv6</option>
        </select>

        <select
          aria-label="Filter by verdict"
          value={verdict}
          onChange={(e) => {
            setVerdict(e.target.value);
            setOffset(0);
          }}
          className="h-8 rounded border border-border bg-surface px-2 text-xs text-fg"
        >
          <option value="">All verdicts</option>
          <option value="FORWARDED">FORWARDED</option>
          <option value="DROPPED">DROPPED</option>
        </select>

        <select
          aria-label="Filter by direction"
          value={direction}
          onChange={(e) => {
            setDirection(e.target.value as 'INGRESS' | 'EGRESS' | '');
            setOffset(0);
          }}
          className="h-8 rounded border border-border bg-surface px-2 text-xs text-fg"
        >
          <option value="">All directions</option>
          <option value="EGRESS">EGRESS</option>
          <option value="INGRESS">INGRESS</option>
        </select>

        <label className="flex items-center gap-1.5 text-xs text-fg-muted px-1">
          <input
            type="checkbox"
            checked={includeReplies}
            onChange={(e) => {
              setIncludeReplies(e.target.checked);
              setOffset(0);
            }}
          />
          Replies
        </label>
      </Card>

      {flowsQuery.isLoading && <LoadingState label="Loading normalized Hubble flows…" />}
      {flowsQuery.isError && (
        <ErrorState message={(flowsQuery.error as Error).message} onRetry={() => void flowsQuery.refetch()} />
      )}

      {!flowsQuery.isLoading && !flowsQuery.isError && flows.length === 0 && (
        <EmptyState
          title="No flow observations found for the selected criteria"
          description="Individual normalized flows are retained for ~2 hours on the local PVC. Widen filters or select a recent time window."
        />
      )}

      {flows.length > 0 && (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead className="border-b border-border bg-surface-subtle/70 text-fg-muted">
                <tr>
                  <th className="w-7 px-2 py-2" />
                  <th className="px-2.5 py-2 font-medium">Timestamp (UTC)</th>
                  <th className="px-2.5 py-2 font-medium">Source Endpoint</th>
                  <th className="px-2.5 py-2 font-medium">Destination Endpoint</th>
                  <th className="px-2.5 py-2 font-medium text-right">Src Port</th>
                  <th className="px-2.5 py-2 font-medium text-right">Dst Port</th>
                  <th className="px-2.5 py-2 font-medium">Proto</th>
                  <th className="px-2.5 py-2 font-medium">Verdict</th>
                  <th className="px-2.5 py-2 font-medium">Direction</th>
                  <th className="px-2.5 py-2 font-medium">Reply</th>
                  <th className="px-2.5 py-2 font-medium">Node</th>
                  <th className="px-2.5 py-2 font-medium">Drop Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border font-mono">
                {flows.map((f) => {
                  const isOpen = expandedId === f.id;
                  return (
                    <React.Fragment key={f.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : f.id)}
                        className="cursor-pointer hover:bg-surface-subtle/50"
                      >
                        <td className="px-2 py-1.5 text-fg-muted">
                          {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-fg-muted">
                          {formatTimestamp(f.observed_at)}
                        </td>
                        <td className="px-2.5 py-1.5 text-fg" title={f.src_endpoint_key}>
                          <div className="max-w-[210px] truncate">{formatEndpointLabel(f.src_endpoint_key)}</div>
                          <div className="text-[10px] text-fg-muted">{f.src_ip || '—'}</div>
                        </td>
                        <td className="px-2.5 py-1.5 text-fg" title={f.dst_endpoint_key}>
                          <div className="max-w-[210px] truncate">{formatEndpointLabel(f.dst_endpoint_key)}</div>
                          <div className="text-[10px] text-fg-muted">{f.dst_ip || '—'}</div>
                        </td>
                        <td className="px-2.5 py-1.5 text-right text-fg-muted">{formatPort(f.src_port)}</td>
                        <td className="px-2.5 py-1.5 text-right text-fg">{formatPort(f.dst_port)}</td>
                        <td className="px-2.5 py-1.5">{f.protocol || '—'}</td>
                        <td className="px-2.5 py-1.5">
                          <Badge tone={f.verdict === 'DROPPED' ? 'rose' : 'emerald'}>{f.verdict}</Badge>
                        </td>
                        <td className="px-2.5 py-1.5 text-fg-muted">{f.traffic_direction || '—'}</td>
                        <td className="px-2.5 py-1.5">
                          <Badge
                            tone={
                              f.reply_status === 'reply'
                                ? 'sky'
                                : f.reply_status === 'unknown'
                                  ? 'amber'
                                  : 'neutral'
                            }
                          >
                            {f.reply_status || 'unknown'}
                          </Badge>
                        </td>
                        <td className="px-2.5 py-1.5 text-fg-muted">{f.node_name || '—'}</td>
                        <td className="px-2.5 py-1.5 text-rose-500">{f.drop_reason || '—'}</td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td colSpan={12} className="p-0 border-b border-border">
                            <ExpandedFlowRawJson flowId={f.id} />
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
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
                Showing {offset + 1}–{offset + flows.length} of {formatNumber(pagination.total)}
              </span>
              <Button disabled={!pagination.has_more} onClick={() => setOffset((o) => o + PAGE_SIZE)}>
                Next
              </Button>
            </div>
          )}
        </Card>
      )}
    </div>
  );
};
