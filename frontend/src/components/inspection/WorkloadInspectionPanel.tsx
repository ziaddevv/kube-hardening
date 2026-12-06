import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Box,
  Check,
  Code2,
  Copy,
  FileJson,
  History,
  Network,
  Shield,
  Sparkles,
  X,
} from 'lucide-react';
import {
  useWorkloadConfiguration,
  useWorkloadConfigurationYaml,
  useWorkloadConnections,
  useWorkloadDetail,
  useWorkloadFlows,
  useWorkloadPolicies,
  useWorkloadSecurityContext,
} from '../../hooks/useApi';
import type { TimeRangeSelection } from '../../types/api';
import { cn } from '../../utils/cn';
import {
  formatEndpointLabel,
  formatNumber,
  formatPort,
  formatTimestamp,
  resolutionLabel,
} from '../../utils/format';
import { Badge, Button, EmptyState, ErrorState, KeyValueGrid, LoadingState, NoticeBanner } from '../ui/Primitives';
import { CodeViewer } from '../ui/CodeViewer';
import { ConfigurationHistoryView } from './ConfigurationHistoryView';
import { WorkloadHardeningTab } from './WorkloadHardeningTab';

export type WorkloadTab = 'overview' | 'communication' | 'configuration' | 'history' | 'flows' | 'policies' | 'context' | 'hardening';

interface WorkloadInspectionPanelProps {
  workloadId: string;
  timeRange: TimeRangeSelection;
  autoRefresh: boolean;
  initialTab?: WorkloadTab;
  onClose: () => void;
  onSelectWorkloadByKey?: (endpointKey: string) => void;
  onSelectEdge?: (edgeId: string) => void;
}

const TABS: Array<{ id: WorkloadTab; label: string; icon: React.FC<{ className?: string }> }> = [
  { id: 'overview', label: 'Overview', icon: Box },
  { id: 'communication', label: 'Comm', icon: Network },
  { id: 'configuration', label: 'Config', icon: Code2 },
  { id: 'history', label: 'History', icon: History },
  { id: 'flows', label: 'Flows', icon: Activity },
  { id: 'policies', label: 'Policies', icon: Shield },
  { id: 'context', label: 'Security Context', icon: FileJson },
  { id: 'hardening', label: 'Hardening', icon: Sparkles },
];

export const WorkloadInspectionPanel: React.FC<WorkloadInspectionPanelProps> = ({
  workloadId,
  timeRange,
  autoRefresh,
  initialTab = 'overview',
  onClose,
  onSelectWorkloadByKey,
  onSelectEdge,
}) => {
  const [activeTab, setActiveTab] = useState<WorkloadTab>(initialTab);
  const [configFormat, setConfigFormat] = useState<'yaml' | 'json'>('yaml');
  const [flowsOffset, setFlowsOffset] = useState(0);
  const [includeReplies, setIncludeReplies] = useState(false);
  const [copiedContext, setCopiedContext] = useState(false);

  const detailQuery = useWorkloadDetail(workloadId, timeRange, autoRefresh);
  const commQuery = useWorkloadConnections(workloadId, timeRange, autoRefresh);
  const cfgJsonQuery = useWorkloadConfiguration(workloadId, activeTab === 'configuration' && configFormat === 'json');
  const cfgYamlQuery = useWorkloadConfigurationYaml(workloadId, activeTab === 'configuration' && configFormat === 'yaml');
  const flowsQuery = useWorkloadFlows(
    workloadId,
    { timeRange, limit: 25, offset: flowsOffset, includeReplies },
    activeTab === 'flows',
  );
  const policiesQuery = useWorkloadPolicies(workloadId, activeTab === 'policies');
  const secCtxQuery = useWorkloadSecurityContext(workloadId, timeRange, activeTab === 'context');

  const wl = detailQuery.data?.workload;
  const resourceId = wl?.controller_uid ? `${wl.cluster_id}:${wl.controller_uid}` : null;

  const containerImages = useMemo(() => {
    const imgs = new Set<string>();
    for (const p of detailQuery.data?.associated_pods ?? []) {
      for (const c of p.containers ?? []) {
        if (c.image) imgs.add(c.image);
      }
    }
    return Array.from(imgs);
  }, [detailQuery.data?.associated_pods]);

  const handleCopyContext = async () => {
    if (!secCtxQuery.data) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(secCtxQuery.data, null, 2));
      setCopiedContext(true);
      setTimeout(() => setCopiedContext(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <aside
      aria-label="Workload inspection panel"
      className="flex h-full w-full max-w-[560px] flex-col border-l border-border bg-surface-elevated"
    >
      {/* Panel Header */}
      <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <h2 className="truncate text-sm font-semibold text-fg">
              {wl ? wl.name : workloadId}
            </h2>
            {wl && <Badge tone="sky">{wl.kind}</Badge>}
            {wl && (
              <Badge tone={wl.status === 'active' ? 'emerald' : 'rose'}>
                {wl.status}
              </Badge>
            )}
          </div>
          {wl && (
            <div className="mt-0.5 flex items-center gap-2 font-mono text-[11px] text-fg-muted">
              <span>ns/{wl.namespace}</span>
              <span>·</span>
              <span>{wl.id}</span>
            </div>
          )}
        </div>
        <Button variant="ghost" onClick={onClose} aria-label="Close inspection panel">
          <X className="h-4 w-4" />
        </Button>
      </div>

      {/* Tabs */}
      <div role="tablist" className="flex items-center gap-0.5 overflow-x-auto border-b border-border px-2 pt-1.5">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            role="tab"
            type="button"
            aria-selected={activeTab === id}
            onClick={() => setActiveTab(id)}
            className={cn(
              'flex shrink-0 items-center gap-1.5 border-b-2 px-2.5 py-1.5 text-xs font-medium transition-colors',
              activeTab === id
                ? 'border-accent text-accent'
                : 'border-transparent text-fg-muted hover:text-fg',
            )}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </div>

      {/* Tab Body */}
      <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4">
        {detailQuery.isLoading && <LoadingState label="Loading workload details…" />}
        {detailQuery.isError && (
          <ErrorState
            message={(detailQuery.error as Error).message}
            onRetry={() => void detailQuery.refetch()}
          />
        )}

        {/* 1. OVERVIEW TAB */}
        {activeTab === 'overview' && detailQuery.data && (
          <div className="space-y-4">
            <KeyValueGrid
              items={[
                { label: 'Workload Name', value: detailQuery.data.workload.name },
                { label: 'Namespace', value: detailQuery.data.workload.namespace, mono: true },
                { label: 'Resource Kind', value: detailQuery.data.workload.kind },
                { label: 'Status', value: detailQuery.data.workload.status },
                { label: 'Controller UID', value: detailQuery.data.workload.controller_uid || '—', mono: true },
                { label: 'Stable ID', value: detailQuery.data.workload.id, mono: true },
                { label: 'First Observed', value: formatTimestamp(detailQuery.data.workload.first_observed_at), mono: true },
                { label: 'Last Observed', value: formatTimestamp(detailQuery.data.workload.last_observed_at), mono: true },
              ]}
            />

            {/* Communication Summary */}
            <div className="rounded-md border border-border bg-surface-subtle/40 p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-fg">Observed Window Summary</span>
                <Badge tone={resolutionLabel(detailQuery.data.observation_window.resolution).tone}>
                  {resolutionLabel(detailQuery.data.observation_window.resolution).label}
                </Badge>
              </div>
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="rounded border border-border bg-surface-elevated p-2">
                  <div className="text-sm font-bold text-fg">
                    {formatNumber(detailQuery.data.communication_summary.inbound_relationships)}
                  </div>
                  <div className="text-[10px] text-fg-muted">Inbound peers</div>
                </div>
                <div className="rounded border border-border bg-surface-elevated p-2">
                  <div className="text-sm font-bold text-fg">
                    {formatNumber(detailQuery.data.communication_summary.outbound_relationships)}
                  </div>
                  <div className="text-[10px] text-fg-muted">Outbound peers</div>
                </div>
                <div className="rounded border border-border bg-surface-elevated p-2">
                  <div className="text-sm font-bold text-fg">
                    {formatNumber(detailQuery.data.communication_summary.external_destinations)}
                  </div>
                  <div className="text-[10px] text-fg-muted">External targets</div>
                </div>
              </div>
              <div className="flex items-center justify-between text-[11px] text-fg-muted pt-1">
                <span>
                  Forwarded obs: <strong className="text-fg">{formatNumber(detailQuery.data.communication_summary.forwarded_observations)}</strong>
                </span>
                <span>
                  Dropped obs: <strong className="text-rose-500">{formatNumber(detailQuery.data.communication_summary.dropped_observations)}</strong>
                </span>
                <span>
                  Candidate policies: <strong className="text-fg">{detailQuery.data.candidate_policy_count}</strong>
                </span>
              </div>
            </div>

            {/* Labels */}
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-fg">Labels</div>
              {detailQuery.data.workload.labels && Object.keys(detailQuery.data.workload.labels).length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(detailQuery.data.workload.labels).map(([k, v]) => (
                    <Badge key={k} tone="neutral" className="font-mono text-[10px]">
                      {k}={v}
                    </Badge>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-fg-muted">No labels recorded.</div>
              )}
            </div>

            {/* Container Images */}
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-fg">Container Images ({containerImages.length})</div>
              {containerImages.length > 0 ? (
                <ul className="space-y-1">
                  {containerImages.map((img) => (
                    <li key={img} className="truncate rounded border border-border bg-surface-subtle/50 px-2 py-1 font-mono text-[11px] text-fg">
                      {img}
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="text-xs text-fg-muted">No container images observed on active pods.</div>
              )}
            </div>

            {/* Associated Pods */}
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-fg">
                Associated Pods ({detailQuery.data.associated_pods.length})
              </div>
              {detailQuery.data.associated_pods.length > 0 ? (
                <div className="divide-y divide-border rounded-md border border-border">
                  {detailQuery.data.associated_pods.map((p) => (
                    <div key={p.uid} className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs">
                      <div className="min-w-0">
                        <div className="truncate font-mono text-[11px] font-medium text-fg">{p.name}</div>
                        <div className="font-mono text-[10px] text-fg-muted">
                          IP: {p.pod_ip || '—'} · Node: {p.node_name || '—'}
                        </div>
                      </div>
                      <Badge tone={p.deleted_at ? 'rose' : p.phase === 'Running' ? 'emerald' : 'amber'}>
                        {p.deleted_at ? 'Deleted' : p.phase || 'Unknown'}
                      </Badge>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-fg-muted">No associated Pods found in inventory.</div>
              )}
            </div>

            {/* Candidate Services */}
            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-fg">
                Candidate Services ({detailQuery.data.candidate_services.length})
              </div>
              {detailQuery.data.candidate_services.length > 0 ? (
                <div className="divide-y divide-border rounded-md border border-border">
                  {detailQuery.data.candidate_services.map((svc) => (
                    <div key={svc.uid} className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs">
                      <div className="min-w-0">
                        <div className="font-mono text-[11px] font-medium text-fg">{svc.name}</div>
                        <div className="font-mono text-[10px] text-fg-muted">
                          {svc.type || 'Service'} · ClusterIP {svc.cluster_ip || '—'}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-fg-muted">No matching Kubernetes Services discovered.</div>
              )}
            </div>
          </div>
        )}

        {/* 2. COMMUNICATION TAB */}
        {activeTab === 'communication' && (
          <div className="space-y-4">
            {commQuery.isLoading && <LoadingState label="Loading communication relationships…" />}
            {commQuery.isError && (
              <ErrorState message={(commQuery.error as Error).message} onRetry={() => void commQuery.refetch()} />
            )}
            {commQuery.data && (
              <>
                <NoticeBanner tone="info">
                  {commQuery.data.notice} Observed communication is not proof of least-privilege authorization.
                </NoticeBanner>

                {/* Outbound */}
                <div className="space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-fg">
                    <ArrowUpRight className="h-3.5 w-3.5 text-sky-500" />
                    Outbound ({commQuery.data.outbound.length})
                  </div>
                  {commQuery.data.outbound.length === 0 ? (
                    <div className="text-xs text-fg-muted">No outbound observations in this window.</div>
                  ) : (
                    <div className="divide-y divide-border rounded-md border border-border">
                      {commQuery.data.outbound.map((edge) => (
                        <div key={edge.id} className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs hover:bg-surface-subtle/50">
                          <div className="min-w-0 flex-1">
                            <button
                              type="button"
                              onClick={() => onSelectWorkloadByKey?.(edge.target)}
                              className="truncate text-left font-mono text-[11px] font-medium text-accent hover:underline"
                            >
                              {formatEndpointLabel(edge.target)}
                            </button>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-fg-muted">
                              <span className="font-mono">{edge.protocol}/{formatPort(edge.destination_port)}</span>
                              {edge.is_external && <Badge tone="violet">External</Badge>}
                              {edge.cross_namespace && <Badge tone="sky">Cross-NS</Badge>}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <div className="text-right font-mono text-[11px]">
                              <div className="text-emerald-600 dark:text-emerald-400">{formatNumber(edge.forwarded_observations)} fwd</div>
                              {edge.dropped_observations > 0 && (
                                <div className="text-rose-500">{formatNumber(edge.dropped_observations)} drop</div>
                              )}
                            </div>
                            {onSelectEdge && (
                              <Button variant="ghost" onClick={() => onSelectEdge(edge.id)}>
                                Inspect
                              </Button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Inbound */}
                <div className="space-y-1.5">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-fg">
                    <ArrowDownLeft className="h-3.5 w-3.5 text-emerald-500" />
                    Inbound ({commQuery.data.inbound.length})
                  </div>
                  {commQuery.data.inbound.length === 0 ? (
                    <div className="text-xs text-fg-muted">No inbound observations in this window.</div>
                  ) : (
                    <div className="divide-y divide-border rounded-md border border-border">
                      {commQuery.data.inbound.map((edge) => (
                        <div key={edge.id} className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs hover:bg-surface-subtle/50">
                          <div className="min-w-0 flex-1">
                            <button
                              type="button"
                              onClick={() => onSelectWorkloadByKey?.(edge.source)}
                              className="truncate text-left font-mono text-[11px] font-medium text-accent hover:underline"
                            >
                              {formatEndpointLabel(edge.source)}
                            </button>
                            <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-fg-muted">
                              <span className="font-mono">{edge.protocol}/{formatPort(edge.destination_port)}</span>
                              {edge.cross_namespace && <Badge tone="sky">Cross-NS</Badge>}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <div className="text-right font-mono text-[11px]">
                              <div className="text-emerald-600 dark:text-emerald-400">{formatNumber(edge.forwarded_observations)} fwd</div>
                              {edge.dropped_observations > 0 && (
                                <div className="text-rose-500">{formatNumber(edge.dropped_observations)} drop</div>
                              )}
                            </div>
                            {onSelectEdge && (
                              <Button variant="ghost" onClick={() => onSelectEdge(edge.id)}>
                                Inspect
                              </Button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        )}

        {/* 3. CONFIGURATION TAB */}
        {activeTab === 'configuration' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs text-fg-muted">
                Sanitized Kubernetes controller manifest (Secrets &amp; sensitive env values redacted).
              </div>
              <div className="flex items-center gap-1">
                <Button variant={configFormat === 'yaml' ? 'primary' : 'secondary'} onClick={() => setConfigFormat('yaml')}>
                  YAML
                </Button>
                <Button variant={configFormat === 'json' ? 'primary' : 'secondary'} onClick={() => setConfigFormat('json')}>
                  JSON
                </Button>
              </div>
            </div>

            {configFormat === 'yaml' ? (
              cfgYamlQuery.isLoading ? (
                <LoadingState label="Loading YAML configuration…" />
              ) : cfgYamlQuery.isError ? (
                <ErrorState message={(cfgYamlQuery.error as Error).message} onRetry={() => void cfgYamlQuery.refetch()} />
              ) : (
                <CodeViewer
                  content={cfgYamlQuery.data || ''}
                  language="yaml"
                  title={wl ? `${wl.kind}/${wl.name}` : 'Configuration'}
                />
              )
            ) : cfgJsonQuery.isLoading ? (
              <LoadingState label="Loading JSON configuration…" />
            ) : cfgJsonQuery.isError ? (
              <ErrorState message={(cfgJsonQuery.error as Error).message} onRetry={() => void cfgJsonQuery.refetch()} />
            ) : (
              <CodeViewer
                content={JSON.stringify(cfgJsonQuery.data?.configuration ?? {}, null, 2)}
                language="json"
                title={wl ? `${wl.kind}/${wl.name}` : 'Configuration'}
              />
            )}
          </div>
        )}

        {/* 4. CONFIGURATION HISTORY TAB */}
        {activeTab === 'history' && (
          <ConfigurationHistoryView resourceId={resourceId} currentResource={cfgJsonQuery.data?.configuration} />
        )}

        {/* 5. NETWORK FLOWS TAB */}
        {activeTab === 'flows' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2 text-xs">
              <label className="flex items-center gap-1.5 text-fg-muted">
                <input
                  type="checkbox"
                  checked={includeReplies}
                  onChange={(e) => {
                    setIncludeReplies(e.target.checked);
                    setFlowsOffset(0);
                  }}
                />
                Include reply packets
              </label>
              {flowsQuery.data && (
                <span className="font-mono text-[11px] text-fg-muted">
                  {formatNumber(flowsQuery.data.pagination.total)} total observations
                </span>
              )}
            </div>

            {flowsQuery.isLoading && <LoadingState label="Loading workload observations…" />}
            {flowsQuery.isError && (
              <ErrorState message={(flowsQuery.error as Error).message} onRetry={() => void flowsQuery.refetch()} />
            )}
            {flowsQuery.data && flowsQuery.data.flows.length === 0 && (
              <EmptyState
                title="No retained flow observations in this window"
                description="Individual normalized flows are retained for ~2 hours on the local 2 GiB PVC. Older windows may only be available in aggregated 5-minute buckets."
              />
            )}
            {flowsQuery.data && flowsQuery.data.flows.length > 0 && (
              <>
                <div className="overflow-x-auto rounded-md border border-border">
                  <table className="w-full text-left text-[11px]">
                    <thead className="border-b border-border bg-surface-subtle text-fg-muted">
                      <tr>
                        <th className="px-2 py-1.5 font-medium">Time (UTC)</th>
                        <th className="px-2 py-1.5 font-medium">Source → Target</th>
                        <th className="px-2 py-1.5 font-medium">Proto/Port</th>
                        <th className="px-2 py-1.5 font-medium">Verdict</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border font-mono">
                      {flowsQuery.data.flows.map((f) => (
                        <tr key={f.id} className="hover:bg-surface-subtle/40">
                          <td className="whitespace-nowrap px-2 py-1.5 text-fg-muted">
                            {f.observed_at.slice(11, 19)}
                          </td>
                          <td className="px-2 py-1.5 text-fg">
                            <div className="truncate max-w-[200px]" title={`${f.src_endpoint_key} → ${f.dst_endpoint_key}`}>
                              {formatEndpointLabel(f.src_endpoint_key)} → {formatEndpointLabel(f.dst_endpoint_key)}
                            </div>
                          </td>
                          <td className="whitespace-nowrap px-2 py-1.5">
                            {f.protocol}/{formatPort(f.dst_port)}
                          </td>
                          <td className="whitespace-nowrap px-2 py-1.5">
                            <Badge tone={f.verdict === 'DROPPED' ? 'rose' : 'emerald'}>{f.verdict}</Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="flex items-center justify-between text-xs">
                  <Button
                    disabled={flowsOffset === 0}
                    onClick={() => setFlowsOffset((o) => Math.max(0, o - 25))}
                  >
                    Previous
                  </Button>
                  <span className="font-mono text-[11px] text-fg-muted">
                    Showing {flowsOffset + 1}–{flowsOffset + flowsQuery.data.flows.length} of{' '}
                    {formatNumber(flowsQuery.data.pagination.total)}
                  </span>
                  <Button
                    disabled={!flowsQuery.data.pagination.has_more}
                    onClick={() => setFlowsOffset((o) => o + 25)}
                  >
                    Next
                  </Button>
                </div>
              </>
            )}
          </div>
        )}

        {/* 6. POLICIES TAB */}
        {activeTab === 'policies' && (
          <div className="space-y-3">
            {policiesQuery.isLoading && <LoadingState label="Loading candidate policies…" />}
            {policiesQuery.isError && (
              <ErrorState message={(policiesQuery.error as Error).message} onRetry={() => void policiesQuery.refetch()} />
            )}
            {policiesQuery.data && (
              <>
                <NoticeBanner tone="warning" title="Candidate Associations Only">
                  {policiesQuery.data.candidate_association_notice}
                </NoticeBanner>

                {policiesQuery.data.candidate_policies.length === 0 ? (
                  <EmptyState
                    title="No candidate network policies found"
                    description="No NetworkPolicy, CiliumNetworkPolicy, or CiliumClusterwideNetworkPolicy objects currently match this workload's namespace/selector hints."
                  />
                ) : (
                  <div className="space-y-2">
                    {policiesQuery.data.candidate_policies.map((pol) => (
                      <div key={pol.uid} className="rounded-md border border-border p-3 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-semibold text-fg">{pol.name}</span>
                          <div className="flex items-center gap-1">
                            <Badge tone="violet">{pol.kind}</Badge>
                            {pol.selector_match_hint && <Badge tone="amber">Selector Hint</Badge>}
                          </div>
                        </div>
                        {pol.policy_spec !== undefined && (
                          <CodeViewer
                            content={JSON.stringify(pol.policy_spec, null, 2)}
                            language="json"
                            maxHeightClass="max-h-56"
                          />
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {/* 7. SECURITY CONTEXT & ANL TAB */}
        {activeTab === 'context' && (
          <div className="space-y-3">
            {secCtxQuery.isLoading && <LoadingState label="Loading Aggregated Network Logs & Security Context…" />}
            {secCtxQuery.isError && (
              <ErrorState message={(secCtxQuery.error as Error).message} onRetry={() => void secCtxQuery.refetch()} />
            )}
            {secCtxQuery.data && (
              <>
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-fg">
                    KubeGuard-Inspired Security Context (Schema {secCtxQuery.data.schema_version})
                  </div>
                  <Button variant="secondary" onClick={handleCopyContext}>
                    {copiedContext ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedContext ? 'Copied JSON' : 'Copy Context JSON'}
                  </Button>
                </div>

                <NoticeBanner tone="info" title="Research Context Bundle (No AI Execution in Phase 5)">
                  {secCtxQuery.data.aggregated_network_logs.caveat}
                </NoticeBanner>

                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="rounded border border-border p-2.5">
                    <div className="text-[11px] text-fg-muted">ANL Outbound (Internal)</div>
                    <div className="text-base font-bold text-fg">
                      {secCtxQuery.data.aggregated_network_logs.outbound?.length ?? 0}
                    </div>
                  </div>
                  <div className="rounded border border-border p-2.5">
                    <div className="text-[11px] text-fg-muted">ANL Inbound (Internal)</div>
                    <div className="text-base font-bold text-fg">
                      {secCtxQuery.data.aggregated_network_logs.inbound?.length ?? 0}
                    </div>
                  </div>
                  <div className="rounded border border-border p-2.5">
                    <div className="text-[11px] text-fg-muted">External Destinations</div>
                    <div className="text-base font-bold text-fg">
                      {secCtxQuery.data.aggregated_network_logs.external_destinations?.length ?? 0}
                    </div>
                  </div>
                  <div className="rounded border border-border p-2.5">
                    <div className="text-[11px] text-fg-muted">Dropped Attempts</div>
                    <div className="text-base font-bold text-rose-500">
                      {secCtxQuery.data.aggregated_network_logs.dropped_attempts?.length ?? 0}
                    </div>
                  </div>
                </div>

                <CodeViewer
                  content={JSON.stringify(secCtxQuery.data, null, 2)}
                  language="json"
                  title="WorkloadSecurityContext + AggregatedNetworkLog"
                  maxHeightClass="max-h-[400px]"
                />
              </>
            )}
          </div>
        )}

        {/* 8. AI SECURITY HARDENING TAB (Phase 6 — Advisory Only) */}
        {activeTab === 'hardening' && wl && (
          <WorkloadHardeningTab
            clusterId={wl.cluster_id}
            workloadId={wl.id}
            workloadName={wl.name}
            workloadNamespace={wl.namespace}
            timeRange={timeRange}
          />
        )}
      </div>
    </aside>
  );
};
