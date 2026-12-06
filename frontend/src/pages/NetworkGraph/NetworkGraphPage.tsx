import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  Globe,
  Layers,
  Maximize2,
  Minimize2,
  RotateCcw,
  Scan,
  Search,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { useGraph } from '../../hooks/useApi';
import type { GraphNode } from '../../types/api';
import { formatNumber, formatTimestamp, resolutionLabel } from '../../utils/format';
import { transformGraphToCytoscape } from '../../utils/graphTransform';
import { Badge, Button, EmptyState, ErrorState, KeyValueGrid, LoadingState, NoticeBanner } from '../../components/ui/Primitives';
import {
  NetworkGraphCanvas,
  type GraphLayoutMode,
  type NetworkGraphCanvasHandle,
} from '../../components/graph/NetworkGraphCanvas';
import { GraphLegend } from '../../components/graph/GraphLegend';
import { WorkloadInspectionPanel } from '../../components/inspection/WorkloadInspectionPanel';
import { EdgeInspectionPanel } from '../../components/inspection/EdgeInspectionPanel';

const NonWorkloadNodePanel: React.FC<{
  node: GraphNode;
  connectedEdges: Array<{ id: string; source: string; target: string; protocol: string; destination_port?: number | null; forwarded_observations: number; dropped_observations: number }>;
  onClose: () => void;
  onSelectEdge: (edgeId: string) => void;
}> = ({ node, connectedEdges, onClose, onSelectEdge }) => (
  <aside
    aria-label="Endpoint inspection panel"
    className="flex h-full w-full max-w-[460px] flex-col border-l border-border bg-surface-elevated"
  >
    <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
      <div className="min-w-0">
        <div className="flex items-center gap-1.5">
          {node.type.startsWith('external') && <Globe className="h-4 w-4 text-violet-500" />}
          <h2 className="truncate font-mono text-sm font-semibold text-fg">{node.name}</h2>
        </div>
        <div className="mt-1 flex items-center gap-1.5">
          <Badge tone={node.type.startsWith('external') ? 'violet' : 'neutral'}>{node.type}</Badge>
          {node.namespace && <Badge tone="sky">ns/{node.namespace}</Badge>}
        </div>
      </div>
      <Button variant="ghost" onClick={onClose} aria-label="Close endpoint panel">
        <X className="h-4 w-4" />
      </Button>
    </div>

    <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4">
      <KeyValueGrid
        items={[
          { label: 'Stable Node ID', value: node.id, mono: true },
          { label: 'Endpoint Type', value: node.type, mono: true },
          { label: 'Observed IP', value: node.external_ip || '—', mono: true },
          { label: 'Status', value: node.status || '—' },
        ]}
      />

      {node.type.startsWith('external') && (
        <NoticeBanner tone="info" title="External Endpoint DNS Evidence">
          {node.dns_names && node.dns_names.length > 0 ? (
            <span>Observed DNS names: {node.dns_names.join(', ')}</span>
          ) : (
            <span>
              No DNS domain names were observed for this IP (Hubble runs at L3/L4 without DNS proxy). Domain names are never guessed or reverse-resolved from IPs.
            </span>
          )}
        </NoticeBanner>
      )}

      <div className="space-y-1.5">
        <div className="text-xs font-semibold text-fg">
          Observed Relationships ({connectedEdges.length})
        </div>
        <div className="divide-y divide-border rounded-md border border-border">
          {connectedEdges.map((e) => (
            <button
              key={e.id}
              type="button"
              onClick={() => onSelectEdge(e.id)}
              className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs hover:bg-surface-subtle/50"
            >
              <div className="min-w-0 font-mono text-[11px]">
                <div className="truncate text-fg">
                  {e.source === node.id ? `→ ${e.target}` : `← ${e.source}`}
                </div>
                <div className="text-[10px] text-fg-muted">
                  {e.protocol}/{e.destination_port ?? '—'}
                </div>
              </div>
              <div className="shrink-0 font-mono text-[11px] text-right">
                <div className="text-emerald-600 dark:text-emerald-400">{formatNumber(e.forwarded_observations)} fwd</div>
                {e.dropped_observations > 0 && (
                  <div className="text-rose-500">{formatNumber(e.dropped_observations)} drop</div>
                )}
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  </aside>
);

export const NetworkGraphPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { clusterId, namespace, timeRange, autoRefresh, theme } = useDashboard();
  const canvasRef = useRef<NetworkGraphCanvasHandle | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);

  const [workloadFilter, setWorkloadFilter] = useState(searchParams.get('workload') || '');
  const [protocol, setProtocol] = useState('');
  const [dstPort, setDstPort] = useState('');
  const [includeInternal, setIncludeInternal] = useState(searchParams.get('externalOnly') !== '1');
  const [includeExternal, setIncludeExternal] = useState(true);
  const [includeInfrastructure, setIncludeInfrastructure] = useState(false);
  const [includeDropped, setIncludeDropped] = useState(true);
  const [includeInactive, setIncludeInactive] = useState(false);
  const [includeHistorical, setIncludeHistorical] = useState(false);
  const [groupByNamespace, setGroupByNamespace] = useState(true);
  const [layoutMode, setLayoutMode] = useState<GraphLayoutMode>('dagre-lr');
  const [showLegend, setShowLegend] = useState(true);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [nodeSearch, setNodeSearch] = useState('');

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const parsedPort = dstPort.trim() === '' ? undefined : Number(dstPort);
  const validPort =
    parsedPort !== undefined && !Number.isNaN(parsedPort) && parsedPort >= 0 && parsedPort <= 65535
      ? parsedPort
      : undefined;

  const graphQuery = useGraph(
    {
      clusterId,
      namespace: namespace || undefined,
      workload: workloadFilter.trim() || undefined,
      timeRange,
      protocol: protocol || undefined,
      destinationPort: validPort,
      includeInternal,
      includeExternal,
      includeInfrastructure,
      includeDropped,
      includeInactive,
      includeHistorical,
    },
    autoRefresh,
  );

  const transformed = useMemo(
    () => transformGraphToCytoscape(graphQuery.data, { groupByNamespace }),
    [graphQuery.data, groupByNamespace],
  );

  // Structural key only changes when layout-affecting filters change (NOT on 5s polling!)
  const structuralKey = `${clusterId}|${namespace}|${workloadFilter}|${groupByNamespace}|${includeInternal}|${includeExternal}|${includeInfrastructure}|${includeInactive}|${includeHistorical}|${layoutMode}`;

  // If URL requested focusId (e.g. from Workloads Explorer), auto-select that node once loaded
  const focusIdParam = searchParams.get('focusId');
  useEffect(() => {
    if (!focusIdParam || selectedNodeId) return;
    for (const node of transformed.nodeMap.values()) {
      if (node.workload_id === focusIdParam) {
        setSelectedNodeId(node.id);
        canvasRef.current?.focusNode(node.id);
        break;
      }
    }
  }, [focusIdParam, transformed.nodeMap, selectedNodeId]);

  const searchMatches = useMemo(() => {
    const q = nodeSearch.trim().toLowerCase();
    if (!q) return [];
    return Array.from(transformed.nodeMap.values())
      .filter(
        (n) =>
          n.name.toLowerCase().includes(q) ||
          (n.namespace || '').toLowerCase().includes(q) ||
          n.id.toLowerCase().includes(q),
      )
      .slice(0, 8);
  }, [nodeSearch, transformed.nodeMap]);

  const selectedNode = selectedNodeId ? transformed.nodeMap.get(selectedNodeId) ?? null : null;

  const toggleFullscreen = async () => {
    if (!rootRef.current) return;
    try {
      if (!document.fullscreenElement) {
        await rootRef.current.requestFullscreen();
        setIsFullscreen(true);
      } else {
        await document.exitFullscreen();
        setIsFullscreen(false);
      }
    } catch {
      setIsFullscreen((f) => !f);
    }
  };

  const handleSelectWorkloadByKey = (endpointKey: string) => {
    if (transformed.nodeMap.has(endpointKey)) {
      setSelectedEdgeId(null);
      setSelectedNodeId(endpointKey);
      canvasRef.current?.focusNode(endpointKey);
    }
  };

  const handleSelectWorkloadById = (wlId: string) => {
    for (const node of transformed.nodeMap.values()) {
      if (node.workload_id === wlId) {
        setSelectedEdgeId(null);
        setSelectedNodeId(node.id);
        canvasRef.current?.focusNode(node.id);
        return;
      }
    }
  };

  const meta = graphQuery.data?.metadata;
  const resMeta = resolutionLabel(meta?.observation_window.resolution);
  const hasHealthIssues =
    meta &&
    (meta.collection_health.hubble_stream_interruptions > 0 ||
      meta.collection_health.hubble_lost_events > 0 ||
      meta.collection_health.collector_dropped_events > 0 ||
      meta.collection_health.retention_gaps > 0);

  return (
    <div ref={rootRef} className="flex h-full min-h-0 flex-col bg-surface">
      {/* Graph Filter & Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-elevated px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          {/* Instant Node Search */}
          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-muted" />
            <input
              type="text"
              value={nodeSearch}
              onChange={(e) => setNodeSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && searchMatches[0]) {
                  setSelectedEdgeId(null);
                  setSelectedNodeId(searchMatches[0].id);
                  canvasRef.current?.focusNode(searchMatches[0].id);
                  setNodeSearch('');
                }
              }}
              placeholder="Find node in graph…"
              aria-label="Find node in graph"
              className="h-7 w-40 rounded border border-border bg-surface pl-7 pr-2 text-xs text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
            />
            {searchMatches.length > 0 && (
              <div className="absolute left-0 top-8 z-40 w-64 rounded-md border border-border bg-surface-elevated shadow-lg divide-y divide-border">
                {searchMatches.map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      setSelectedEdgeId(null);
                      setSelectedNodeId(m.id);
                      canvasRef.current?.focusNode(m.id);
                      setNodeSearch('');
                    }}
                    className="flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs hover:bg-surface-subtle"
                  >
                    <span className="truncate font-medium text-fg">{m.name}</span>
                    <span className="font-mono text-[10px] text-fg-muted">{m.namespace || m.type}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Server-Side Workload Scope */}
          <input
            type="text"
            value={workloadFilter}
            onChange={(e) => setWorkloadFilter(e.target.value)}
            placeholder="Scope workload…"
            aria-label="Filter graph by workload"
            className="h-7 w-32 rounded border border-border bg-surface px-2 text-xs text-fg placeholder:text-fg-muted"
          />

          <select
            aria-label="Filter graph by protocol"
            value={protocol}
            onChange={(e) => setProtocol(e.target.value)}
            className="h-7 rounded border border-border bg-surface px-2 text-xs text-fg"
          >
            <option value="">All protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="SCTP">SCTP</option>
            <option value="ICMP">ICMP</option>
          </select>

          <input
            type="number"
            min={0}
            max={65535}
            value={dstPort}
            onChange={(e) => setDstPort(e.target.value)}
            placeholder="Port"
            aria-label="Filter graph by destination port"
            className="h-7 w-20 rounded border border-border bg-surface px-2 text-xs text-fg placeholder:text-fg-muted"
          />

          {/* Traffic Category Toggles */}
          <div className="flex flex-wrap items-center gap-1 text-[11px]">
            {[
              { label: 'Internal', checked: includeInternal, set: setIncludeInternal },
              { label: 'External', checked: includeExternal, set: setIncludeExternal },
              { label: 'Infra', checked: includeInfrastructure, set: setIncludeInfrastructure },
              { label: 'Dropped', checked: includeDropped, set: setIncludeDropped },
              { label: 'Inactive', checked: includeInactive, set: setIncludeInactive },
              { label: 'Historical', checked: includeHistorical, set: setIncludeHistorical },
            ].map((t) => (
              <label
                key={t.label}
                className={`inline-flex cursor-pointer select-none items-center gap-1 rounded border px-2 py-0.5 transition-colors ${
                  t.checked
                    ? 'border-accent/50 bg-accent/10 text-fg'
                    : 'border-border bg-surface text-fg-muted'
                }`}
              >
                <input
                  type="checkbox"
                  checked={t.checked}
                  onChange={(e) => t.set(e.target.checked)}
                  className="sr-only"
                />
                <span>{t.label}</span>
              </label>
            ))}
          </div>
        </div>

        {/* Layout & Canvas Actions */}
        <div className="flex items-center gap-1">
          <Button
            variant={groupByNamespace ? 'primary' : 'secondary'}
            onClick={() => setGroupByNamespace((g) => !g)}
            title="Group workloads by Kubernetes namespace"
          >
            <Layers className="h-3.5 w-3.5" />
            <span className="hidden xl:inline">Group NS</span>
          </Button>

          <select
            aria-label="Graph layout mode"
            value={layoutMode}
            onChange={(e) => {
              const next = e.target.value as GraphLayoutMode;
              setLayoutMode(next);
              canvasRef.current?.resetLayout(next);
            }}
            className="h-7 rounded border border-border bg-surface px-2 text-xs text-fg"
          >
            <option value="dagre-lr">Layout: Left → Right</option>
            <option value="dagre-tb">Layout: Top → Bottom</option>
            <option value="concentric">Layout: Concentric</option>
          </select>

          <Button onClick={() => canvasRef.current?.zoomIn()} aria-label="Zoom in" title="Zoom in">
            <ZoomIn className="h-3.5 w-3.5" />
          </Button>
          <Button onClick={() => canvasRef.current?.zoomOut()} aria-label="Zoom out" title="Zoom out">
            <ZoomOut className="h-3.5 w-3.5" />
          </Button>
          <Button onClick={() => canvasRef.current?.fit()} aria-label="Fit graph to view" title="Fit to view">
            <Scan className="h-3.5 w-3.5" />
          </Button>
          <Button onClick={() => canvasRef.current?.resetLayout()} aria-label="Reset graph layout" title="Reset layout">
            <RotateCcw className="h-3.5 w-3.5" />
          </Button>
          <Button
            onClick={() => setShowLegend((s) => !s)}
            aria-label={showLegend ? 'Hide legend' : 'Show legend'}
            title="Toggle legend"
          >
            {showLegend ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
          </Button>
          <Button onClick={() => void toggleFullscreen()} aria-label="Toggle fullscreen" title="Fullscreen">
            {isFullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>

      {/* Metadata / Warnings Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle/60 px-3 py-1.5 text-[11px]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-fg">
            {formatNumber(meta?.node_count ?? 0)} nodes · {formatNumber(meta?.edge_count ?? 0)} edges
          </span>
          {meta && (
            <Badge tone={resMeta.tone} title={resMeta.description}>
              {resMeta.label}
            </Badge>
          )}
          {meta?.truncated && (
            <Badge tone="amber">
              <AlertTriangle className="h-3 w-3" /> Graph truncated to backend limits
            </Badge>
          )}
          {hasHealthIssues && (
            <Badge tone="amber">
              <AlertTriangle className="h-3 w-3" /> Telemetry gaps/drops recorded in window
            </Badge>
          )}
        </div>
        <div className="flex items-center gap-2 font-mono text-fg-muted">
          <span>Latest obs: {formatTimestamp(meta?.latest_observation_at)}</span>
        </div>
      </div>

      {/* Graph Canvas + Right Inspection Panel */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        <div className="relative min-w-0 flex-1">
          {graphQuery.isLoading && !graphQuery.data && (
            <div className="absolute inset-0 z-20 flex items-center justify-center bg-surface/80">
              <LoadingState label="Loading communication graph from /api/v1/graph…" />
            </div>
          )}

          {graphQuery.isError && (
            <div className="p-6">
              <ErrorState
                title="Failed to Load Communication Graph"
                message={(graphQuery.error as Error).message}
                onRetry={() => void graphQuery.refetch()}
              />
            </div>
          )}

          {!graphQuery.isError && graphQuery.data && graphQuery.data.nodes.length === 0 && (
            <div className="p-6">
              <EmptyState
                title="No communication relationships observed for these filters"
                description="Try enabling Inactive Workloads, Infrastructure, or widening the observation window or namespace filter."
                action={
                  <Button
                    variant="primary"
                    onClick={() => {
                      setWorkloadFilter('');
                      setProtocol('');
                      setDstPort('');
                      setIncludeInternal(true);
                      setIncludeExternal(true);
                      setIncludeDropped(true);
                      setIncludeInactive(true);
                    }}
                  >
                    Reset Graph Filters
                  </Button>
                }
              />
            </div>
          )}

          {!graphQuery.isError && (
            <NetworkGraphCanvas
              ref={canvasRef}
              graph={transformed}
              structuralKey={structuralKey}
              layoutMode={layoutMode}
              theme={theme}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={selectedEdgeId}
              onSelectNode={(id) => {
                setSelectedEdgeId(null);
                setSelectedNodeId(id);
              }}
              onSelectEdge={(id) => {
                setSelectedNodeId(null);
                setSelectedEdgeId(id);
              }}
            />
          )}

          {/* Floating Legend */}
          {showLegend && !graphQuery.isError && (
            <div className="pointer-events-auto absolute bottom-3 left-3 z-10">
              <GraphLegend />
            </div>
          )}
        </div>

        {/* Right Inspection Panel: Workload OR Non-Workload Endpoint OR Edge */}
        {selectedNode && selectedNode.workload_id && (
          <WorkloadInspectionPanel
            key={selectedNode.workload_id}
            workloadId={selectedNode.workload_id}
            timeRange={timeRange}
            autoRefresh={autoRefresh}
            onClose={() => setSelectedNodeId(null)}
            onSelectWorkloadByKey={handleSelectWorkloadByKey}
            onSelectEdge={(eId) => {
              setSelectedNodeId(null);
              setSelectedEdgeId(eId);
            }}
          />
        )}

        {selectedNode && !selectedNode.workload_id && (
          <NonWorkloadNodePanel
            node={selectedNode}
            connectedEdges={Array.from(transformed.edgeMap.values()).filter(
              (e) => e.source === selectedNode.id || e.target === selectedNode.id,
            )}
            onClose={() => setSelectedNodeId(null)}
            onSelectEdge={(eId) => {
              setSelectedNodeId(null);
              setSelectedEdgeId(eId);
            }}
          />
        )}

        {selectedEdgeId && (
          <EdgeInspectionPanel
            key={selectedEdgeId}
            edgeId={selectedEdgeId}
            timeRange={timeRange}
            autoRefresh={autoRefresh}
            onClose={() => setSelectedEdgeId(null)}
            onSelectWorkload={handleSelectWorkloadById}
          />
        )}
      </div>
    </div>
  );
};
