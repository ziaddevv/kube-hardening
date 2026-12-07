import type {
  AggregatedNetworkLog,
  ClusterOverviewResponse,
  ClustersResponse,
  EdgeDetailResponse,
  FlowDetailResponse,
  FlowsListResponse,
  GraphResponse,
  NamespacesResponse,
  PoliciesListResponse,
  PolicyItem,
  ResourceHistoryResponse,
  ResourceItem,
  SystemStatusResponse,
  TimeRangeSelection,
  WorkloadConfigurationResponse,
  WorkloadConnectionsResponse,
  WorkloadDetailResponse,
  WorkloadPoliciesResponse,
  WorkloadPodsResponse,
  WorkloadSecurityContext,
  WorkloadServicesResponse,
  WorkloadsResponse,
} from '../types/api';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

export function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL as string | undefined;
  if (configured && configured.trim() !== '') {
    return configured.replace(/\/+$/, '');
  }
  // Default to same-origin (proxied by Vite dev server in local dev and by Nginx in-cluster)
  return '';
}

interface ETagCacheEntry<T> {
  etag: string;
  data: T;
}

const etagCache = new Map<string, ETagCacheEntry<unknown>>();

export function clearEtagCache(): void {
  etagCache.clear();
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const usp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    usp.set(k, String(v));
  }
  const str = usp.toString();
  return str ? `?${str}` : '';
}

export function timeRangeParams(range?: TimeRangeSelection): Record<string, string | undefined> {
  if (!range) return { window: '15m' };
  if (range.start && range.end) {
    return { start: range.start, end: range.end };
  }
  return { window: range.window || (range.preset && range.preset !== 'custom' ? range.preset : '15m') };
}

async function fetchJson<T>(
  path: string,
  options?: { signal?: AbortSignal; useEtag?: boolean },
): Promise<T> {
  const url = `${getApiBaseUrl()}${path}`;
  const headers: Record<string, string> = { Accept: 'application/json' };
  const cached = options?.useEtag ? (etagCache.get(url) as ETagCacheEntry<T> | undefined) : undefined;
  if (cached?.etag) {
    headers['If-None-Match'] = cached.etag;
  }

  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      headers,
      signal: options?.signal,
    });
  } catch (err) {
    if ((err as Error).name === 'AbortError') {
      throw err;
    }
    throw new ApiClientError(0, 'network_error', 'Unable to reach backend REST API. Check port-forward or API pod health.');
  }

  if (res.status === 304 && cached) {
    return cached.data;
  }

  if (!res.ok) {
    let code = `http_${res.status}`;
    let message = `API request failed with HTTP ${res.status}`;
    try {
      const errBody = (await res.json()) as { error?: { code?: string; message?: string } };
      if (errBody?.error?.code) code = errBody.error.code;
      if (errBody?.error?.message) message = errBody.error.message;
    } catch {
      // ignore non-JSON error body
    }
    throw new ApiClientError(res.status, code, message);
  }

  const data = (await res.json()) as T;
  if (options?.useEtag) {
    const etag = res.headers.get('ETag');
    if (etag) {
      etagCache.set(url, { etag, data });
    }
  }
  return data;
}

async function fetchText(path: string, signal?: AbortSignal): Promise<string> {
  const url = `${getApiBaseUrl()}${path}`;
  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/yaml, text/yaml, text/plain' },
      signal,
    });
  } catch (err) {
    if ((err as Error).name === 'AbortError') throw err;
    throw new ApiClientError(0, 'network_error', 'Unable to reach backend REST API.');
  }

  if (!res.ok) {
    throw new ApiClientError(res.status, `http_${res.status}`, `API request failed with HTTP ${res.status}`);
  }
  return res.text();
}

export interface GraphQueryParams {
  clusterId?: string;
  namespace?: string;
  workload?: string;
  timeRange?: TimeRangeSelection;
  protocol?: string;
  verdict?: string;
  destinationPort?: number | null;
  includeInternal?: boolean;
  includeExternal?: boolean;
  includeInfrastructure?: boolean;
  includeDropped?: boolean;
  includeInactive?: boolean;
  includeHistorical?: boolean;
  maxNodes?: number;
  maxEdges?: number;
}

export interface WorkloadsQueryParams {
  clusterId?: string;
  namespace?: string;
  kind?: string;
  search?: string;
  state?: 'active' | 'deleted' | 'all';
  sort?: 'name' | 'last_seen' | 'kind';
  limit?: number;
  offset?: number;
}

export interface FlowsQueryParams {
  clusterId?: string;
  namespace?: string;
  workload?: string;
  protocol?: string;
  verdict?: string;
  direction?: 'INGRESS' | 'EGRESS' | '';
  destinationPort?: number | null;
  search?: string;
  includeReplies?: boolean;
  timeRange?: TimeRangeSelection;
  limit?: number;
  offset?: number;
}

export interface PoliciesQueryParams {
  clusterId?: string;
  namespace?: string;
  kind?: string;
  limit?: number;
  offset?: number;
}

export const apiClient = {
  getStatus(clusterId?: string, signal?: AbortSignal): Promise<SystemStatusResponse> {
    return fetchJson(`/api/v1/status${buildQuery({ cluster_id: clusterId })}`, { signal });
  },

  getClusters(signal?: AbortSignal): Promise<ClustersResponse> {
    return fetchJson('/api/v1/clusters', { signal });
  },

  getClusterOverview(
    clusterId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<ClusterOverviewResponse> {
    return fetchJson(
      `/api/v1/clusters/${encodeURIComponent(clusterId)}/overview${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },

  getNamespaces(clusterId: string, includeDeleted = false, signal?: AbortSignal): Promise<NamespacesResponse> {
    return fetchJson(
      `/api/v1/clusters/${encodeURIComponent(clusterId)}/namespaces${buildQuery({ include_deleted: includeDeleted || undefined })}`,
      { signal },
    );
  },

  getGraph(params: GraphQueryParams, signal?: AbortSignal): Promise<GraphResponse> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      workload: params.workload,
      ...timeRangeParams(params.timeRange),
      protocol: params.protocol,
      verdict: params.verdict,
      destination_port: params.destinationPort ?? undefined,
      include_internal: params.includeInternal,
      include_external: params.includeExternal,
      include_infrastructure: params.includeInfrastructure,
      include_dropped: params.includeDropped,
      include_inactive: params.includeInactive,
      include_historical: params.includeHistorical,
      max_nodes: params.maxNodes,
      max_edges: params.maxEdges,
    });
    return fetchJson(`/api/v1/graph${q}`, { signal, useEtag: true });
  },

  getWorkloads(params: WorkloadsQueryParams, signal?: AbortSignal): Promise<WorkloadsResponse> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      kind: params.kind,
      search: params.search,
      state: params.state,
      sort: params.sort,
      limit: params.limit,
      offset: params.offset,
    });
    return fetchJson(`/api/v1/workloads${q}`, { signal });
  },

  getWorkloadDetail(
    workloadId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<WorkloadDetailResponse> {
    return fetchJson(
      `/api/v1/workloads/${encodeURIComponent(workloadId)}${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },

  getWorkloadConnections(
    workloadId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<WorkloadConnectionsResponse> {
    return fetchJson(
      `/api/v1/workloads/${encodeURIComponent(workloadId)}/connections${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },

  getWorkloadFlows(
    workloadId: string,
    params: { timeRange?: TimeRangeSelection; limit?: number; offset?: number; verdict?: string; protocol?: string; includeReplies?: boolean },
    signal?: AbortSignal,
  ): Promise<FlowsListResponse> {
    const q = buildQuery({
      ...timeRangeParams(params.timeRange),
      limit: params.limit,
      offset: params.offset,
      verdict: params.verdict,
      protocol: params.protocol,
      include_replies: params.includeReplies,
    });
    return fetchJson(`/api/v1/workloads/${encodeURIComponent(workloadId)}/flows${q}`, { signal });
  },

  getWorkloadConfiguration(workloadId: string, signal?: AbortSignal): Promise<WorkloadConfigurationResponse> {
    return fetchJson(`/api/v1/workloads/${encodeURIComponent(workloadId)}/configuration`, { signal });
  },

  getWorkloadConfigurationYaml(workloadId: string, signal?: AbortSignal): Promise<string> {
    return fetchText(`/api/v1/workloads/${encodeURIComponent(workloadId)}/configuration?format=yaml`, signal);
  },

  getWorkloadPods(workloadId: string, signal?: AbortSignal): Promise<WorkloadPodsResponse> {
    return fetchJson(`/api/v1/workloads/${encodeURIComponent(workloadId)}/pods`, { signal });
  },

  getWorkloadServices(workloadId: string, signal?: AbortSignal): Promise<WorkloadServicesResponse> {
    return fetchJson(`/api/v1/workloads/${encodeURIComponent(workloadId)}/services`, { signal });
  },

  getWorkloadPolicies(workloadId: string, signal?: AbortSignal): Promise<WorkloadPoliciesResponse> {
    return fetchJson(`/api/v1/workloads/${encodeURIComponent(workloadId)}/policies`, { signal });
  },

  getWorkloadANL(
    workloadId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<AggregatedNetworkLog> {
    return fetchJson(
      `/api/v1/workloads/${encodeURIComponent(workloadId)}/anl${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },

  getWorkloadSecurityContext(
    workloadId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<WorkloadSecurityContext> {
    return fetchJson(
      `/api/v1/workloads/${encodeURIComponent(workloadId)}/security-context${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },

  getEdgeDetail(
    edgeId: string,
    timeRange?: TimeRangeSelection,
    sampleLimit = 10,
    signal?: AbortSignal,
  ): Promise<EdgeDetailResponse> {
    const q = buildQuery({
      ...timeRangeParams(timeRange),
      sample_limit: sampleLimit,
    });
    return fetchJson(`/api/v1/edges/${encodeURIComponent(edgeId)}${q}`, { signal });
  },

  getEdgeFlows(
    edgeId: string,
    params: { timeRange?: TimeRangeSelection; limit?: number; offset?: number; verdict?: string },
    signal?: AbortSignal,
  ): Promise<FlowsListResponse> {
    const q = buildQuery({
      ...timeRangeParams(params.timeRange),
      limit: params.limit,
      offset: params.offset,
      verdict: params.verdict,
    });
    return fetchJson(`/api/v1/edges/${encodeURIComponent(edgeId)}/flows${q}`, { signal });
  },

  getFlows(params: FlowsQueryParams, signal?: AbortSignal): Promise<FlowsListResponse> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      workload: params.workload,
      protocol: params.protocol,
      verdict: params.verdict,
      direction: params.direction || undefined,
      destination_port: params.destinationPort ?? undefined,
      search: params.search,
      include_replies: params.includeReplies,
      ...timeRangeParams(params.timeRange),
      limit: params.limit,
      offset: params.offset,
    });
    return fetchJson(`/api/v1/flows${q}`, { signal });
  },

  getFlowDetail(flowId: number, signal?: AbortSignal): Promise<FlowDetailResponse> {
    return fetchJson(`/api/v1/flows/${flowId}`, { signal });
  },

  getResource(resourceId: string, signal?: AbortSignal): Promise<ResourceItem> {
    return fetchJson(`/api/v1/resources/${encodeURIComponent(resourceId)}`, { signal });
  },

  getResourceHistory(
    resourceId: string,
    limit = 30,
    offset = 0,
    signal?: AbortSignal,
  ): Promise<ResourceHistoryResponse> {
    const q = buildQuery({ limit, offset, include_resource: true });
    return fetchJson(`/api/v1/resources/${encodeURIComponent(resourceId)}/history${q}`, { signal });
  },

  getPolicies(params: PoliciesQueryParams, signal?: AbortSignal): Promise<PoliciesListResponse> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      kind: params.kind,
      limit: params.limit,
      offset: params.offset,
    });
    return fetchJson(`/api/v1/policies${q}`, { signal });
  },

  getPolicy(policyId: string, signal?: AbortSignal): Promise<PolicyItem> {
    return fetchJson(`/api/v1/policies/${encodeURIComponent(policyId)}`, { signal });
  },

  getPolicyYaml(policyId: string, signal?: AbortSignal): Promise<string> {
    return fetchText(`/api/v1/policies/${encodeURIComponent(policyId)}?format=yaml`, signal);
  },

  // ---- Phase 7B: Read-Only RBAC & Audit API ----

  getServiceAccounts(
    params: {
      clusterId?: string;
      namespace?: string;
      search?: string;
      timeRange?: TimeRangeSelection;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal,
  ): Promise<{
    cluster_id: string;
    service_accounts: import('../types/api').ServiceAccountSummary[];
    pagination: import('../types/api').PaginationMeta;
  }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      search: params.search,
      ...timeRangeParams(params.timeRange),
      limit: params.limit,
      offset: params.offset,
    });
    return fetchJson(`/api/v1/serviceaccounts${q}`, { signal });
  },

  getServiceAccountSecurityContext(
    saId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<import('../types/api').RBACSecurityContext> {
    return fetchJson(
      `/api/v1/serviceaccounts/${encodeURIComponent(saId)}/security-context${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },

  getRBACRoles(
    params: { clusterId?: string; namespace?: string; kind?: string; search?: string; includeSystem?: boolean },
    signal?: AbortSignal,
  ): Promise<{ cluster_id: string; roles: import('../types/api').RBACRoleResource[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      kind: params.kind,
      search: params.search,
      include_system: params.includeSystem,
    });
    return fetchJson(`/api/v1/rbac/roles${q}`, { signal });
  },

  getRBACRoleYaml(roleId: string, signal?: AbortSignal): Promise<string> {
    return fetchText(`/api/v1/rbac/roles/${encodeURIComponent(roleId)}?format=yaml`, signal);
  },

  getRBACBindings(
    params: { clusterId?: string; namespace?: string; kind?: string; search?: string; includeSystem?: boolean },
    signal?: AbortSignal,
  ): Promise<{ cluster_id: string; bindings: import('../types/api').RBACBindingResource[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      kind: params.kind,
      search: params.search,
      include_system: params.includeSystem,
    });
    return fetchJson(`/api/v1/rbac/bindings${q}`, { signal });
  },

  getRBACFindings(
    params: { clusterId?: string; namespace?: string; severity?: string; timeRange?: TimeRangeSelection },
    signal?: AbortSignal,
  ): Promise<{ cluster_id: string; findings: import('../types/api').RBACFinding[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      severity: params.severity,
      ...timeRangeParams(params.timeRange),
    });
    return fetchJson(`/api/v1/rbac/findings${q}`, { signal });
  },

  getAuditEvents(
    params: {
      clusterId?: string;
      namespace?: string;
      serviceAccount?: string;
      resource?: string;
      verb?: string;
      decision?: string;
      search?: string;
      timeRange?: TimeRangeSelection;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal,
  ): Promise<{
    cluster_id: string;
    events: import('../types/api').AuditEventRow[];
    pagination: import('../types/api').PaginationMeta;
  }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      service_account: params.serviceAccount,
      resource: params.resource,
      verb: params.verb,
      decision: params.decision,
      search: params.search,
      ...timeRangeParams(params.timeRange),
      limit: params.limit,
      offset: params.offset,
    });
    return fetchJson(`/api/v1/audit/events${q}`, { signal });
  },

  getAuditEventDetail(
    eventId: number,
    signal?: AbortSignal,
  ): Promise<{ event: import('../types/api').AuditEventRow }> {
    return fetchJson(`/api/v1/audit/events/${eventId}`, { signal });
  },

  getWorkloadRBAC(
    workloadId: string,
    timeRange?: TimeRangeSelection,
    signal?: AbortSignal,
  ): Promise<{ workload_id: string; security_context: import('../types/api').RBACSecurityContext }> {
    return fetchJson(
      `/api/v1/workloads/${encodeURIComponent(workloadId)}/rbac${buildQuery(timeRangeParams(timeRange))}`,
      { signal },
    );
  },
};
