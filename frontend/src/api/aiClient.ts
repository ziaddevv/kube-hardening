import { ApiClientError, getApiBaseUrl } from './client';
import type {
  AIStatusResponse,
  AnalysisRunRecord,
  BaselineRecord,
  DriftEventRecord,
  RBACBaselineRecord,
  RBACDriftEventRecord,
  RecommendationRecord,
  ReviewStatus,
  SecurityDomain,
  WorkflowType,
} from '../types/ai';
import type { TimeRangeSelection } from '../types/api';

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const usp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    usp.set(k, String(v));
  }
  const s = usp.toString();
  return s ? `?${s}` : '';
}

function windowPayload(range?: TimeRangeSelection): Record<string, string> {
  if (!range) return { window: '15m' };
  if (range.start && range.end) return { start: range.start, end: range.end };
  return { window: range.window || (range.preset && range.preset !== 'custom' ? range.preset : '15m') };
}

async function aiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${getApiBaseUrl()}${path}`;
  let res: Response;
  try {
    res = await fetch(url, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init?.headers || {}),
      },
    });
  } catch (err) {
    if ((err as Error).name === 'AbortError') throw err;
    throw new ApiClientError(0, 'ai_unreachable', 'Unable to reach Argus Hardening Engine service.');
  }

  if (!res.ok) {
    let code = `http_${res.status}`;
    let message = `AI API request failed with HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: { code?: string; message?: string } | string };
      if (typeof body?.detail === 'string') {
        message = body.detail;
      } else if (body?.detail && typeof body.detail === 'object') {
        if (body.detail.code) code = body.detail.code;
        if (body.detail.message) message = body.detail.message;
      }
    } catch {
      // ignore non-JSON body
    }
    throw new ApiClientError(res.status, code, message);
  }

  return (await res.json()) as T;
}

export const aiClient = {
  getStatus(signal?: AbortSignal): Promise<AIStatusResponse> {
    return aiRequest('/api/v1/ai/status', { method: 'GET', signal });
  },

  setCredentials(apiKey: string): Promise<{
    provider_configured: boolean;
    key_source: 'none' | 'env_secret' | 'runtime_ui';
    model: string;
    notice: string;
  }> {
    return aiRequest('/api/v1/ai/credentials', {
      method: 'POST',
      body: JSON.stringify({ api_key: apiKey }),
    });
  },

  clearCredentials(): Promise<{
    provider_configured: boolean;
    key_source: 'none' | 'env_secret' | 'runtime_ui';
    model: string;
    notice: string;
  }> {
    return aiRequest('/api/v1/ai/credentials', {
      method: 'DELETE',
    });
  },

  createAnalysis(payload: {
    workflow: WorkflowType;
    cluster_id: string;
    workload_id?: string | null;
    service_account_id?: string | null;
    observation_window?: TimeRangeSelection;
    target_policy_id?: string | null;
    target_role_id?: string | null;
    drift_event_id?: string | null;
    rbac_drift_event_id?: string | null;
    confirm_cloud_submission: boolean;
  }): Promise<{ analysis: AnalysisRunRecord }> {
    return aiRequest('/api/v1/ai/analyses', {
      method: 'POST',
      body: JSON.stringify({
        workflow: payload.workflow,
        cluster_id: payload.cluster_id,
        workload_id: payload.workload_id || undefined,
        service_account_id: payload.service_account_id || undefined,
        observation_window: windowPayload(payload.observation_window),
        target_policy_id: payload.target_policy_id || undefined,
        target_role_id: payload.target_role_id || undefined,
        drift_event_id: payload.drift_event_id || undefined,
        rbac_drift_event_id: payload.rbac_drift_event_id || undefined,
        confirm_cloud_submission: payload.confirm_cloud_submission,
      }),
    });
  },

  listAnalyses(
    params: {
      clusterId?: string;
      securityDomain?: SecurityDomain;
      workloadId?: string;
      serviceAccountId?: string;
      workflow?: string;
      limit?: number;
    },
    signal?: AbortSignal,
  ): Promise<{ analyses: AnalysisRunRecord[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      security_domain: params.securityDomain,
      workload_id: params.workloadId,
      service_account_id: params.serviceAccountId,
      workflow: params.workflow,
      limit: params.limit,
    });
    return aiRequest(`/api/v1/ai/analyses${q}`, { method: 'GET', signal });
  },

  getAnalysis(analysisId: string, signal?: AbortSignal): Promise<{ analysis: AnalysisRunRecord }> {
    return aiRequest(`/api/v1/ai/analyses/${encodeURIComponent(analysisId)}`, { method: 'GET', signal });
  },

  listRecommendations(
    params: {
      clusterId?: string;
      securityDomain?: SecurityDomain;
      workloadId?: string;
      serviceAccountId?: string;
      workflow?: string;
      reviewStatus?: string;
      limit?: number;
    },
    signal?: AbortSignal,
  ): Promise<{ recommendations: RecommendationRecord[]; total: number; enforcement_notice: string }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      security_domain: params.securityDomain,
      workload_id: params.workloadId,
      service_account_id: params.serviceAccountId,
      workflow: params.workflow,
      review_status: params.reviewStatus,
      limit: params.limit,
    });
    return aiRequest(`/api/v1/ai/recommendations${q}`, { method: 'GET', signal });
  },

  getRecommendation(recommendationId: string, signal?: AbortSignal): Promise<{ recommendation: RecommendationRecord }> {
    return aiRequest(`/api/v1/ai/recommendations/${encodeURIComponent(recommendationId)}`, { method: 'GET', signal });
  },

  updateRecommendationReview(
    recommendationId: string,
    payload: { review_status: ReviewStatus; review_note: string },
  ): Promise<{ recommendation: RecommendationRecord; enforcement_notice: string }> {
    return aiRequest(`/api/v1/ai/recommendations/${encodeURIComponent(recommendationId)}/review`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  createBaseline(payload: {
    cluster_id: string;
    scope_type: 'workload' | 'namespace';
    namespace: string;
    workload_id?: string | null;
    observation_window?: TimeRangeSelection;
    notes?: string;
  }): Promise<{ baseline: BaselineRecord }> {
    return aiRequest('/api/v1/ai/baselines', {
      method: 'POST',
      body: JSON.stringify({
        cluster_id: payload.cluster_id,
        scope_type: payload.scope_type,
        namespace: payload.namespace,
        workload_id: payload.workload_id || undefined,
        observation_window: windowPayload(payload.observation_window),
        notes: payload.notes || '',
      }),
    });
  },

  listBaselines(
    params: { clusterId?: string; namespace?: string; limit?: number },
    signal?: AbortSignal,
  ): Promise<{ baselines: BaselineRecord[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      limit: params.limit,
    });
    return aiRequest(`/api/v1/ai/baselines${q}`, { method: 'GET', signal });
  },

  checkDrift(payload: {
    baseline_id: string;
    observation_window?: TimeRangeSelection;
  }): Promise<{ baseline_id: string; detected_count: number; events: DriftEventRecord[]; notice: string }> {
    return aiRequest('/api/v1/ai/drift/check', {
      method: 'POST',
      body: JSON.stringify({
        baseline_id: payload.baseline_id,
        observation_window: windowPayload(payload.observation_window),
      }),
    });
  },

  listDriftEvents(
    params: { clusterId?: string; namespace?: string; baselineId?: string; limit?: number },
    signal?: AbortSignal,
  ): Promise<{ events: DriftEventRecord[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      baseline_id: params.baselineId,
      limit: params.limit,
    });
    return aiRequest(`/api/v1/ai/drift/events${q}`, { method: 'GET', signal });
  },

  // ---- Phase 7B: RBAC Baselines & RBAC Drift ----

  createRBACBaseline(payload: {
    cluster_id: string;
    scope_type: 'service_account' | 'namespace';
    namespace: string;
    service_account_id?: string | null;
    observation_window?: TimeRangeSelection;
    notes?: string;
  }): Promise<{ baseline: RBACBaselineRecord }> {
    return aiRequest('/api/v1/ai/rbac/baselines', {
      method: 'POST',
      body: JSON.stringify({
        cluster_id: payload.cluster_id,
        scope_type: payload.scope_type,
        namespace: payload.namespace,
        service_account_id: payload.service_account_id || undefined,
        observation_window: windowPayload(payload.observation_window),
        notes: payload.notes || '',
      }),
    });
  },

  listRBACBaselines(
    params: { clusterId?: string; namespace?: string; limit?: number },
    signal?: AbortSignal,
  ): Promise<{ baselines: RBACBaselineRecord[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      limit: params.limit,
    });
    return aiRequest(`/api/v1/ai/rbac/baselines${q}`, { method: 'GET', signal });
  },

  checkRBACDrift(payload: {
    baseline_id: string;
    observation_window?: TimeRangeSelection;
  }): Promise<{ baseline_id: string; detected_count: number; events: RBACDriftEventRecord[]; notice: string }> {
    return aiRequest('/api/v1/ai/rbac/drift/check', {
      method: 'POST',
      body: JSON.stringify({
        baseline_id: payload.baseline_id,
        observation_window: windowPayload(payload.observation_window),
      }),
    });
  },

  listRBACDriftEvents(
    params: { clusterId?: string; namespace?: string; baselineId?: string; driftCategory?: string; limit?: number },
    signal?: AbortSignal,
  ): Promise<{ events: RBACDriftEventRecord[]; total: number }> {
    const q = buildQuery({
      cluster_id: params.clusterId,
      namespace: params.namespace,
      baseline_id: params.baselineId,
      drift_category: params.driftCategory,
      limit: params.limit,
    });
    return aiRequest(`/api/v1/ai/rbac/drift/events${q}`, { method: 'GET', signal });
  },
};
