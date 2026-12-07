import { ApiClientError, getApiBaseUrl } from './client';
import type {
  ApprovalRecord,
  AppVerificationReport,
  EnforcementRecord,
  GovernanceAuditEvent,
  GovStatusResponse,
  PermissionQuery,
  RollbackRecord,
  SARBatchReport,
  ValidationRecord,
} from '../types/gov';

async function govRequest<T>(
  path: string,
  init?: RequestInit,
  operatorToken?: string
): Promise<T> {
  const url = `${getApiBaseUrl()}${path}`;
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
  };
  if (operatorToken && operatorToken.trim() !== '') {
    headers['X-Argus-Operator-Token'] = operatorToken.trim();
  }
  let res: Response;
  try {
    res = await fetch(url, {
      ...init,
      headers: {
        ...headers,
        ...(init?.headers as Record<string, string> | undefined),
      },
    });
  } catch (err) {
    if ((err as Error).name === 'AbortError') throw err;
    throw new ApiClientError(0, 'gov_unreachable', 'Unable to reach Argus Governance API.');
  }

  if (!res.ok) {
    let code = `http_${res.status}`;
    let message = `Governance API request failed with HTTP ${res.status}`;
    try {
      const body = (await res.json()) as {
        error?: { code?: string; message?: string };
      };
      if (body?.error?.code) code = body.error.code;
      if (body?.error?.message) message = body.error.message;
    } catch {
      // ignore non-JSON body
    }
    throw new ApiClientError(res.status, code, message);
  }
  return (await res.json()) as T;
}

export const govClient = {
  getStatus(signal?: AbortSignal): Promise<GovStatusResponse> {
    return govRequest('/api/v1/gov/status', { method: 'GET', signal });
  },

  listValidations(
    params?: { security_domain?: string; namespace?: string; limit?: number },
    signal?: AbortSignal
  ): Promise<{ validations: ValidationRecord[]; total: number }> {
    const usp = new URLSearchParams();
    if (params?.security_domain) usp.set('security_domain', params.security_domain);
    if (params?.namespace) usp.set('namespace', params.namespace);
    if (params?.limit) usp.set('limit', String(params.limit));
    const q = usp.toString() ? `?${usp.toString()}` : '';
    return govRequest(`/api/v1/gov/validations${q}`, { method: 'GET', signal });
  },

  listApprovals(
    params?: { security_domain?: string; limit?: number },
    signal?: AbortSignal
  ): Promise<{ approvals: ApprovalRecord[]; total: number }> {
    const usp = new URLSearchParams();
    if (params?.security_domain) usp.set('security_domain', params.security_domain);
    if (params?.limit) usp.set('limit', String(params.limit));
    const q = usp.toString() ? `?${usp.toString()}` : '';
    return govRequest(`/api/v1/gov/approvals${q}`, { method: 'GET', signal });
  },

  listEnforcements(
    params?: { security_domain?: string; limit?: number },
    signal?: AbortSignal
  ): Promise<{ enforcements: EnforcementRecord[]; total: number }> {
    const usp = new URLSearchParams();
    if (params?.security_domain) usp.set('security_domain', params.security_domain);
    if (params?.limit) usp.set('limit', String(params.limit));
    const q = usp.toString() ? `?${usp.toString()}` : '';
    return govRequest(`/api/v1/gov/enforcements${q}`, { method: 'GET', signal });
  },

  listRollbacks(
    params?: { security_domain?: string; limit?: number },
    signal?: AbortSignal
  ): Promise<{ rollbacks: RollbackRecord[]; total: number }> {
    const usp = new URLSearchParams();
    if (params?.security_domain) usp.set('security_domain', params.security_domain);
    if (params?.limit) usp.set('limit', String(params.limit));
    const q = usp.toString() ? `?${usp.toString()}` : '';
    return govRequest(`/api/v1/gov/rollbacks${q}`, { method: 'GET', signal });
  },

  listAudit(
    limit = 60,
    signal?: AbortSignal
  ): Promise<{ events: GovernanceAuditEvent[]; total: number }> {
    return govRequest(`/api/v1/gov/audit?limit=${limit}`, { method: 'GET', signal });
  },

  validateRBAC(
    payload: {
      recommendation_id: string;
      cluster_id?: string;
      namespace: string;
      service_account_name: string;
      proposed_policy_yaml: string;
      observed_allowed?: PermissionQuery[];
      observed_denied?: PermissionQuery[];
      required_queries?: PermissionQuery[];
      run_baseline_sar?: boolean;
      run_server_dry_run?: boolean;
    },
    operatorToken?: string
  ): Promise<{
    validation: ValidationRecord;
    authorization_baseline?: SARBatchReport | null;
  }> {
    return govRequest(
      '/api/v1/gov/rbac/validate',
      { method: 'POST', body: JSON.stringify(payload) },
      operatorToken
    );
  },

  decideApproval(
    payload: {
      validation_id: string;
      decision: 'approved' | 'rejected' | 'needs_investigation';
      decided_by: string;
      decision_note: string;
    },
    operatorToken: string
  ): Promise<{ approval: ApprovalRecord }> {
    return govRequest(
      '/api/v1/gov/approvals',
      { method: 'POST', body: JSON.stringify(payload) },
      operatorToken
    );
  },

  enforceRBAC(
    payload: {
      approval_id: string;
      requested_by: string;
      skip_app_wait?: boolean;
    },
    operatorToken: string
  ): Promise<{
    enforcement: EnforcementRecord;
    post_sar?: SARBatchReport | null;
    app_verification?: AppVerificationReport | null;
  }> {
    return govRequest(
      '/api/v1/gov/rbac/enforce',
      { method: 'POST', body: JSON.stringify(payload) },
      operatorToken
    );
  },

  rollbackRBAC(
    payload: {
      enforcement_id: string;
      reason: string;
      requested_by: string;
      skip_app_wait?: boolean;
    },
    operatorToken: string
  ): Promise<{
    rollback: RollbackRecord;
    recovery_sar?: SARBatchReport | null;
    app_verification?: AppVerificationReport | null;
  }> {
    return govRequest(
      '/api/v1/gov/rbac/rollback',
      { method: 'POST', body: JSON.stringify(payload) },
      operatorToken
    );
  },
};
