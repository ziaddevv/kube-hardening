import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DashboardProvider } from '../context/DashboardContext';
import { RBACPage } from '../pages/RBAC/RBACPage';
import { AuditLogsPage } from '../pages/AuditLogs/AuditLogsPage';
import { apiClient } from '../api/client';

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <DashboardProvider>
        <MemoryRouter>{ui}</MemoryRouter>
      </DashboardProvider>
    </QueryClientProvider>,
  );
}

describe('Phase 7B RBAC & Audit Dashboard Views', () => {
  it('renders RBAC Explorer with ServiceAccounts and Shared SA indicator', async () => {
    vi.spyOn(apiClient, 'getServiceAccounts').mockResolvedValue({
      cluster_id: 'security-lab',
      service_accounts: [
        {
          id: 'security-lab:argus-rbac-test:shared-observer',
          cluster_id: 'security-lab',
          namespace: 'argus-rbac-test',
          name: 'shared-observer',
          principal_name: 'system:serviceaccount:argus-rbac-test:shared-observer',
          status: 'active',
          associated_workloads: [
            {
              workload_id: 'wl:10',
              namespace: 'argus-rbac-test',
              kind: 'Deployment',
              name: 'shared-worker-a',
              is_default_sa: false,
              first_seen_at: '2026-12-07T16:00:00Z',
              last_seen_at: '2026-12-07T16:10:00Z',
              status: 'active',
            },
            {
              workload_id: 'wl:11',
              namespace: 'argus-rbac-test',
              kind: 'Deployment',
              name: 'shared-worker-b',
              is_default_sa: false,
              first_seen_at: '2026-12-07T16:00:00Z',
              last_seen_at: '2026-12-07T16:10:00Z',
              status: 'active',
            },
          ],
          shared_workload_ambiguity: true,
          binding_count: 2,
          granted_rule_count: 4,
          observed_authorized_ops: 12,
          observed_denied_ops: 3,
          finding_count: 2,
          high_risk_finding_count: 0,
        },
      ],
      pagination: { limit: 100, offset: 0, total: 1, has_more: false },
    });

    renderWithProviders(<RBACPage />);
    expect(await screen.findByText('argus-rbac-test/shared-observer')).toBeInTheDocument();
    expect(screen.getByText('Shared SA')).toBeInTheDocument();
    expect(screen.getByText('Identity Graph')).toBeInTheDocument();
  });

  it('renders Audit Logs Explorer with allowed and denied audit decisions', async () => {
    vi.spyOn(apiClient, 'getAuditEvents').mockResolvedValue({
      cluster_id: 'security-lab',
      events: [
        {
          id: 501,
          audit_event_id: 501,
          cluster_id: 'security-lab',
          audit_id: 'aud-501',
          stage: 'ResponseComplete',
          principal_type: 'service_account',
          principal_name: 'system:serviceaccount:argus-rbac-test:inventory-reader',
          service_account_namespace: 'argus-rbac-test',
          service_account_name: 'inventory-reader',
          is_non_resource: false,
          api_group: '',
          resource: 'configmaps',
          verb: 'delete',
          target_namespace: 'argus-rbac-test',
          authorization_decision: 'denied',
          response_code: 403,
          observed_at: '2026-12-07T16:10:00Z',
        },
      ],
      pagination: { limit: 30, offset: 0, total: 1, has_more: false },
    });

    renderWithProviders(<AuditLogsPage />);
    expect(await screen.findByText('sa:argus-rbac-test/inventory-reader')).toBeInTheDocument();
    expect(screen.getByText('denied')).toBeInTheDocument();
    expect(screen.getByText('403')).toBeInTheDocument();
  });
});
