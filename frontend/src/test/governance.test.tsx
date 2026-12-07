import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DashboardProvider } from '../context/DashboardContext';
import { GovernancePage } from '../pages/Governance/GovernancePage';
import { govClient } from '../api/govClient';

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

describe('Phase 7C RBAC Governance Dashboard', () => {
  it('renders Before/Proposed/Verified SAR comparison and disables Approve for invalid shared-role edit', async () => {
    vi.spyOn(govClient, 'getStatus').mockResolvedValue({
      checked_at: '2026-12-07T18:00:00Z',
      service: 'argus-governance',
      database_connected: true,
      cluster_id: 'security-lab',
      allowed_namespaces: ['argus-rbac-test'],
      gitops_configured: true,
      argocd_rbac_app: 'argus-rbac-test-rbac',
      sar_available: true,
      operator_auth_active: true,
      enforcement_boundary: 'argus-rbac-test only',
    });
    vi.spyOn(govClient, 'listValidations').mockResolvedValue({
      total: 1,
      validations: [
        {
          validation_id: 'rval_test_01',
          recommendation_id: 'rec_ae2f3734780d',
          security_domain: 'rbac',
          cluster_id: 'security-lab',
          target_namespace: 'argus-rbac-test',
          principal_id: 'security-lab:argus-rbac-test:pod-observer',
          target_name: 'pod-observer',
          manifest_bundle_hash: 'sha256:abcdef1234567890',
          configuration_snapshot_id: 'snap_1234',
          validation_status: 'invalid',
          affected_subjects: [
            {
              kind: 'ServiceAccount',
              namespace: 'argus-rbac-test',
              name: 'pod-observer',
              target_principal: true,
              impact_summary: 'target',
              removed_count: 1,
              added_count: 0,
            },
            {
              kind: 'ServiceAccount',
              namespace: 'argus-rbac-test',
              name: 'shared-observer',
              target_principal: false,
              impact_summary: 'sibling impacted',
              removed_count: 1,
              added_count: 0,
            },
          ],
          permissions_before: [
            {
              query: {
                api_group: '',
                resource: 'pods',
                verb: 'delete',
                target_namespace: 'argus-rbac-test',
              },
              allowed: true,
            },
          ],
          permissions_after: [
            {
              query: {
                api_group: '',
                resource: 'pods',
                verb: 'delete',
                target_namespace: 'argus-rbac-test',
              },
              allowed: false,
            },
          ],
          newly_granted: [],
          removed_permissions: [
            {
              query: {
                api_group: '',
                resource: 'pods',
                verb: 'delete',
                target_namespace: 'argus-rbac-test',
              },
              allowed: true,
            },
          ],
          remaining_excessive_permissions: [],
          required_permissions_at_risk: [],
          ordered_change_plan: [],
          unsupported_semantics: [],
          authorization_baseline: {
            authz_run_id: 'authz_1',
            cluster_id: 'security-lab',
            namespace: 'argus-rbac-test',
            principal_id: 'security-lab:argus-rbac-test:pod-observer',
            principal_name: 'system:serviceaccount:argus-rbac-test:pod-observer',
            phase: 'baseline',
            status: 'passed',
            total_checks: 1,
            allowed_count: 1,
            denied_count: 0,
            inconclusive_count: 0,
            model_mismatch_count: 0,
            results: [
              {
                query: {
                  api_group: '',
                  resource: 'pods',
                  verb: 'delete',
                  target_namespace: 'argus-rbac-test',
                },
                modeled_allowed: true,
                allowed: true,
                denied: false,
                classification: 'observed',
                latency_ms: 4,
                executed_at: '2026-12-07T18:00:00Z',
              },
            ],
            started_at: '2026-12-07T18:00:00Z',
            completed_at: '2026-12-07T18:00:00Z',
          },
          warnings: [],
          blocking_errors: ['Shared Role edit impacts sibling ServiceAccount shared-observer'],
          proposed_policy_yaml: '',
          original_policy_yaml: '',
          checks: [],
          validated_at: '2026-12-07T18:00:00Z',
        },
      ],
    });
    vi.spyOn(govClient, 'listApprovals').mockResolvedValue({ total: 0, approvals: [] });
    vi.spyOn(govClient, 'listEnforcements').mockResolvedValue({
      total: 1,
      enforcements: [
        {
          enforcement_id: 'enf_01',
          recommendation_id: 'rec_ae2f3734780d',
          validation_id: 'rval_test_01',
          approval_id: 'app_01',
          change_id: 'chg_01',
          security_domain: 'rbac',
          cluster_id: 'security-lab',
          namespace: 'argus-rbac-test',
          principal_id: 'security-lab:argus-rbac-test:pod-observer',
          target_name: 'pod-observer',
          manifest_bundle_hash: 'sha256:abcdef',
          configuration_snapshot_id: 'snap_1234',
          status: 'verified',
          enforcement_mode: 'gitops_argocd',
          git_repo_url: 'http://argus-gitops:8085/argus-policies.git',
          previous_git_commit_sha: '1111111111',
          git_commit_sha: '2222222222',
          argocd_app_name: 'argus-rbac-test-rbac',
          argocd_sync_status: 'Synced',
          argocd_health_status: 'Healthy',
          requested_by: 'operator',
          post_authz_run_id: 'authz_post_1',
          started_at: '2026-12-07T18:00:00Z',
        },
      ],
    });
    vi.spyOn(govClient, 'listRollbacks').mockResolvedValue({ total: 0, rollbacks: [] });
    vi.spyOn(govClient, 'listAudit').mockResolvedValue({ total: 0, events: [] });

    renderWithProviders(<GovernancePage />);
    expect(await screen.findByText('RBAC Governance')).toBeInTheDocument();
    expect(await screen.findByText('delete core/pods')).toBeInTheDocument();
    expect(screen.getByText('SAR Allow')).toBeInTheDocument();
    expect(screen.getByText(/Shared Role edit impacts sibling/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Approve/i })).toBeDisabled();

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /Enforcements & Rollbacks/i }));
    expect(await screen.findByText('enf_01')).toBeInTheDocument();
    expect(screen.getByText('Synced')).toBeInTheDocument();
  });
});
