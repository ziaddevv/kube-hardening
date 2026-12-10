import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { AnalysisProgressFeed } from '../components/ai/AnalysisProgressFeed';
import type { AnalysisRunRecord } from '../types/ai';

function makeRun(overrides: Partial<AnalysisRunRecord> = {}): AnalysisRunRecord {
  return {
    analysis_id: 'an_test123',
    security_domain: 'network',
    workflow: 'policy_creation',
    cluster_id: 'security-lab',
    workload_id: 'wl:20',
    workload_namespace: 'boutique',
    workload_name: 'frontend',
    observation_window: { window: '15m' },
    model_provider: 'openai',
    model_name: 'gpt-6.2-sol',
    prompt_version: 'v1.0.0',
    status: 'running',
    progress_stage: 'investigating_tools',
    progress_detail: 'Executing read-only Argus tools: get_workload_configuration',
    input_tokens: 1000,
    output_tokens: 200,
    total_tokens: 1200,
    estimated_cost_usd: 0.01,
    tool_call_count: 1,
    tool_calls: [
      {
        sequence_no: 1,
        tool_name: 'get_workload_configuration',
        sanitized_args: { workload_id: 'wl:20' },
        status: 'ok',
        evidence_references: ['wl:20'],
        result_summary: 'configuration for wl:20',
        duration_ms: 14,
        created_at: '2026-12-10T16:00:00Z',
      },
    ],
    created_at: '2026-12-10T16:00:00Z',
    updated_at: '2026-12-10T16:00:05Z',
    ...overrides,
  };
}

describe('AnalysisProgressFeed', () => {
  it('renders completed tasks top-to-bottom followed by the currently running task and nested tool calls', () => {
    render(<AnalysisProgressFeed run={makeRun()} />);

    expect(screen.getByText('Validating request & provider readiness')).toBeInTheDocument();
    expect(screen.getByText('Retrieving workload configuration, ANL & collection health')).toBeInTheDocument();
    expect(screen.getByText('Analyzing workload context & Aggregated Network Logs')).toBeInTheDocument();
    expect(screen.getByText('Investigating cluster evidence via read-only Argus tools')).toBeInTheDocument();

    // 3 completed prior stages + 1 running stage
    expect(screen.getAllByText('Completed')).toHaveLength(3);
    expect(screen.getByText('Running…')).toBeInTheDocument();
    expect(screen.getByText('get_workload_configuration')).toBeInTheDocument();
  });

  it('renders RBAC stage names and never shows "(advisory only)" when completed', () => {
    render(
      <AnalysisProgressFeed
        run={makeRun({
          security_domain: 'rbac',
          workflow: 'role_refinement',
          service_account_namespace: 'argus-rbac-test',
          service_account_name: 'pod-observer',
          status: 'completed',
          progress_stage: 'completed',
          progress_detail: 'Completed RBAC recommendation',
          recommendation_id: 'rec_rbac1',
        })}
      />,
    );

    expect(screen.getByText('Retrieving ServiceAccount RBAC inventory, AAL & audit health')).toBeInTheDocument();
    expect(screen.getByText('Recommendation ready for review')).toBeInTheDocument();
    expect(screen.queryByText(/advisory only/i)).not.toBeInTheDocument();
  });
});
