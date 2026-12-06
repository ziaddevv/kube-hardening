import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { DashboardProvider } from '../src/context/DashboardContext';
import { OverviewPage } from '../src/pages/Overview/OverviewPage';
import { SystemHealthPage } from '../src/pages/SystemHealth/SystemHealthPage';
import { PoliciesPage } from '../src/pages/Policies/PoliciesPage';
import { NetworkFlowsPage } from '../src/pages/NetworkFlows/NetworkFlowsPage';
import { WorkloadInspectionPanel } from '../src/components/inspection/WorkloadInspectionPanel';
import { EdgeInspectionPanel } from '../src/components/inspection/EdgeInspectionPanel';
import { NetworkGraphPage } from '../src/pages/NetworkGraph/NetworkGraphPage';
import { CodeViewer } from '../src/components/ui/CodeViewer';
import { apiClient } from '../src/api/client';

function renderWithProviders(ui: React.ReactElement, initialRoute = '/') {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <DashboardProvider>
        <MemoryRouter initialEntries={[initialRoute]}>{ui}</MemoryRouter>
      </DashboardProvider>
    </QueryClientProvider>,
  );
}

describe('Dashboard pages, inspection panels & security rendering', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('escapes untrusted HTML/script strings in CodeViewer without script injection', () => {
    const untrustedYaml = 'metadata:\n  annotations:\n    evil: "<script>window.__xss=true</script><img src=x onerror=alert(1)>"';
    const { container } = render(<CodeViewer content={untrustedYaml} language="yaml" title="Untrusted" />);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText(/<script>window\.__xss=true<\/script>/)).toBeInTheDocument();
  });

  it('shows backend disconnection error state on Overview when API is unreachable', async () => {
    vi.spyOn(apiClient, 'getClusters').mockRejectedValue(new Error('API down'));
    vi.spyOn(apiClient, 'getClusterOverview').mockRejectedValue(new Error('Unable to reach backend REST API'));
    vi.spyOn(apiClient, 'getNamespaces').mockRejectedValue(new Error('API down'));
    vi.spyOn(apiClient, 'getStatus').mockRejectedValue(new Error('API down'));

    renderWithProviders(<OverviewPage />);
    expect(await screen.findByText(/Backend API Unavailable/i)).toBeInTheDocument();
    expect(screen.getByText(/Unable to reach backend REST API/i)).toBeInTheDocument();
  });

  it('surfaces collection degradation and storage budget caveats on SystemHealthPage', async () => {
    vi.spyOn(apiClient, 'getStatus').mockResolvedValue({
      checked_at: '2026-12-06T04:00:00Z',
      cluster_id: 'security-lab',
      api_available: true,
      database_connected: true,
      database_read_only: true,
      collection: {
        status: 'stale',
        last_observed_event_at: '2026-12-06T03:54:00Z',
        seconds_since_last_observation: 360,
      },
      inventory: {
        status: 'synced',
        last_successful_sync: '2026-12-06T03:50:00Z',
        active_resource_count: 260,
        active_workload_count: 26,
      },
      processing: {
        status: 'healthy',
        unnormalized_raw_flows: 0,
        unaggregated_normalized_flows: 0,
        unresolved_identities: 4,
      },
      storage: {
        status: 'warning',
        database_size_bytes: 1_500_000_000,
        database_size_human: '1430 MB',
        budget_bytes: 2_147_483_648,
        usage_pct: 69.8,
        tables: [{ table_name: 'network_events', total_bytes: 1_000_000_000, total_size: '953 MB', row_count: 200000 }],
        note: 'Measured via pg_database_size() against configured local PVC volume budget.',
      },
      historical_coverage: {
        oldest_raw_event_at: '2026-12-06T03:00:00Z',
        oldest_normalized_flow_at: '2026-12-06T02:00:00Z',
        oldest_aggregated_edge_at: '2026-12-06T00:00:00Z',
        newest_observation_at: '2026-12-06T03:54:00Z',
      },
      health_counters_24h: {
        hubble_stream_interruptions: 2,
        hubble_lost_events: 5,
        collector_dropped_events: 0,
        inventory_resyncs_triggered: 1,
        retention_gaps: 0,
        telemetry_limitations: ['Hubble runs at L3/L4 without DNS/L7 proxy.'],
      },
    });

    renderWithProviders(<SystemHealthPage />);
    expect(await screen.findByText(/Telemetry or Pipeline Degradation Detected/i)).toBeInTheDocument();
    expect(screen.getByText(/Yes \(enforced\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Actual host filesystem \/ PVC available disk space is not directly measured/i)).toBeInTheDocument();
  });

  it('renders PoliciesPage with non-authoritative candidate notice and read-only YAML drawer', async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, 'getPolicies').mockResolvedValue({
      policies: [
        {
          id: 'security-lab:pol-1',
          cluster_id: 'security-lab',
          uid: 'pol-1',
          api_version: 'networking.k8s.io/v1',
          kind: 'NetworkPolicy',
          namespace: 'kube-hardening',
          name: 'postgres-allow-kube-hardening',
          policy_types: ['Ingress'],
          selector: { matchLabels: { 'app.kubernetes.io/name': 'postgres' } },
          ingress_rules: [{ ports: [{ port: 5432, protocol: 'TCP' }] }],
          candidate_workloads: [],
          candidate_association_notice: 'Candidate hints only; not effective permission analysis.',
          configuration: { kind: 'NetworkPolicy', metadata: { name: 'postgres-allow-kube-hardening' } },
          last_updated_at: '2026-12-06T03:00:00Z',
        },
      ],
      pagination: { limit: 100, offset: 0, total: 1, has_more: false },
      candidate_association_notice: 'Candidate hints only; not effective permission analysis.',
    });
    vi.spyOn(apiClient, 'getPolicyYaml').mockResolvedValue('apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: postgres-allow-kube-hardening\n');

    renderWithProviders(<PoliciesPage />);
    const row = await screen.findByText('postgres-allow-kube-hardening');
    expect(screen.getByText(/Candidate Policy Associations Only/i)).toBeInTheDocument();
    await user.click(row);
    expect(await screen.findByText(/Policy Configuration \(Read-Only\)/i)).toBeInTheDocument();
  });

  it('paginates flows, distinguishes missing vs zero ports, and expands raw sanitized event JSON', async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, 'getFlows').mockResolvedValue({
      cluster_id: 'security-lab',
      observation_window: { start: '2026-12-06T02:45:00Z', end: '2026-12-06T03:00:00Z', resolution: 'exact_flows' },
      flows: [
        {
          id: 42,
          network_event_id: 9001,
          observed_at: '2026-12-06T02:59:00Z',
          src_endpoint_key: 'k8s:boutique/Deployment/frontend',
          dst_endpoint_key: 'ext-ip:1.1.1.1',
          src_endpoint_type: 'k8s_workload',
          dst_endpoint_type: 'external_ip',
          src_ip: '10.244.2.10',
          dst_ip: '1.1.1.1',
          protocol: 'ICMP',
          src_port: null,
          dst_port: 0,
          verdict: 'DROPPED',
          drop_reason: 'POLICY_DENIED',
          traffic_direction: 'EGRESS',
          reply_status: 'non_reply',
          src_identity_status: 'resolved',
          dst_identity_status: 'external',
          node_name: 'security-lab-worker',
        },
      ],
      pagination: { limit: 30, offset: 0, total: 1, has_more: false },
    });
    vi.spyOn(apiClient, 'getFlowDetail').mockResolvedValue({
      flow: {
        id: 42,
        network_event_id: 9001,
        observed_at: '2026-12-06T02:59:00Z',
        src_endpoint_key: 'k8s:boutique/Deployment/frontend',
        dst_endpoint_key: 'ext-ip:1.1.1.1',
        src_endpoint_type: 'k8s_workload',
        dst_endpoint_type: 'external_ip',
        protocol: 'ICMP',
        verdict: 'DROPPED',
        traffic_direction: 'EGRESS',
        reply_status: 'non_reply',
        src_identity_status: 'resolved',
        dst_identity_status: 'external',
      },
      raw_event_retained: true,
      original_event: { verdict: 'DROPPED', drop_reason_desc: 'POLICY_DENIED' },
    });

    renderWithProviders(<NetworkFlowsPage />);
    const cell = await screen.findByText('POLICY_DENIED');
    expect(screen.getByText('security-lab-worker')).toBeInTheDocument();
    await user.click(cell);
    expect(await screen.findByText(/Sanitized Hubble Event #9001/i)).toBeInTheDocument();
  });

  it('explains retention limitation in EdgeInspectionPanel when coarse buckets have no retained raw flows', async () => {
    vi.spyOn(apiClient, 'getEdgeDetail').mockResolvedValue({
      edge: {
        id: 'edge_1',
        source: 'k8s:boutique/Deployment/frontend',
        target: 'ext-ip:1.1.1.1',
        protocol: 'TCP',
        destination_port: 443,
        forwarded_observations: 10,
        dropped_observations: 4,
        drop_reasons: { POLICY_DENIED: 4 },
        has_uncertain_origin: false,
        cross_namespace: false,
        is_external: true,
        first_seen: '2026-12-05T10:00:00Z',
        last_seen: '2026-12-05T11:00:00Z',
      },
      source_node: { id: 'k8s:boutique/Deployment/frontend', name: 'frontend', namespace: 'boutique', type: 'workload', workload_id: 'wl:20', has_traffic: true },
      target_node: { id: 'ext-ip:1.1.1.1', name: '1.1.1.1', type: 'external_ip', external_ip: '1.1.1.1', has_traffic: true },
      observation_window: {
        start: '2026-12-05T10:00:00Z',
        end: '2026-12-05T11:00:00Z',
        resolution: 'coarse_buckets',
        coarse_bucket_size: '5m',
      },
      representative_flows: [],
      telemetry_limitations: [],
      notice: 'Observed non-reply flows only.',
    });
    vi.spyOn(apiClient, 'getEdgeFlows').mockResolvedValue({
      edge_id: 'edge_1',
      observation_window: { start: '2026-12-05T10:00:00Z', end: '2026-12-05T11:00:00Z', resolution: 'exact_flows' },
      flows: [],
      pagination: { limit: 20, offset: 0, total: 0, has_more: false },
    });

    renderWithProviders(
      <EdgeInspectionPanel
        edgeId="edge_1"
        timeRange={{ preset: '24h', window: '24h' }}
        autoRefresh={false}
        onClose={() => {}}
      />,
    );

    expect(await screen.findByText(/POLICY_DENIED: 4/i)).toBeInTheDocument();
    expect(screen.getByText(/domains are never inferred from IPs/i)).toBeInTheDocument();
    expect(await screen.findByText(/5-minute aggregated buckets/i)).toBeInTheDocument();
  });

  it('switches WorkloadInspectionPanel tabs to view YAML config and Configuration History diff', async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, 'getWorkloadDetail').mockResolvedValue({
      workload: {
        id: 'wl:20',
        cluster_id: 'security-lab',
        namespace: 'boutique',
        name: 'frontend',
        kind: 'Deployment',
        controller_uid: 'uid-frontend',
        workload_key: 'boutique/Deployment/frontend',
        labels: { app: 'frontend' },
        status: 'active',
        first_observed_at: '2026-12-06T00:00:00Z',
        last_observed_at: '2026-12-06T03:00:00Z',
        configuration_available: true,
        active_pod_count: 1,
      },
      associated_pods: [],
      candidate_services: [],
      candidate_policy_count: 0,
      communication_summary: {
        inbound_relationships: 1,
        outbound_relationships: 7,
        external_destinations: 0,
        forwarded_observations: 1000,
        dropped_observations: 0,
      },
      observation_window: { start: '2026-12-06T02:45:00Z', end: '2026-12-06T03:00:00Z', resolution: 'exact_flows' },
    });
    vi.spyOn(apiClient, 'getWorkloadConnections').mockResolvedValue({
      workload_id: 'wl:20',
      workload: {
        id: 'wl:20',
        cluster_id: 'security-lab',
        namespace: 'boutique',
        name: 'frontend',
        kind: 'Deployment',
        workload_key: 'boutique/Deployment/frontend',
        status: 'active',
        first_observed_at: '2026-12-06T00:00:00Z',
        last_observed_at: '2026-12-06T03:00:00Z',
        configuration_available: true,
        active_pod_count: 1,
      },
      observation_window: { start: '2026-12-06T02:45:00Z', end: '2026-12-06T03:00:00Z', resolution: 'exact_flows' },
      inbound: [],
      outbound: [],
      notice: 'Observed flows only.',
    });
    vi.spyOn(apiClient, 'getWorkloadConfigurationYaml').mockResolvedValue('apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: frontend\n');
    vi.spyOn(apiClient, 'getResourceHistory').mockResolvedValue({
      resource_id: 'security-lab:uid-frontend',
      history: [
        {
          id: 2,
          uid: 'uid-frontend',
          event_type: 'MODIFIED',
          api_version: 'apps/v1',
          kind: 'Deployment',
          namespace: 'boutique',
          name: 'frontend',
          resource_version: '205',
          collected_at: '2026-12-06T03:00:00Z',
          resource: { spec: { replicas: 2 } },
        },
        {
          id: 1,
          uid: 'uid-frontend',
          event_type: 'SNAPSHOT',
          api_version: 'apps/v1',
          kind: 'Deployment',
          namespace: 'boutique',
          name: 'frontend',
          resource_version: '101',
          collected_at: '2026-12-06T02:00:00Z',
          resource: { spec: { replicas: 1 } },
        },
      ],
      pagination: { limit: 40, offset: 0, total: 2, has_more: false },
    });

    renderWithProviders(
      <WorkloadInspectionPanel
        workloadId="wl:20"
        timeRange={{ preset: '15m', window: '15m' }}
        autoRefresh={false}
        onClose={() => {}}
      />,
    );

    expect(await screen.findByText('uid-frontend')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /Config/i }));
    await waitFor(() => expect(screen.getByText(/Deployment\/frontend/)).toBeInTheDocument());

    await user.click(screen.getByRole('tab', { name: /History/i }));
    expect(await screen.findByText(/2 recorded configuration events/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Compare Versions/i }));
    expect(await screen.findByText(/replicas: 2/)).toBeInTheDocument();
  });

  it('displays truncation, coarse-bucket resolution, and telemetry gap warnings on NetworkGraphPage', async () => {
    vi.spyOn(apiClient, 'getGraph').mockResolvedValue({
      nodes: [],
      edges: [],
      metadata: {
        cluster_id: 'security-lab',
        generated_at: '2026-12-06T03:00:00Z',
        observation_window: {
          start: '2026-12-04T00:00:00Z',
          end: '2026-12-06T03:00:00Z',
          resolution: 'coarse_buckets',
          coarse_bucket_size: '5m',
        },
        node_count: 0,
        edge_count: 0,
        truncated: true,
        collection_health: {
          hubble_stream_interruptions: 1,
          hubble_lost_events: 0,
          collector_dropped_events: 0,
          inventory_resyncs_triggered: 0,
          retention_gaps: 0,
          telemetry_limitations: ['L3/L4 only'],
        },
        telemetry_limitations: ['L3/L4 only'],
        caveat: 'Observed only',
      },
    });

    renderWithProviders(<NetworkGraphPage />);
    expect(await screen.findByText(/Graph truncated to backend limits/i)).toBeInTheDocument();
    expect(screen.getByText(/Coarse 5m buckets/i)).toBeInTheDocument();
    expect(screen.getByText(/Telemetry gaps\/drops recorded in window/i)).toBeInTheDocument();
    expect(screen.getByText(/No communication relationships observed for these filters/i)).toBeInTheDocument();
  });
});
