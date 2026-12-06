import { describe, expect, it } from 'vitest';
import {
  classifyEdgeStatus,
  formatEdgeLabel,
  formatNodeLabel,
  transformGraphToCytoscape,
} from '../src/utils/graphTransform';
import { formatPort, resolutionLabel } from '../src/utils/format';
import type { GraphEdge, GraphResponse } from '../src/types/api';

const baseMeta = {
  cluster_id: 'security-lab',
  generated_at: '2026-12-06T03:00:00Z',
  latest_observation_at: '2026-12-06T02:59:58Z',
  observation_window: {
    start: '2026-12-06T02:45:00Z',
    end: '2026-12-06T03:00:00Z',
    resolution: 'exact_flows' as const,
  },
  node_count: 3,
  edge_count: 3,
  truncated: false,
  collection_health: {
    hubble_stream_interruptions: 0,
    hubble_lost_events: 0,
    collector_dropped_events: 0,
    inventory_resyncs_triggered: 0,
    retention_gaps: 0,
    telemetry_limitations: [],
  },
  telemetry_limitations: [],
  caveat: 'Observed telemetry only.',
};

describe('graphTransform & formatting', () => {
  it('distinguishes missing port values from zero', () => {
    expect(formatPort(null)).toBe('—');
    expect(formatPort(undefined)).toBe('—');
    expect(formatPort(0)).toBe('0');
    expect(formatPort(7070)).toBe('7070');
  });

  it('classifies forwarded, dropped, mixed, and uncertain edges accurately', () => {
    const mk = (overrides: Partial<GraphEdge>): GraphEdge => ({
      id: 'edge_1',
      source: 'a',
      target: 'b',
      protocol: 'TCP',
      destination_port: 80,
      forwarded_observations: 0,
      dropped_observations: 0,
      has_uncertain_origin: false,
      cross_namespace: false,
      is_external: false,
      first_seen: '2026-12-06T02:50:00Z',
      last_seen: '2026-12-06T02:59:00Z',
      ...overrides,
    });

    expect(classifyEdgeStatus(mk({ forwarded_observations: 12 }))).toBe('forwarded');
    expect(classifyEdgeStatus(mk({ dropped_observations: 4 }))).toBe('dropped');
    expect(classifyEdgeStatus(mk({ forwarded_observations: 5, dropped_observations: 2 }))).toBe('mixed');
    expect(classifyEdgeStatus(mk({ forwarded_observations: 5, has_uncertain_origin: true }))).toBe('uncertain');
    expect(formatEdgeLabel(mk({ protocol: 'TCP', destination_port: 7070, forwarded_observations: 10, dropped_observations: 3 }))).toBe(
      'TCP:7070 (10 fwd / 3 drop)',
    );
  });

  it('preserves stable backend IDs, groups by namespace, and drops orphan edges for integrity', () => {
    const resp: GraphResponse = {
      nodes: [
        {
          id: 'k8s:boutique/Deployment/frontend',
          name: 'frontend',
          namespace: 'boutique',
          kind: 'Deployment',
          type: 'workload',
          workload_id: 'wl:20',
          status: 'active',
          has_traffic: true,
        },
        {
          id: 'k8s:boutique/Deployment/cartservice',
          name: 'cartservice',
          namespace: 'boutique',
          kind: 'Deployment',
          type: 'workload',
          workload_id: 'wl:162',
          status: 'active',
          has_traffic: true,
        },
        {
          id: 'ext-ip:1.1.1.1',
          name: '1.1.1.1',
          type: 'external_ip',
          external_ip: '1.1.1.1',
          status: 'external',
          has_traffic: true,
        },
      ],
      edges: [
        {
          id: 'edge_valid_internal',
          source: 'k8s:boutique/Deployment/frontend',
          target: 'k8s:boutique/Deployment/cartservice',
          protocol: 'TCP',
          destination_port: 7070,
          forwarded_observations: 120,
          dropped_observations: 0,
          has_uncertain_origin: false,
          cross_namespace: false,
          is_external: false,
          first_seen: '2026-12-06T02:50:00Z',
          last_seen: '2026-12-06T02:59:00Z',
        },
        {
          id: 'edge_valid_external_drop',
          source: 'k8s:boutique/Deployment/frontend',
          target: 'ext-ip:1.1.1.1',
          protocol: 'TCP',
          destination_port: 443,
          forwarded_observations: 0,
          dropped_observations: 6,
          drop_reasons: { POLICY_DENIED: 6 },
          has_uncertain_origin: false,
          cross_namespace: false,
          is_external: true,
          first_seen: '2026-12-06T02:50:00Z',
          last_seen: '2026-12-06T02:59:00Z',
        },
        {
          id: 'edge_orphan_target',
          source: 'k8s:boutique/Deployment/frontend',
          target: 'k8s:missing/Deployment/ghost',
          protocol: 'TCP',
          destination_port: 9999,
          forwarded_observations: 1,
          dropped_observations: 0,
          has_uncertain_origin: false,
          cross_namespace: true,
          is_external: false,
          first_seen: '2026-12-06T02:50:00Z',
          last_seen: '2026-12-06T02:59:00Z',
        },
      ],
      metadata: baseMeta,
    };

    const res = transformGraphToCytoscape(resp, { groupByNamespace: true });
    expect(res.namespaces).toEqual(['boutique']);
    expect(res.nodeMap.size).toBe(3);
    // Orphan edge must be excluded for Cytoscape referential integrity
    expect(res.edgeMap.size).toBe(2);
    expect(res.edgeMap.has('edge_orphan_target')).toBe(false);

    const groupEl = res.elements.find((e) => e.data?.id === 'ns-group:boutique');
    expect(groupEl).toBeDefined();

    const frontendEl = res.elements.find((e) => e.data?.id === 'k8s:boutique/Deployment/frontend');
    expect(frontendEl?.data?.parent).toBe('ns-group:boutique');
    expect(frontendEl?.data?.workloadId).toBe('wl:20');

    const extEl = res.elements.find((e) => e.data?.id === 'ext-ip:1.1.1.1');
    expect(extEl?.data?.parent).toBeUndefined();
    expect(formatNodeLabel(resp.nodes[2]!)).toBe('1.1.1.1');
  });

  it('reports resolution labels for exact, hybrid, and coarse buckets', () => {
    expect(resolutionLabel('exact_flows').tone).toBe('emerald');
    expect(resolutionLabel('hybrid').tone).toBe('amber');
    expect(resolutionLabel('coarse_buckets').label).toContain('5m');
  });
});
