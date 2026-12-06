import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError, apiClient, clearEtagCache, timeRangeParams } from '../src/api/client';

describe('apiClient', () => {
  afterEach(() => {
    clearEtagCache();
    vi.restoreAllMocks();
  });

  it('serializes preset and custom UTC time windows correctly', () => {
    expect(timeRangeParams({ preset: '15m', window: '15m' })).toEqual({ window: '15m' });
    expect(
      timeRangeParams({
        preset: 'custom',
        start: '2026-12-06T01:00:00Z',
        end: '2026-12-06T02:00:00Z',
      }),
    ).toEqual({
      start: '2026-12-06T01:00:00Z',
      end: '2026-12-06T02:00:00Z',
    });
  });

  it('sends If-None-Match on subsequent graph polls and returns cached data on HTTP 304', async () => {
    const sampleGraph = {
      nodes: [{ id: 'k8s:boutique/Deployment/frontend', name: 'frontend', type: 'workload', has_traffic: true }],
      edges: [],
      metadata: {
        cluster_id: 'security-lab',
        generated_at: '2026-12-06T03:00:00Z',
        observation_window: { start: '2026-12-06T02:45:00Z', end: '2026-12-06T03:00:00Z', resolution: 'exact_flows' },
        node_count: 1,
        edge_count: 0,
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
        caveat: 'observed',
      },
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleGraph), {
          status: 200,
          headers: { 'Content-Type': 'application/json', ETag: '"abc123"' },
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 304 }));

    vi.stubGlobal('fetch', fetchMock);

    const first = await apiClient.getGraph({ clusterId: 'security-lab', namespace: 'boutique', timeRange: { preset: '15m', window: '15m' } });
    expect(first.nodes).toHaveLength(1);

    const second = await apiClient.getGraph({ clusterId: 'security-lab', namespace: 'boutique', timeRange: { preset: '15m', window: '15m' } });
    expect(second.nodes).toHaveLength(1);

    const secondCallInit = fetchMock.mock.calls[1]?.[1] as RequestInit;
    expect((secondCallInit.headers as Record<string, string>)['If-None-Match']).toBe('"abc123"');
  });

  it('throws structured ApiClientError on backend disconnection or HTTP error', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValueOnce(new TypeError('Failed to fetch')));
    await expect(apiClient.getClusters()).rejects.toBeInstanceOf(ApiClientError);

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce(
        new Response(JSON.stringify({ error: { code: 'secrets_excluded', message: 'Secrets are forbidden' } }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );
    await expect(apiClient.getClusters()).rejects.toMatchObject({
      status: 403,
      code: 'secrets_excluded',
      message: 'Secrets are forbidden',
    });
  });
});
