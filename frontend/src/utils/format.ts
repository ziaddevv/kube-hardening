export function formatNumber(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}

/**
 * Formats an optional port number, explicitly distinguishing missing (null/undefined)
 * from numeric zero (0).
 */
export function formatPort(port: number | null | undefined): string {
  if (port === null || port === undefined) return '—';
  return String(port);
}

export function formatTimestamp(ts: string | null | undefined): string {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

export function formatRelativeTime(ts: string | null | undefined, nowMs = Date.now()): string {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '—';
  const diffSec = Math.max(0, Math.floor((nowMs - d.getTime()) / 1000));
  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  return `${diffDays}d ago`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[exp]}`;
}

export function formatEndpointLabel(endpointKey: string): string {
  if (!endpointKey) return '—';
  if (endpointKey.startsWith('k8s:')) {
    const rest = endpointKey.slice(4);
    const parts = rest.split('/');
    if (parts.length === 3) return `${parts[0]}/${parts[2]}`;
    return rest;
  }
  if (endpointKey.startsWith('infra:')) {
    const rest = endpointKey.slice(6);
    const parts = rest.split('/');
    if (parts.length === 3) return `${parts[0]}/${parts[2]}`;
    return rest;
  }
  if (endpointKey.startsWith('pod:')) {
    const rest = endpointKey.slice(4);
    const parts = rest.split('/');
    if (parts.length === 3) return `${parts[0]}/${parts[2]}`;
    return rest;
  }
  if (endpointKey.startsWith('ext-ip:')) {
    return endpointKey.slice(7);
  }
  if (endpointKey.startsWith('ext-domain:')) {
    return endpointKey.slice(11);
  }
  if (endpointKey.startsWith('host:')) {
    return `host:${endpointKey.slice(5)}`;
  }
  return endpointKey;
}

export function resolutionLabel(resolution: string | undefined): {
  label: string;
  description: string;
  tone: 'emerald' | 'amber' | 'neutral';
} {
  switch (resolution) {
    case 'exact_flows':
      return {
        label: 'Exact flows',
        description: 'Computed directly from retained normalized flow observations.',
        tone: 'emerald',
      };
    case 'hybrid':
      return {
        label: 'Hybrid (exact + 5m buckets)',
        description: 'Combines 5-minute aggregated buckets for older time slices with exact flows for recent data.',
        tone: 'amber',
      };
    case 'coarse_buckets':
      return {
        label: 'Coarse 5m buckets',
        description: 'Computed from 5-minute aggregated communication buckets because the range predates raw/normalized flow retention.',
        tone: 'amber',
      };
    default:
      return {
        label: resolution || 'Unknown resolution',
        description: 'Observation resolution metadata.',
        tone: 'neutral',
      };
  }
}
