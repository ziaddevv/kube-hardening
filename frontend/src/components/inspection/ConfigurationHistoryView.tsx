import React, { useMemo, useState } from 'react';
import yaml from 'js-yaml';
import { GitCompare, History } from 'lucide-react';
import { useResourceHistory } from '../../hooks/useApi';
import { formatTimestamp } from '../../utils/format';
import { Badge, Button, EmptyState, ErrorState, LoadingState, NoticeBanner } from '../ui/Primitives';
import { CodeViewer } from '../ui/CodeViewer';
import { DiffViewer } from '../ui/DiffViewer';

function serializeSpec(spec: unknown, fmt: 'yaml' | 'json'): string {
  if (!spec) return '# No sanitized manifest payload recorded for this version';
  if (fmt === 'json') {
    return JSON.stringify(spec, null, 2);
  }
  try {
    return yaml.dump(spec, { noRefs: true, lineWidth: 120 });
  } catch {
    return JSON.stringify(spec, null, 2);
  }
}

export const ConfigurationHistoryView: React.FC<{
  resourceId: string | null;
  currentResource?: unknown;
}> = ({ resourceId, currentResource }) => {
  const historyQuery = useResourceHistory(resourceId, Boolean(resourceId));
  const [selectedIdx, setSelectedIdx] = useState<number>(0);
  const [compareIdx, setCompareIdx] = useState<number | null>(null);
  const [format, setFormat] = useState<'yaml' | 'json'>('yaml');

  const entries = historyQuery.data?.history ?? [];

  const activeEntry = entries[selectedIdx];
  const compareEntry = compareIdx !== null ? entries[compareIdx] : null;

  const activeText = useMemo(
    () => serializeSpec(activeEntry?.resource, format),
    [activeEntry, format],
  );
  const compareText = useMemo(
    () => serializeSpec(compareEntry?.resource ?? currentResource, format),
    [compareEntry, currentResource, format],
  );

  if (!resourceId) {
    return (
      <EmptyState
        title="No controller resource UID linked"
        description="Configuration history requires a tracked Kubernetes resource UID."
      />
    );
  }

  if (historyQuery.isLoading) return <LoadingState label="Loading resource configuration history…" />;
  if (historyQuery.isError) {
    return (
      <ErrorState
        message={(historyQuery.error as Error).message}
        onRetry={() => void historyQuery.refetch()}
      />
    );
  }

  if (entries.length === 0) {
    return (
      <EmptyState
        title="No historical configuration snapshots yet"
        description="Resource lifecycle mutations (SNAPSHOT, ADDED, MODIFIED, DELETED) appear here as observed by the collector."
      />
    );
  }

  const eventTone = (ev: string) => {
    switch (ev) {
      case 'ADDED':
        return 'emerald' as const;
      case 'MODIFIED':
        return 'amber' as const;
      case 'DELETED':
        return 'rose' as const;
      default:
        return 'sky' as const;
    }
  };

  return (
    <div className="space-y-3">
      <NoticeBanner tone="info" title="Opaque Kubernetes Resource Versions">
        Entries are ordered by collector observation timestamp (newest first). Kubernetes{' '}
        <code className="font-mono">resourceVersion</code> values are opaque strings and are not assumed to be globally
        ordered numbers.
      </NoticeBanner>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-fg">
          <History className="h-3.5 w-3.5 text-accent" />
          <span>{entries.length} recorded configuration events</span>
        </div>
        <div className="flex items-center gap-1.5">
          <Button variant={format === 'yaml' ? 'primary' : 'secondary'} onClick={() => setFormat('yaml')}>
            YAML
          </Button>
          <Button variant={format === 'json' ? 'primary' : 'secondary'} onClick={() => setFormat('json')}>
            JSON
          </Button>
          {entries.length > 1 && (
            <Button
              variant={compareIdx !== null ? 'primary' : 'secondary'}
              onClick={() => setCompareIdx((prev) => (prev === null ? Math.min(1, entries.length - 1) : null))}
            >
              <GitCompare className="h-3.5 w-3.5" />
              {compareIdx !== null ? 'Close Diff' : 'Compare Versions'}
            </Button>
          )}
        </div>
      </div>

      {/* Timeline list */}
      <div className="max-h-48 overflow-auto rounded-md border border-border divide-y divide-border bg-surface-elevated">
        {entries.map((entry, idx) => {
          const isCurrent = idx === 0;
          const isSelected = idx === selectedIdx;
          const isCompare = idx === compareIdx;
          return (
            <div
              key={entry.id}
              className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs ${
                isSelected ? 'bg-accent/10' : 'hover:bg-surface-subtle/60'
              }`}
            >
              <button
                type="button"
                onClick={() => setSelectedIdx(idx)}
                className="flex min-w-0 flex-1 items-center gap-2 text-left"
              >
                <Badge tone={eventTone(entry.event_type)}>{entry.event_type}</Badge>
                {isCurrent ? (
                  <Badge tone="emerald">Current</Badge>
                ) : (
                  <Badge tone="neutral">Historical</Badge>
                )}
                <span className="font-mono text-[11px] text-fg-muted">rv:{entry.resource_version || '—'}</span>
                <span className="truncate font-mono text-[11px] text-fg">{formatTimestamp(entry.collected_at)}</span>
              </button>
              {compareIdx !== null && idx !== selectedIdx && (
                <Button
                  variant={isCompare ? 'primary' : 'ghost'}
                  onClick={() => setCompareIdx(idx)}
                >
                  {isCompare ? 'Comparing' : 'Diff vs this'}
                </Button>
              )}
            </div>
          );
        })}
      </div>

      {/* Diff View or Single Snapshot View */}
      {compareIdx !== null && activeEntry && compareEntry ? (
        <DiffViewer
          leftLabel={`${compareEntry.event_type} rv:${compareEntry.resource_version} (${formatTimestamp(compareEntry.collected_at)})`}
          rightLabel={`${activeEntry.event_type} rv:${activeEntry.resource_version} (${formatTimestamp(activeEntry.collected_at)})`}
          leftText={compareText}
          rightText={activeText}
        />
      ) : activeEntry ? (
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs">
            <Badge tone={selectedIdx === 0 ? 'emerald' : 'amber'}>
              {selectedIdx === 0 ? 'Current Snapshot' : 'Historical Snapshot'}
            </Badge>
            <span className="font-mono text-[11px] text-fg-muted">
              {activeEntry.event_type} · rv:{activeEntry.resource_version} · {formatTimestamp(activeEntry.collected_at)}
            </span>
          </div>
          <CodeViewer
            content={activeText}
            language={format}
            title={`${activeEntry.kind}/${activeEntry.name}`}
            maxHeightClass="max-h-[380px]"
          />
        </div>
      ) : null}
    </div>
  );
};
