import React, { useMemo } from 'react';
import { diffLines } from 'diff';
import { cn } from '../../utils/cn';

interface DiffViewerProps {
  leftLabel: string;
  rightLabel: string;
  leftText: string;
  rightText: string;
}

export const DiffViewer: React.FC<DiffViewerProps> = ({ leftLabel, rightLabel, leftText, rightText }) => {
  const parts = useMemo(() => diffLines(leftText, rightText), [leftText, rightText]);

  const stats = useMemo(() => {
    let added = 0;
    let removed = 0;
    for (const part of parts) {
      const count = part.value.split('\n').filter((l, i, arr) => i < arr.length - 1 || l !== '').length;
      if (part.added) added += count;
      if (part.removed) removed += count;
    }
    return { added, removed };
  }, [parts]);

  return (
    <div className="overflow-hidden rounded-md border border-border bg-surface-subtle/50">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-elevated px-3 py-1.5 text-xs">
        <div className="flex items-center gap-2 font-mono text-[11px]">
          <span className="text-rose-600 dark:text-rose-400">- {leftLabel}</span>
          <span className="text-fg-muted">→</span>
          <span className="text-emerald-600 dark:text-emerald-400">+ {rightLabel}</span>
        </div>
        <div className="flex items-center gap-2 font-mono text-[11px]">
          <span className="text-emerald-600 dark:text-emerald-400">+{stats.added}</span>
          <span className="text-rose-600 dark:text-rose-400">-{stats.removed}</span>
        </div>
      </div>

      {stats.added === 0 && stats.removed === 0 ? (
        <div className="px-4 py-6 text-center text-xs text-fg-muted">
          No textual differences between the two selected sanitized snapshots.
        </div>
      ) : (
        <div className="max-h-[420px] overflow-auto font-mono text-[11px] leading-5">
          {parts.map((part, pIdx) => {
            const partLines = part.value.split('\n');
            if (partLines[partLines.length - 1] === '') partLines.pop();
            return partLines.map((line, lIdx) => (
              <div
                key={`${pIdx}-${lIdx}`}
                className={cn(
                  'whitespace-pre px-3',
                  part.added && 'bg-emerald-500/15 text-emerald-900 dark:text-emerald-200',
                  part.removed && 'bg-rose-500/15 text-rose-900 dark:text-rose-200',
                  !part.added && !part.removed && 'text-fg-muted',
                )}
              >
                <span className="mr-2 inline-block w-3 select-none opacity-70">
                  {part.added ? '+' : part.removed ? '-' : ' '}
                </span>
                {line}
              </div>
            ));
          })}
        </div>
      )}
    </div>
  );
};
