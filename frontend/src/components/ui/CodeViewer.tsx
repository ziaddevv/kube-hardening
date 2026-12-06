import React, { useMemo, useState } from 'react';
import { Check, Copy, Search } from 'lucide-react';
import { cn } from '../../utils/cn';
import { Button } from './Primitives';

interface CodeViewerProps {
  content: string;
  language: 'yaml' | 'json';
  title?: string;
  maxHeightClass?: string;
  headerRight?: React.ReactNode;
}

/**
 * Pure-React syntax-highlighted, read-only YAML/JSON viewer.
 * All Kubernetes manifests and Hubble logs are rendered exclusively as React text nodes
 * (never dangerouslySetInnerHTML), preventing HTML or script injection from untrusted payloads.
 */
export const CodeViewer: React.FC<CodeViewerProps> = ({
  content,
  language,
  title,
  maxHeightClass = 'max-h-[520px]',
  headerRight,
}) => {
  const [search, setSearch] = useState('');
  const [copied, setCopied] = useState(false);

  const lines = useMemo(() => content.split('\n'), [content]);

  const matchCount = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return 0;
    return lines.reduce((acc, line) => (line.toLowerCase().includes(q) ? acc + 1 : acc), 0);
  }, [lines, search]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const renderLine = (line: string) => {
    if (language === 'yaml') {
      const trimmed = line.trimStart();
      if (trimmed.startsWith('#')) {
        return <span className="text-fg-muted italic">{line}</span>;
      }
      const match = /^(\s*(?:-\s+)?)([^:\s][^:]*)(:)(.*)$/.exec(line);
      if (match) {
        const [, indent, key, colon, rest] = match;
        return (
          <>
            <span>{indent}</span>
            <span className="text-sky-700 dark:text-sky-300">{key}</span>
            <span className="text-fg-muted">{colon}</span>
            <span className="text-emerald-700 dark:text-emerald-300">{rest}</span>
          </>
        );
      }
      return <span>{line}</span>;
    }

    // JSON lightweight token rendering
    const jsonMatch = /^(\s*)("[^"]+")(:)(.*)$/.exec(line);
    if (jsonMatch) {
      const [, indent, key, colon, rest] = jsonMatch;
      return (
        <>
          <span>{indent}</span>
          <span className="text-sky-700 dark:text-sky-300">{key}</span>
          <span className="text-fg-muted">{colon}</span>
          <span className="text-amber-700 dark:text-amber-300">{rest}</span>
        </>
      );
    }
    return <span>{line}</span>;
  };

  const q = search.trim().toLowerCase();

  return (
    <div className="overflow-hidden rounded-md border border-border bg-surface-subtle/50">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-elevated px-2.5 py-1.5">
        <div className="flex items-center gap-2">
          {title && <span className="text-xs font-medium text-fg">{title}</span>}
          <span className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] uppercase text-fg-muted">
            {language} · read-only
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          {headerRight}
          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3 w-3 -translate-y-1/2 text-fg-muted" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search in manifest..."
              aria-label="Search in configuration"
              className="h-7 w-40 rounded border border-border bg-surface pl-6 pr-2 text-xs text-fg placeholder:text-fg-muted focus:border-accent focus:outline-none"
            />
          </div>
          {q && (
            <span className="text-[11px] text-fg-muted" aria-live="polite">
              {matchCount} {matchCount === 1 ? 'line' : 'lines'}
            </span>
          )}
          <Button variant="secondary" onClick={handleCopy} aria-label="Copy configuration">
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy'}
          </Button>
        </div>
      </div>

      <div className={cn('overflow-auto font-mono text-[11px] leading-5', maxHeightClass)}>
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, idx) => {
              const isMatch = q.length > 0 && line.toLowerCase().includes(q);
              return (
                <tr key={idx} className={cn(isMatch && 'bg-amber-400/20')}>
                  <td className="select-none border-r border-border/60 px-2.5 py-0 text-right text-[10px] text-fg-muted/70 w-10 align-top">
                    {idx + 1}
                  </td>
                  <td className="whitespace-pre px-3 py-0 text-fg align-top">{renderLine(line)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};
