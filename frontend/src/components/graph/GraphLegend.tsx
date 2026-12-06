import React from 'react';
import { Info } from 'lucide-react';

export const GraphLegend: React.FC = () => (
  <div
    aria-label="Network graph legend"
    className="rounded-md border border-border bg-surface-elevated/95 p-3 text-[11px] shadow-md backdrop-blur-sm space-y-2.5 w-64"
  >
    <div className="font-semibold text-fg flex items-center justify-between">
      <span>Graph Legend</span>
      <span className="text-[10px] font-normal text-fg-muted">Observed telemetry</span>
    </div>

    <div className="space-y-1">
      <div className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Nodes</div>
      <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-fg">
        <div className="flex items-center gap-1.5">
          <span className="h-3 w-3 rounded-sm border-2 border-teal-500 bg-teal-500/20" />
          <span>Workload</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="h-3 w-3 rounded-sm border-2 border-dashed border-indigo-400 bg-indigo-500/20" />
          <span>Standalone Pod</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="h-3 w-3 rotate-45 border-2 border-slate-400 bg-slate-500/20" />
          <span>Infrastructure</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="h-3 w-3 rounded-full border-2 border-violet-500 bg-violet-500/25" />
          <span>External IP/DNS</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="h-3 w-3 border-2 border-dashed border-amber-500 bg-amber-500/20" />
          <span>Unknown</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="h-3 w-3 rounded-sm border border-dashed border-border bg-surface-subtle" />
          <span>Namespace group</span>
        </div>
      </div>
    </div>

    <div className="space-y-1">
      <div className="text-[10px] font-semibold uppercase tracking-wide text-fg-muted">Directed Edges</div>
      <div className="space-y-1 text-fg">
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-6 bg-sky-500" />
          <span>Forwarded observations only</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-6 border-t-2 border-dashed border-rose-500" />
          <span>Dropped observations only</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-6 bg-amber-500" />
          <span>Mixed (forwarded + dropped)</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="h-0.5 w-6 border-t-2 border-dotted border-amber-400" />
          <span>Uncertain / unresolved origin</span>
        </div>
      </div>
    </div>

    <div className="flex items-start gap-1.5 border-t border-border pt-2 text-[10px] leading-snug text-fg-muted">
      <Info className="mt-0.5 h-3 w-3 shrink-0 text-accent" />
      <span>
        Edges reflect observed runtime flows (replies excluded), not authorized permissions or confirmed attacks.
      </span>
    </div>
  </div>
);
