import React from 'react';

export const GraphLegend: React.FC = () => (
  <div
    aria-label="Network graph legend"
    className="rounded-md border border-border bg-surface-elevated/95 p-3 text-[11px] shadow-md backdrop-blur-sm space-y-2.5 w-64"
  >
    <div className="font-semibold text-fg">Graph Legend</div>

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
  </div>
);
