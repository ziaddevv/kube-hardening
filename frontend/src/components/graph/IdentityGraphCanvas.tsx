import React, { useEffect, useRef } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import dagre from 'cytoscape-dagre';
import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react';
import type { RBACSecurityContext } from '../../types/api';
import { Button } from '../ui/Primitives';

cytoscape.use(dagre);

interface IdentityGraphCanvasProps {
  context: RBACSecurityContext;
  theme: 'dark' | 'light';
}

export const IdentityGraphCanvas: React.FC<IdentityGraphCanvasProps> = ({ context, theme }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  useEffect(() => {
    if (!containerRef.current) return;

    const elements: ElementDefinition[] = [];
    const seen = new Set<string>();
    const addNode = (id: string, label: string, nodeType: string) => {
      if (seen.has(id)) return;
      seen.add(id);
      elements.push({ data: { id, label, nodeType } });
    };
    const addEdge = (id: string, source: string, target: string, label: string) => {
      if (seen.has(id)) return;
      seen.add(id);
      elements.push({ data: { id, source, target, label } });
    };

    const saId = `sa:${context.identity.id}`;
    addNode(saId, `SA: ${context.identity.namespace}/${context.identity.name}`, 'service_account');

    for (const wl of context.identity.associated_workloads ?? []) {
      const wlNodeId = `wl:${wl.workload_id}`;
      addNode(wlNodeId, `${wl.kind}: ${wl.name}`, 'workload');
      addEdge(`e:${wlNodeId}->${saId}`, wlNodeId, saId, 'uses');
    }

    const inv = context.permission_inventory;
    for (const b of inv?.bindings ?? []) {
      const bNodeId = `bind:${b.id}`;
      addNode(bNodeId, `${b.kind}: ${b.name}`, 'binding');
      addEdge(`e:${saId}->${bNodeId}`, saId, bNodeId, 'bound by');

      const rNodeId = `role:${b.role_ref.kind}:${b.role_ref.name}`;
      addNode(rNodeId, `${b.role_ref.kind}: ${b.role_ref.name}`, b.role_ref.kind === 'ClusterRole' ? 'cluster_role' : 'role');
      addEdge(`e:${bNodeId}->${rNodeId}`, bNodeId, rNodeId, 'grants');
    }

    // Group granted permissions by role+resource to keep graph readable
    const ruleSummary = new Map<string, { roleNode: string; resource: string; verbs: Set<string>; wildcard: boolean }>();
    for (const gp of inv?.granted_permissions ?? []) {
      const resLabel = gp.subresource ? `${gp.resource}/${gp.subresource}` : gp.resource || gp.non_resource_url || '*';
      for (const src of gp.sources ?? []) {
        const roleNode = `role:${src.role_kind}:${src.role_name}`;
        if (!seen.has(roleNode)) {
          addNode(roleNode, `${src.role_kind}: ${src.role_name}`, src.role_kind === 'ClusterRole' ? 'cluster_role' : 'role');
          addEdge(`e:${saId}->${roleNode}`, saId, roleNode, src.matched_via || 'bound');
        }
        const key = `${roleNode}|${resLabel}`;
        const existing = ruleSummary.get(key) ?? {
          roleNode,
          resource: resLabel,
          verbs: new Set<string>(),
          wildcard: false,
        };
        existing.verbs.add(gp.verb);
        if (gp.has_wildcard) existing.wildcard = true;
        ruleSummary.set(key, existing);
      }
    }

    let permIdx = 0;
    for (const entry of Array.from(ruleSummary.values()).slice(0, 24)) {
      permIdx += 1;
      const pId = `perm:${permIdx}`;
      const verbs = Array.from(entry.verbs).slice(0, 4).join(',');
      const suffix = entry.verbs.size > 4 ? `+${entry.verbs.size - 4}` : '';
      addNode(pId, `${entry.resource}\n[${verbs}${suffix}]`, entry.wildcard ? 'wildcard_perm' : 'permission');
      addEdge(`e:${entry.roleNode}->${pId}`, entry.roleNode, pId, 'allows');
    }

    const isDark = theme === 'dark';
    const textColor = isDark ? '#e2e8f0' : '#0f172a';
    const edgeColor = isDark ? '#475569' : '#94a3b8';

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      layout: {
        name: 'dagre',
        rankDir: 'LR',
        nodeSep: 36,
        rankSep: 90,
        padding: 24,
      } as cytoscape.LayoutOptions,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            'text-valign': 'center',
            'text-halign': 'center',
            'text-wrap': 'wrap',
            'text-max-width': '160px',
            'font-size': '10px',
            'font-family': 'ui-monospace, SFMono-Regular, Menlo, monospace',
            color: textColor,
            padding: '10px',
            shape: 'round-rectangle',
            width: 'label',
            height: 'label',
            'border-width': 1.5,
          },
        },
        {
          selector: 'node[nodeType="workload"]',
          style: {
            'background-color': isDark ? '#1e3a5f' : '#dbeafe',
            'border-color': '#3b82f6',
          },
        },
        {
          selector: 'node[nodeType="service_account"]',
          style: {
            'background-color': isDark ? '#312e81' : '#e0e7ff',
            'border-color': '#6366f1',
            'font-weight': 700,
          },
        },
        {
          selector: 'node[nodeType="binding"]',
          style: {
            'background-color': isDark ? '#1e293b' : '#f1f5f9',
            'border-color': '#64748b',
          },
        },
        {
          selector: 'node[nodeType="role"]',
          style: {
            'background-color': isDark ? '#064e3b' : '#d1fae5',
            'border-color': '#10b981',
          },
        },
        {
          selector: 'node[nodeType="cluster_role"]',
          style: {
            'background-color': isDark ? '#78350f' : '#fef3c7',
            'border-color': '#f59e0b',
          },
        },
        {
          selector: 'node[nodeType="permission"]',
          style: {
            'background-color': isDark ? '#0f172a' : '#ffffff',
            'border-color': isDark ? '#334155' : '#cbd5e1',
          },
        },
        {
          selector: 'node[nodeType="wildcard_perm"]',
          style: {
            'background-color': isDark ? '#4c0519' : '#ffe4e6',
            'border-color': '#f43f5e',
          },
        },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'line-color': edgeColor,
            'target-arrow-color': edgeColor,
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(label)',
            'font-size': '9px',
            color: isDark ? '#94a3b8' : '#475569',
            'text-rotation': 'autorotate',
            'text-margin-y': -8,
          },
        },
      ],
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [context, theme]);

  return (
    <div className="relative h-[460px] w-full overflow-hidden rounded-md border border-border bg-surface">
      <div ref={containerRef} className="h-full w-full" aria-label="RBAC identity relationship graph" />
      <div className="absolute right-2.5 top-2.5 flex items-center gap-1 rounded-md border border-border bg-surface-elevated/90 p-1 backdrop-blur">
        <Button variant="ghost" onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.2)} title="Zoom in">
          <ZoomIn className="h-3.5 w-3.5" />
        </Button>
        <Button variant="ghost" onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 0.8)} title="Zoom out">
          <ZoomOut className="h-3.5 w-3.5" />
        </Button>
        <Button variant="ghost" onClick={() => cyRef.current?.fit(undefined, 24)} title="Fit graph">
          <Maximize2 className="h-3.5 w-3.5" />
        </Button>
      </div>
      <div className="absolute bottom-2.5 left-2.5 flex flex-wrap items-center gap-2 rounded-md border border-border bg-surface-elevated/90 px-2.5 py-1 text-[10px] text-fg-muted backdrop-blur">
        <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-blue-500" />Workload</span>
        <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-indigo-500" />ServiceAccount</span>
        <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-slate-500" />Binding</span>
        <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-emerald-500" />Role</span>
        <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-amber-500" />ClusterRole</span>
        <span className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm bg-rose-500" />Wildcard</span>
      </div>
    </div>
  );
};
