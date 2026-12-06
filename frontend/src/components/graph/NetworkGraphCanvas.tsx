import React, { useEffect, useImperativeHandle, useRef } from 'react';
import cytoscape, { type Core, type NodeSingular, type StylesheetStyle } from 'cytoscape';
import dagre from 'cytoscape-dagre';
import type { ThemeMode } from '../../context/DashboardContext';
import type { TransformedGraph } from '../../utils/graphTransform';

let dagreRegistered = false;
function ensureDagreRegistered(): void {
  if (!dagreRegistered) {
    cytoscape.use(dagre);
    dagreRegistered = true;
  }
}

export type GraphLayoutMode = 'dagre-lr' | 'dagre-tb' | 'concentric';

export interface NetworkGraphCanvasHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
  resetLayout: (mode?: GraphLayoutMode) => void;
  focusNode: (nodeId: string) => void;
  getViewport: () => { zoom: number; pan: { x: number; y: number } } | null;
}

interface NetworkGraphCanvasProps {
  graph: TransformedGraph;
  structuralKey: string;
  layoutMode: GraphLayoutMode;
  theme: ThemeMode;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (nodeId: string | null) => void;
  onSelectEdge: (edgeId: string | null) => void;
}

function buildStylesheet(theme: ThemeMode): StylesheetStyle[] {
  const isDark = theme === 'dark';
  const textColor = isDark ? '#f1f5f9' : '#0f172a';
  const mutedText = isDark ? '#94a3b8' : '#475569';
  const edgeLabelBg = isDark ? '#0f172a' : '#ffffff';
  const groupBg = isDark ? 'rgba(30, 41, 59, 0.35)' : 'rgba(226, 232, 240, 0.45)';
  const groupBorder = isDark ? '#334155' : '#94a3b8';

  return [
    {
      selector: 'node.namespace-group',
      style: {
        shape: 'round-rectangle',
        'background-color': groupBg,
        'border-color': groupBorder,
        'border-width': 1,
        'border-style': 'dashed',
        label: 'data(label)',
        'text-valign': 'top',
        'text-halign': 'left',
        'text-margin-y': -6,
        'text-margin-x': 8,
        'font-size': 11,
        'font-weight': 600,
        'font-family': 'JetBrains Mono, ui-monospace, monospace',
        color: mutedText,
        padding: '18px',
      },
    },
    {
      selector: 'node[!isNamespaceGroup]',
      style: {
        shape: 'round-rectangle',
        width: 'label',
        height: 'label',
        padding: '10px',
        'min-width': '92px',
        label: 'data(label)',
        'text-wrap': 'wrap',
        'text-valign': 'center',
        'text-halign': 'center',
        'font-size': 11,
        'font-weight': 600,
        'font-family': 'Inter, system-ui, sans-serif',
        color: textColor,
        'background-color': isDark ? '#132a36' : '#f0fdfa',
        'border-color': '#14b8a6',
        'border-width': 2,
        'overlay-padding': '4px',
      },
    },
    {
      selector: 'node.kind-statefulset',
      style: {
        shape: 'barrel',
      },
    },
    {
      selector: 'node.kind-daemonset',
      style: {
        shape: 'octagon',
      },
    },
    {
      selector: 'node.kind-job, node.kind-cronjob',
      style: {
        shape: 'tag',
      },
    },
    {
      selector: 'node.node-standalone_pod',
      style: {
        'background-color': isDark ? '#1e1b4b' : '#eef2ff',
        'border-color': '#6366f1',
        'border-style': 'dashed',
      },
    },
    {
      selector: 'node.node-infrastructure, node.node-node_host',
      style: {
        shape: 'diamond',
        'background-color': isDark ? '#1e293b' : '#f1f5f9',
        'border-color': '#64748b',
        padding: '14px',
      },
    },
    {
      selector: 'node.node-external_ip',
      style: {
        shape: 'hexagon',
        'background-color': isDark ? '#2e1065' : '#f5f3ff',
        'border-color': '#8b5cf6',
        padding: '14px',
      },
    },
    {
      selector: 'node.node-external_domain',
      style: {
        shape: 'round-pentagon',
        'background-color': isDark ? '#4a044e' : '#fdf4ff',
        'border-color': '#c026d3',
        padding: '14px',
      },
    },
    {
      selector: 'node.node-unknown',
      style: {
        shape: 'triangle',
        'background-color': isDark ? '#451a03' : '#fffbeb',
        'border-color': '#f59e0b',
        'border-style': 'dashed',
      },
    },
    {
      selector: 'node.node-inactive',
      style: {
        opacity: 0.6,
        'border-style': 'dotted',
      },
    },
    {
      selector: 'node.node-deleted',
      style: {
        opacity: 0.55,
        'border-color': '#f43f5e',
        'border-style': 'dashed',
      },
    },
    {
      selector: 'edge',
      style: {
        width: 'data(weight)',
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.85,
        'line-color': '#0ea5e9',
        'target-arrow-color': '#0ea5e9',
        label: 'data(label)',
        'font-size': 9,
        'font-family': 'JetBrains Mono, ui-monospace, monospace',
        color: mutedText,
        'text-background-color': edgeLabelBg,
        'text-background-opacity': 0.85,
        'text-background-padding': '2px',
        'text-rotation': 'autorotate',
        'text-margin-y': -6,
      },
    },
    {
      selector: 'edge.edge-forwarded',
      style: {
        'line-color': '#0ea5e9',
        'target-arrow-color': '#0ea5e9',
        'line-style': 'solid',
      },
    },
    {
      selector: 'edge.edge-dropped',
      style: {
        'line-color': '#f43f5e',
        'target-arrow-color': '#f43f5e',
        'line-style': 'dashed',
      },
    },
    {
      selector: 'edge.edge-mixed',
      style: {
        'line-color': '#f59e0b',
        'target-arrow-color': '#f43f5e',
        'line-style': 'solid',
      },
    },
    {
      selector: 'edge.edge-uncertain',
      style: {
        'line-color': '#f59e0b',
        'target-arrow-color': '#f59e0b',
        'line-style': 'dotted',
      },
    },
    {
      selector: '.dimmed',
      style: {
        opacity: 0.2,
      },
    },
    {
      selector: 'node.selected-item',
      style: {
        'border-width': 3.5,
        'border-color': '#2dd4bf',
        'underlay-color': '#14b8a6',
        'underlay-padding': 6,
        'underlay-opacity': 0.28,
      },
    },
    {
      selector: 'edge.selected-item',
      style: {
        width: 4.5,
        'z-index': 999,
        color: textColor,
      },
    },
    {
      selector: 'edge.neighbor-out',
      style: {
        'line-color': '#38bdf8',
        'target-arrow-color': '#38bdf8',
        width: 3.5,
        'z-index': 500,
      },
    },
    {
      selector: 'edge.neighbor-in',
      style: {
        'line-color': '#10b981',
        'target-arrow-color': '#10b981',
        width: 3.5,
        'z-index': 500,
      },
    },
  ];
}

function getLayoutConfig(mode: GraphLayoutMode): cytoscape.LayoutOptions {
  if (mode === 'concentric') {
    return {
      name: 'concentric',
      animate: false,
      padding: 40,
      minNodeSpacing: 50,
    };
  }
  return {
    name: 'dagre',
    rankDir: mode === 'dagre-tb' ? 'TB' : 'LR',
    nodeSep: 46,
    rankSep: 110,
    edgeSep: 20,
    padding: 36,
    animate: false,
  } as unknown as cytoscape.LayoutOptions;
}

export const NetworkGraphCanvas = React.forwardRef<NetworkGraphCanvasHandle, NetworkGraphCanvasProps>(
  (
    {
      graph,
      structuralKey,
      layoutMode,
      theme,
      selectedNodeId,
      selectedEdgeId,
      onSelectNode,
      onSelectEdge,
    },
    ref,
  ) => {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const cyRef = useRef<Core | null>(null);
    const lastStructuralKeyRef = useRef<string>('');
    const layoutRunCountRef = useRef<number>(0);

    const onSelectNodeRef = useRef(onSelectNode);
    const onSelectEdgeRef = useRef(onSelectEdge);
    onSelectNodeRef.current = onSelectNode;
    onSelectEdgeRef.current = onSelectEdge;

    // Initialize Cytoscape once on mount
    useEffect(() => {
      ensureDagreRegistered();
      if (!containerRef.current) return;

      const canRenderCanvas = (() => {
        try {
          return Boolean(document.createElement('canvas').getContext?.('2d'));
        } catch {
          return false;
        }
      })();

      const cy = cytoscape({
        ...(canRenderCanvas ? { container: containerRef.current } : { headless: true }),
        elements: [],
        style: buildStylesheet(theme),
        minZoom: 0.2,
        maxZoom: 3.0,
        wheelSensitivity: 0.25,
      });

      cy.on('tap', 'node[!isNamespaceGroup]', (evt) => {
        const id = evt.target.id();
        onSelectEdgeRef.current(null);
        onSelectNodeRef.current(id);
      });

      cy.on('tap', 'edge', (evt) => {
        const id = evt.target.id();
        onSelectNodeRef.current(null);
        onSelectEdgeRef.current(id);
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy || evt.target.hasClass?.('namespace-group')) {
          onSelectNodeRef.current(null);
          onSelectEdgeRef.current(null);
        }
      });

      cyRef.current = cy;

      return () => {
        cy.destroy();
        cyRef.current = null;
      };
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    // Update theme styles without resetting layout or positions
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.style(buildStylesheet(theme));
    }, [theme]);

    // Incrementally reconcile elements on polling refreshes, preserving node positions & viewport!
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;

      const nextIds = new Set<string>();
      const structuralChanged = lastStructuralKeyRef.current !== structuralKey;
      const wasEmpty = cy.elements().length === 0;
      let addedNewNonGroupNode = false;

      cy.batch(() => {
        // First pass: add/update nodes (namespace groups first)
        for (const el of graph.elements) {
          if (el.group !== 'nodes' || !el.data?.id) continue;
          const id = String(el.data.id);
          nextIds.add(id);
          const existing = cy.getElementById(id);
          if (existing.length > 0) {
            existing.data(el.data);
            existing.classes(el.classes || '');
            // Re-parent if grouping changed
            if (el.data.parent && existing.data('parent') !== el.data.parent) {
              existing.move({ parent: String(el.data.parent) });
            } else if (!el.data.parent && existing.parent().length > 0) {
              existing.move({ parent: null });
            }
          } else {
            cy.add(el);
            if (!el.data.isNamespaceGroup) {
              addedNewNonGroupNode = true;
            }
          }
        }

        // Second pass: add/update edges
        for (const el of graph.elements) {
          if (el.group !== 'edges' || !el.data?.id) continue;
          const id = String(el.data.id);
          nextIds.add(id);
          const existing = cy.getElementById(id);
          if (existing.length > 0) {
            existing.data(el.data);
            existing.classes(el.classes || '');
          } else {
            cy.add(el);
          }
        }

        // Third pass: remove stale edges & nodes no longer present
        cy.edges().forEach((edge) => {
          if (!nextIds.has(edge.id())) {
            edge.remove();
          }
        });
        cy.nodes().forEach((node) => {
          if (!nextIds.has(node.id())) {
            node.remove();
          }
        });
      });

      // Only run automatic layout when graph was empty or structural filter key changed!
      // Regular 5s polling updates preserve user positions, zoom level, and pan!
      if ((wasEmpty || structuralChanged) && cy.nodes('[!isNamespaceGroup]').length > 0) {
        lastStructuralKeyRef.current = structuralKey;
        layoutRunCountRef.current += 1;
        if (containerRef.current) {
          containerRef.current.dataset.layoutRuns = String(layoutRunCountRef.current);
        }
        cy.layout(getLayoutConfig(layoutMode)).run();
        cy.fit(undefined, 36);
      } else if (addedNewNonGroupNode) {
        // Place newly arrived nodes near their connected neighbor without disturbing existing nodes
        cy.nodes('[!isNamespaceGroup]').forEach((n) => {
          const pos = n.position();
          if (pos.x === 0 && pos.y === 0) {
            const neighbor = n.neighborhood('node[!isNamespaceGroup]').first() as NodeSingular;
            if (neighbor.length > 0) {
              const np = neighbor.position();
              n.position({ x: np.x + 140, y: np.y + 60 });
            }
          }
        });
      }
    }, [graph, structuralKey, layoutMode]);

    // Highlight selected node neighborhood or selected edge
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;

      cy.batch(() => {
        cy.elements().removeClass('dimmed selected-item neighbor-in neighbor-out');

        if (selectedNodeId) {
          const node = cy.getElementById(selectedNodeId);
          if (node.length > 0) {
            const incoming = node.incomers('edge');
            const outgoing = node.outgoers('edge');
            const neighbors = node.closedNeighborhood();
            const parents = neighbors.parents();
            cy.elements().not(neighbors).not(parents).addClass('dimmed');
            node.addClass('selected-item');
            incoming.addClass('neighbor-in');
            outgoing.addClass('neighbor-out');
          }
        } else if (selectedEdgeId) {
          const edge = cy.getElementById(selectedEdgeId);
          if (edge.length > 0) {
            const connected = edge.connectedNodes();
            const parents = connected.parents();
            cy.elements().not(edge).not(connected).not(parents).addClass('dimmed');
            edge.addClass('selected-item');
            connected.addClass('selected-item');
          }
        }
      });
    }, [selectedNodeId, selectedEdgeId, graph]);

    useImperativeHandle(
      ref,
      () => ({
        zoomIn: () => {
          const cy = cyRef.current;
          if (!cy) return;
          cy.zoom({ level: Math.min(3, cy.zoom() * 1.25), renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
        },
        zoomOut: () => {
          const cy = cyRef.current;
          if (!cy) return;
          cy.zoom({ level: Math.max(0.2, cy.zoom() * 0.8), renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
        },
        fit: () => {
          cyRef.current?.fit(undefined, 36);
        },
        resetLayout: (mode?: GraphLayoutMode) => {
          const cy = cyRef.current;
          if (!cy || cy.nodes('[!isNamespaceGroup]').length === 0) return;
          layoutRunCountRef.current += 1;
          if (containerRef.current) {
            containerRef.current.dataset.layoutRuns = String(layoutRunCountRef.current);
          }
          cy.layout(getLayoutConfig(mode ?? layoutMode)).run();
          cy.fit(undefined, 36);
        },
        focusNode: (nodeId: string) => {
          const cy = cyRef.current;
          if (!cy) return;
          const el = cy.getElementById(nodeId);
          if (el.length > 0) {
            cy.animate({ center: { eles: el }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: 200 });
          }
        },
        getViewport: () => {
          const cy = cyRef.current;
          if (!cy) return null;
          return { zoom: cy.zoom(), pan: cy.pan() };
        },
      }),
      [layoutMode],
    );

    return (
      <div
        ref={containerRef}
        data-testid="cytoscape-canvas"
        data-layout-runs={layoutRunCountRef.current}
        className="h-full w-full bg-surface"
        aria-label="Interactive Kubernetes communication graph canvas"
      />
    );
  },
);

NetworkGraphCanvas.displayName = 'NetworkGraphCanvas';
