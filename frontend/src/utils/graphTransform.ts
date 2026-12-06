import type { ElementDefinition } from 'cytoscape';
import type { GraphEdge, GraphNode, GraphResponse } from '../types/api';

export type EdgeVisualStatus = 'forwarded' | 'dropped' | 'mixed' | 'uncertain';

export function classifyEdgeStatus(edge: GraphEdge): EdgeVisualStatus {
  if (edge.has_uncertain_origin) return 'uncertain';
  const fwd = edge.forwarded_observations ?? 0;
  const drp = edge.dropped_observations ?? 0;
  if (drp > 0 && fwd > 0) return 'mixed';
  if (drp > 0 && fwd === 0) return 'dropped';
  return 'forwarded';
}

export function formatEdgeLabel(edge: GraphEdge): string {
  const port = edge.destination_port !== null && edge.destination_port !== undefined ? `:${edge.destination_port}` : '';
  const proto = `${edge.protocol}${port}`;
  const fwd = edge.forwarded_observations ?? 0;
  const drp = edge.dropped_observations ?? 0;
  if (drp > 0 && fwd > 0) {
    return `${proto} (${fwd} fwd / ${drp} drop)`;
  }
  if (drp > 0) {
    return `${proto} (${drp} drop)`;
  }
  return `${proto} (${fwd})`;
}

export function formatNodeLabel(node: GraphNode): string {
  if (node.type === 'external_domain' && node.external_ip) {
    return `${node.name}\n${node.external_ip}`;
  }
  if (node.type === 'external_ip') {
    return node.external_ip || node.name;
  }
  if (node.kind && node.type === 'workload') {
    const shortKind =
      node.kind === 'Deployment'
        ? 'Deploy'
        : node.kind === 'StatefulSet'
          ? 'Sts'
          : node.kind === 'DaemonSet'
            ? 'Ds'
            : node.kind;
    return `${node.name}\n[${shortKind}]`;
  }
  if (node.type === 'standalone_pod') {
    return `${node.name}\n[Pod]`;
  }
  return node.name;
}

export interface TransformedGraph {
  elements: ElementDefinition[];
  nodeMap: Map<string, GraphNode>;
  edgeMap: Map<string, GraphEdge>;
  namespaces: string[];
}

/**
 * Transforms the backend GraphResponse into Cytoscape.js ElementDefinitions,
 * guaranteeing referential integrity (edges with missing source/target are never emitted),
 * stable backend IDs, and optional compound namespace grouping.
 */
export function transformGraphToCytoscape(
  response: GraphResponse | undefined,
  options?: { groupByNamespace?: boolean },
): TransformedGraph {
  const nodeMap = new Map<string, GraphNode>();
  const edgeMap = new Map<string, GraphEdge>();
  const elements: ElementDefinition[] = [];
  const nsSet = new Set<string>();

  if (!response) {
    return { elements, nodeMap, edgeMap, namespaces: [] };
  }

  const groupByNamespace = options?.groupByNamespace ?? true;
  const nodes = response.nodes ?? [];
  const edges = response.edges ?? [];

  for (const node of nodes) {
    if (!node.id) continue;
    nodeMap.set(node.id, node);
    if (node.namespace) {
      nsSet.add(node.namespace);
    }
  }

  // Emit compound parent namespace nodes first when grouping is enabled
  if (groupByNamespace) {
    const sortedNs = Array.from(nsSet).sort();
    for (const ns of sortedNs) {
      elements.push({
        group: 'nodes',
        data: {
          id: `ns-group:${ns}`,
          label: `ns/${ns}`,
          isNamespaceGroup: true,
          namespace: ns,
        },
        classes: 'namespace-group',
      });
    }
  }

  for (const node of nodes) {
    if (!node.id) continue;
    const parent = groupByNamespace && node.namespace ? `ns-group:${node.namespace}` : undefined;
    elements.push({
      group: 'nodes',
      data: {
        id: node.id,
        label: formatNodeLabel(node),
        name: node.name,
        namespace: node.namespace || '',
        kind: node.kind || '',
        nodeType: node.type,
        workloadId: node.workload_id || '',
        status: node.status || '',
        hasTraffic: node.has_traffic,
        ...(parent ? { parent } : {}),
      },
      classes: [
        `node-${node.type}`,
        node.kind ? `kind-${node.kind.toLowerCase()}` : '',
        node.status === 'deleted' ? 'node-deleted' : '',
        !node.has_traffic ? 'node-inactive' : '',
      ]
        .filter(Boolean)
        .join(' '),
    });
  }

  for (const edge of edges) {
    if (!edge.id || !nodeMap.has(edge.source) || !nodeMap.has(edge.target)) {
      continue;
    }
    edgeMap.set(edge.id, edge);
    const visualStatus = classifyEdgeStatus(edge);
    const totalObs = (edge.forwarded_observations ?? 0) + (edge.dropped_observations ?? 0);
    // Log-scaled stroke width between 1.5 and 5.5 px for readable density
    const weight = Math.min(5.5, Math.max(1.6, 1.4 + Math.log10(Math.max(1, totalObs))));

    elements.push({
      group: 'edges',
      data: {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: formatEdgeLabel(edge),
        protocol: edge.protocol,
        destinationPort: edge.destination_port ?? null,
        forwarded: edge.forwarded_observations ?? 0,
        dropped: edge.dropped_observations ?? 0,
        visualStatus,
        isExternal: edge.is_external,
        crossNamespace: edge.cross_namespace,
        weight,
      },
      classes: [
        `edge-${visualStatus}`,
        edge.is_external ? 'edge-external' : '',
        edge.cross_namespace ? 'edge-cross-ns' : '',
      ]
        .filter(Boolean)
        .join(' '),
    });
  }

  return {
    elements,
    nodeMap,
    edgeMap,
    namespaces: Array.from(nsSet).sort(),
  };
}
