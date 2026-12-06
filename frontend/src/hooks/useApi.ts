import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  apiClient,
  type FlowsQueryParams,
  type GraphQueryParams,
  type PoliciesQueryParams,
  type WorkloadsQueryParams,
} from '../api/client';
import type { TimeRangeSelection } from '../types/api';

export function useClusters() {
  return useQuery({
    queryKey: ['clusters'],
    queryFn: ({ signal }) => apiClient.getClusters(signal),
    staleTime: 15_000,
  });
}

export function useNamespaces(clusterId: string, includeDeleted = false) {
  return useQuery({
    queryKey: ['namespaces', clusterId, includeDeleted],
    queryFn: ({ signal }) => apiClient.getNamespaces(clusterId, includeDeleted, signal),
    enabled: Boolean(clusterId),
    staleTime: 15_000,
  });
}

export function useSystemStatus(clusterId: string, autoRefresh: boolean) {
  return useQuery({
    queryKey: ['status', clusterId],
    queryFn: ({ signal }) => apiClient.getStatus(clusterId, signal),
    refetchInterval: autoRefresh ? 10_000 : false,
    refetchIntervalInBackground: false,
    retry: 1,
  });
}

export function useClusterOverview(clusterId: string, timeRange: TimeRangeSelection, autoRefresh: boolean) {
  return useQuery({
    queryKey: ['overview', clusterId, timeRange],
    queryFn: ({ signal }) => apiClient.getClusterOverview(clusterId, timeRange, signal),
    enabled: Boolean(clusterId),
    refetchInterval: autoRefresh ? 10_000 : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
  });
}

export function useGraph(params: GraphQueryParams, autoRefresh: boolean) {
  return useQuery({
    queryKey: ['graph', params],
    queryFn: ({ signal }) => apiClient.getGraph(params, signal),
    enabled: Boolean(params.clusterId),
    refetchInterval: autoRefresh ? 5_000 : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
  });
}

export function useWorkloads(params: WorkloadsQueryParams, autoRefresh = false) {
  return useQuery({
    queryKey: ['workloads', params],
    queryFn: ({ signal }) => apiClient.getWorkloads(params, signal),
    enabled: Boolean(params.clusterId),
    refetchInterval: autoRefresh ? 15_000 : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
  });
}

export function useWorkloadDetail(workloadId: string | null, timeRange: TimeRangeSelection, autoRefresh: boolean) {
  return useQuery({
    queryKey: ['workload-detail', workloadId, timeRange],
    queryFn: ({ signal }) => apiClient.getWorkloadDetail(workloadId!, timeRange, signal),
    enabled: Boolean(workloadId),
    refetchInterval: autoRefresh ? 12_000 : false,
    refetchIntervalInBackground: false,
  });
}

export function useWorkloadConnections(workloadId: string | null, timeRange: TimeRangeSelection, autoRefresh: boolean) {
  return useQuery({
    queryKey: ['workload-connections', workloadId, timeRange],
    queryFn: ({ signal }) => apiClient.getWorkloadConnections(workloadId!, timeRange, signal),
    enabled: Boolean(workloadId),
    refetchInterval: autoRefresh ? 12_000 : false,
    refetchIntervalInBackground: false,
  });
}

export function useWorkloadFlows(
  workloadId: string | null,
  params: { timeRange: TimeRangeSelection; limit: number; offset: number; verdict?: string; protocol?: string; includeReplies?: boolean },
  enabled = true,
) {
  return useQuery({
    queryKey: ['workload-flows', workloadId, params],
    queryFn: ({ signal }) => apiClient.getWorkloadFlows(workloadId!, params, signal),
    enabled: Boolean(workloadId) && enabled,
    placeholderData: keepPreviousData,
  });
}

export function useWorkloadConfiguration(workloadId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['workload-config', workloadId],
    queryFn: ({ signal }) => apiClient.getWorkloadConfiguration(workloadId!, signal),
    enabled: Boolean(workloadId) && enabled,
  });
}

export function useWorkloadConfigurationYaml(workloadId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['workload-config-yaml', workloadId],
    queryFn: ({ signal }) => apiClient.getWorkloadConfigurationYaml(workloadId!, signal),
    enabled: Boolean(workloadId) && enabled,
  });
}

export function useWorkloadPolicies(workloadId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['workload-policies', workloadId],
    queryFn: ({ signal }) => apiClient.getWorkloadPolicies(workloadId!, signal),
    enabled: Boolean(workloadId) && enabled,
  });
}

export function useWorkloadSecurityContext(workloadId: string | null, timeRange: TimeRangeSelection, enabled = true) {
  return useQuery({
    queryKey: ['workload-security-context', workloadId, timeRange],
    queryFn: ({ signal }) => apiClient.getWorkloadSecurityContext(workloadId!, timeRange, signal),
    enabled: Boolean(workloadId) && enabled,
  });
}

export function useEdgeDetail(edgeId: string | null, timeRange: TimeRangeSelection, autoRefresh: boolean) {
  return useQuery({
    queryKey: ['edge-detail', edgeId, timeRange],
    queryFn: ({ signal }) => apiClient.getEdgeDetail(edgeId!, timeRange, 10, signal),
    enabled: Boolean(edgeId),
    refetchInterval: autoRefresh ? 10_000 : false,
    refetchIntervalInBackground: false,
  });
}

export function useEdgeFlows(
  edgeId: string | null,
  params: { timeRange: TimeRangeSelection; limit: number; offset: number; verdict?: string },
  enabled = true,
) {
  return useQuery({
    queryKey: ['edge-flows', edgeId, params],
    queryFn: ({ signal }) => apiClient.getEdgeFlows(edgeId!, params, signal),
    enabled: Boolean(edgeId) && enabled,
    placeholderData: keepPreviousData,
  });
}

export function useFlows(params: FlowsQueryParams, autoRefresh = false) {
  return useQuery({
    queryKey: ['flows', params],
    queryFn: ({ signal }) => apiClient.getFlows(params, signal),
    enabled: Boolean(params.clusterId),
    refetchInterval: autoRefresh ? 10_000 : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
  });
}

export function useFlowDetail(flowId: number | null) {
  return useQuery({
    queryKey: ['flow-detail', flowId],
    queryFn: ({ signal }) => apiClient.getFlowDetail(flowId!, signal),
    enabled: flowId !== null && flowId > 0,
  });
}

export function useResourceHistory(resourceId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['resource-history', resourceId],
    queryFn: ({ signal }) => apiClient.getResourceHistory(resourceId!, 40, 0, signal),
    enabled: Boolean(resourceId) && enabled,
  });
}

export function usePolicies(params: PoliciesQueryParams, autoRefresh = false) {
  return useQuery({
    queryKey: ['policies', params],
    queryFn: ({ signal }) => apiClient.getPolicies(params, signal),
    enabled: Boolean(params.clusterId),
    refetchInterval: autoRefresh ? 15_000 : false,
    refetchIntervalInBackground: false,
    placeholderData: keepPreviousData,
  });
}

export function usePolicyYaml(policyId: string | null, enabled = true) {
  return useQuery({
    queryKey: ['policy-yaml', policyId],
    queryFn: ({ signal }) => apiClient.getPolicyYaml(policyId!, signal),
    enabled: Boolean(policyId) && enabled,
  });
}
