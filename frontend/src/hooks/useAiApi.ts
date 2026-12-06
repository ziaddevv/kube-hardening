import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { aiClient } from '../api/aiClient';
import type { ReviewStatus, WorkflowType } from '../types/ai';
import type { TimeRangeSelection } from '../types/api';

export function useAIStatus(autoRefresh = true) {
  return useQuery({
    queryKey: ['ai-status'],
    queryFn: ({ signal }) => aiClient.getStatus(signal),
    refetchInterval: autoRefresh ? 15_000 : false,
    refetchIntervalInBackground: false,
    retry: 0,
  });
}

export function useSetAICredentials() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (apiKey: string) => aiClient.setCredentials(apiKey),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ai-status'] });
    },
  });
}

export function useClearAICredentials() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => aiClient.clearCredentials(),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ai-status'] });
    },
  });
}

export function useAnalyses(
  params: { clusterId?: string; workloadId?: string; workflow?: string; limit?: number },
  pollFast = false,
) {
  return useQuery({
    queryKey: ['ai-analyses', params],
    queryFn: ({ signal }) => aiClient.listAnalyses(params, signal),
    refetchInterval: pollFast ? 2_500 : 12_000,
    refetchIntervalInBackground: false,
  });
}

export function useAnalysisDetail(analysisId: string | null) {
  return useQuery({
    queryKey: ['ai-analysis', analysisId],
    queryFn: ({ signal }) => aiClient.getAnalysis(analysisId!, signal),
    enabled: Boolean(analysisId),
    refetchInterval: (query) => {
      const st = query.state.data?.analysis.status;
      return st === 'queued' || st === 'running' ? 2_000 : false;
    },
    refetchIntervalInBackground: false,
  });
}

export function useRecommendations(
  params: { clusterId?: string; workloadId?: string; workflow?: string; reviewStatus?: string; limit?: number },
  autoRefresh = true,
) {
  return useQuery({
    queryKey: ['ai-recommendations', params],
    queryFn: ({ signal }) => aiClient.listRecommendations(params, signal),
    refetchInterval: autoRefresh ? 10_000 : false,
    refetchIntervalInBackground: false,
  });
}

export function useCreateAnalysis() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: {
      workflow: WorkflowType;
      cluster_id: string;
      workload_id: string;
      observation_window?: TimeRangeSelection;
      target_policy_id?: string | null;
      drift_event_id?: string | null;
      confirm_cloud_submission: boolean;
    }) => aiClient.createAnalysis(payload),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ai-analyses'] });
      void qc.invalidateQueries({ queryKey: ['ai-recommendations'] });
      void qc.invalidateQueries({ queryKey: ['ai-drift-events'] });
    },
  });
}

export function useUpdateRecommendationReview() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      recommendationId,
      review_status,
      review_note,
    }: {
      recommendationId: string;
      review_status: ReviewStatus;
      review_note: string;
    }) => aiClient.updateRecommendationReview(recommendationId, { review_status, review_note }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ai-recommendations'] });
    },
  });
}

export function useBaselines(params: { clusterId?: string; namespace?: string }) {
  return useQuery({
    queryKey: ['ai-baselines', params],
    queryFn: ({ signal }) => aiClient.listBaselines(params, signal),
    staleTime: 10_000,
  });
}

export function useCreateBaseline() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: aiClient.createBaseline,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ai-baselines'] });
    },
  });
}

export function useDriftEvents(params: { clusterId?: string; namespace?: string; baselineId?: string }) {
  return useQuery({
    queryKey: ['ai-drift-events', params],
    queryFn: ({ signal }) => aiClient.listDriftEvents(params, signal),
    refetchInterval: 10_000,
    refetchIntervalInBackground: false,
  });
}

export function useCheckDrift() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: aiClient.checkDrift,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ai-drift-events'] });
    },
  });
}
