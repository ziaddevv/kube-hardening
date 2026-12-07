import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { govClient } from '../api/govClient';

export function useGovStatus() {
  return useQuery({
    queryKey: ['gov', 'status'],
    queryFn: ({ signal }) => govClient.getStatus(signal),
    refetchInterval: 30_000,
    retry: 1,
  });
}

export function useGovValidations(domain?: string, namespace?: string) {
  return useQuery({
    queryKey: ['gov', 'validations', domain ?? 'all', namespace ?? 'all'],
    queryFn: ({ signal }) =>
      govClient.listValidations({ security_domain: domain, namespace, limit: 60 }, signal),
    refetchInterval: 20_000,
  });
}

export function useGovApprovals(domain?: string) {
  return useQuery({
    queryKey: ['gov', 'approvals', domain ?? 'all'],
    queryFn: ({ signal }) =>
      govClient.listApprovals({ security_domain: domain, limit: 60 }, signal),
    refetchInterval: 20_000,
  });
}

export function useGovEnforcements(domain?: string) {
  return useQuery({
    queryKey: ['gov', 'enforcements', domain ?? 'all'],
    queryFn: ({ signal }) =>
      govClient.listEnforcements({ security_domain: domain, limit: 60 }, signal),
    refetchInterval: 20_000,
  });
}

export function useGovRollbacks(domain?: string) {
  return useQuery({
    queryKey: ['gov', 'rollbacks', domain ?? 'all'],
    queryFn: ({ signal }) =>
      govClient.listRollbacks({ security_domain: domain, limit: 60 }, signal),
    refetchInterval: 20_000,
  });
}

export function useGovAudit(limit = 60) {
  return useQuery({
    queryKey: ['gov', 'audit', limit],
    queryFn: ({ signal }) => govClient.listAudit(limit, signal),
    refetchInterval: 20_000,
  });
}

export function useValidateRBAC() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: {
      payload: Parameters<typeof govClient.validateRBAC>[0];
      operatorToken?: string;
    }) => govClient.validateRBAC(vars.payload, vars.operatorToken),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['gov'] });
    },
  });
}

export function useDecideApproval() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: {
      payload: Parameters<typeof govClient.decideApproval>[0];
      operatorToken: string;
    }) => govClient.decideApproval(vars.payload, vars.operatorToken),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['gov'] });
    },
  });
}

export function useEnforceRBAC() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: {
      payload: Parameters<typeof govClient.enforceRBAC>[0];
      operatorToken: string;
    }) => govClient.enforceRBAC(vars.payload, vars.operatorToken),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['gov'] });
    },
  });
}

export function useRollbackRBAC() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (vars: {
      payload: Parameters<typeof govClient.rollbackRBAC>[0];
      operatorToken: string;
    }) => govClient.rollbackRBAC(vars.payload, vars.operatorToken),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['gov'] });
    },
  });
}
