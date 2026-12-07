import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DashboardProvider } from './context/DashboardContext';
import { AppShell } from './components/layout/AppShell';
import { OverviewPage } from './pages/Overview/OverviewPage';
import { NetworkGraphPage } from './pages/NetworkGraph/NetworkGraphPage';
import { WorkloadsPage } from './pages/Workloads/WorkloadsPage';
import { NetworkFlowsPage } from './pages/NetworkFlows/NetworkFlowsPage';
import { PoliciesPage } from './pages/Policies/PoliciesPage';
import { RBACPage } from './pages/RBAC/RBACPage';
import { AuditLogsPage } from './pages/AuditLogs/AuditLogsPage';
import { RecommendationsPage } from './pages/Recommendations/RecommendationsPage';
import { GovernancePage } from './pages/Governance/GovernancePage';
import { DriftPage } from './pages/Drift/DriftPage';
import { SystemHealthPage } from './pages/SystemHealth/SystemHealthPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 3_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

export const App: React.FC = () => (
  <QueryClientProvider client={queryClient}>
    <DashboardProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/graph" element={<NetworkGraphPage />} />
            <Route path="/workloads" element={<WorkloadsPage />} />
            <Route path="/flows" element={<NetworkFlowsPage />} />
            <Route path="/policies" element={<PoliciesPage />} />
            <Route path="/rbac" element={<RBACPage />} />
            <Route path="/audit" element={<AuditLogsPage />} />
            <Route path="/recommendations" element={<RecommendationsPage />} />
            <Route path="/governance" element={<GovernancePage />} />
            <Route path="/drift" element={<DriftPage />} />
            <Route path="/health" element={<SystemHealthPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </DashboardProvider>
  </QueryClientProvider>
);

export default App;
