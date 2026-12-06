import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { TimeRangeSelection } from '../types/api';

export type ThemeMode = 'dark' | 'light';

export interface DashboardContextValue {
  clusterId: string;
  setClusterId: (id: string) => void;
  namespace: string;
  setNamespace: (ns: string) => void;
  timeRange: TimeRangeSelection;
  setTimeRange: (range: TimeRangeSelection) => void;
  autoRefresh: boolean;
  setAutoRefresh: (enabled: boolean) => void;
  theme: ThemeMode;
  toggleTheme: () => void;
  sidebarCollapsed: boolean;
  setSidebarCollapsed: (collapsed: boolean) => void;
}

const DashboardContext = createContext<DashboardContextValue | null>(null);

function getInitialTheme(): ThemeMode {
  if (typeof window === 'undefined') return 'dark';
  const saved = window.localStorage.getItem('kh_theme');
  if (saved === 'light' || saved === 'dark') return saved;
  return 'dark';
}

export const DashboardProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [clusterId, setClusterId] = useState<string>('security-lab');
  const [namespace, setNamespace] = useState<string>('');
  const [timeRange, setTimeRangeState] = useState<TimeRangeSelection>({
    preset: '15m',
    window: '15m',
  });
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(false);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      window.localStorage.setItem('kh_theme', theme);
    } catch {
      // ignore storage errors in restricted environments
    }
  }, [theme]);

  const setTimeRange = useCallback((range: TimeRangeSelection) => {
    setTimeRangeState(range);
    // Pause automatic background polling automatically when switching to a custom historical range
    if (range.preset === 'custom' || (range.start && range.end)) {
      setAutoRefresh(false);
    }
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const value = useMemo<DashboardContextValue>(
    () => ({
      clusterId,
      setClusterId,
      namespace,
      setNamespace,
      timeRange,
      setTimeRange,
      autoRefresh,
      setAutoRefresh,
      theme,
      toggleTheme,
      sidebarCollapsed,
      setSidebarCollapsed,
    }),
    [clusterId, namespace, timeRange, setTimeRange, autoRefresh, theme, toggleTheme, sidebarCollapsed],
  );

  return <DashboardContext.Provider value={value}>{children}</DashboardContext.Provider>;
};

export function useDashboard(): DashboardContextValue {
  const ctx = useContext(DashboardContext);
  if (!ctx) {
    throw new Error('useDashboard must be used within a DashboardProvider');
  }
  return ctx;
}
