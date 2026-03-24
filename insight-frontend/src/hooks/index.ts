import { useState, useEffect, useCallback, useRef } from "react";
import { DashboardStats, RiskDistribution, ActivityTimepoint, RiskUser } from "../types/index";
import api from "../api/client";

interface UseQueryState<T> {
  data: T | null;
  isLoading: boolean;
  error: Error | null;
}

/**
 * Custom hook for fetching dashboard statistics
 */
export function useDashboardStats() {
  const [state, setState] = useState<UseQueryState<DashboardStats>>({
    data: null,
    isLoading: true,
    error: null,
  });

  useEffect(() => {
    let isMounted = true;

    const fetchStats = async () => {
      try {
        const result = await api.getDashboardStats();
        if (isMounted) {
          setState({ data: result.data, isLoading: false, error: null });
        }
      } catch (err) {
        if (isMounted) {
          setState({
            data: null,
            isLoading: false,
            error: err instanceof Error ? err : new Error("Failed to fetch stats"),
          });
        }
      }
    };

    fetchStats();
    return () => {
      isMounted = false;
    };
  }, []);

  const refetch = useCallback(async () => {
    setState((prev) => ({ ...prev, isLoading: true }));
    try {
      const result = await api.getDashboardStats();
      setState({ data: result.data, isLoading: false, error: null });
    } catch (err) {
      setState({
        data: null,
        isLoading: false,
        error: err instanceof Error ? err : new Error("Failed to fetch stats"),
      });
    }
  }, []);

  return { ...state, refetch };
}

/**
 * Custom hook for fetching risk distribution data
 */
export function useRiskDistribution() {
  const [state, setState] = useState<UseQueryState<RiskDistribution[]>>({
    data: null,
    isLoading: true,
    error: null,
  });

  useEffect(() => {
    let isMounted = true;

    const fetchData = async () => {
      try {
        const result = await api.getRiskDistribution();
        if (isMounted) {
          setState({ data: result.data, isLoading: false, error: null });
        }
      } catch (err) {
        if (isMounted) {
          setState({
            data: null,
            isLoading: false,
            error: err instanceof Error ? err : new Error("Failed to fetch risk distribution"),
          });
        }
      }
    };

    fetchData();
    return () => {
      isMounted = false;
    };
  }, []);

  return state;
}

/**
 * Custom hook for fetching activity timeline data
 */
export function useActivityTimeline(hours: number = 24) {
  const [state, setState] = useState<UseQueryState<ActivityTimepoint[]>>({
    data: null,
    isLoading: true,
    error: null,
  });

  useEffect(() => {
    let isMounted = true;

    const fetchData = async () => {
      try {
        const result = await api.getActivityTimeline(hours);
        if (isMounted) {
          setState({ data: result.data, isLoading: false, error: null });
        }
      } catch (err) {
        if (isMounted) {
          setState({
            data: null,
            isLoading: false,
            error: err instanceof Error ? err : new Error("Failed to fetch activity timeline"),
          });
        }
      }
    };

    fetchData();
    return () => {
      isMounted = false;
    };
  }, [hours]);

  return state;
}

/**
 * Custom hook for fetching high-risk users
 */
export function useHighRiskUsers(limit: number = 10) {
  const [state, setState] = useState<UseQueryState<RiskUser[]>>({
    data: null,
    isLoading: true,
    error: null,
  });

  useEffect(() => {
    let isMounted = true;

    const fetchData = async () => {
      try {
        const result = await api.getHighRiskUsers(limit);
        if (isMounted) {
          setState({ data: result.data, isLoading: false, error: null });
        }
      } catch (err) {
        if (isMounted) {
          setState({
            data: null,
            isLoading: false,
            error: err instanceof Error ? err : new Error("Failed to fetch high-risk users"),
          });
        }
      }
    };

    fetchData();
    return () => {
      isMounted = false;
    };
  }, [limit]);

  return state;
}

/**
 * Custom hook for managing polling/refresh intervals
 */
export function useRefreshInterval(callback: () => void, intervalMs: number = 30000) {
  const intervalRef = useRef<NodeJS.Timeout | null>(null);

  useEffect(() => {
    intervalRef.current = setInterval(callback, intervalMs);
    return () => {
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
      }
    };
  }, [callback, intervalMs]);

  const stop = useCallback(() => {
    if (intervalRef.current) {
      clearInterval(intervalRef.current);
    }
  }, []);

  const start = useCallback(() => {
    intervalRef.current = setInterval(callback, intervalMs);
  }, [callback, intervalMs]);

  return { start, stop };
}
