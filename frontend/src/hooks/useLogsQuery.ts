/**
 * useLogsQuery Hook - Handle log fetching with pagination and filters
 */

import { useState, useCallback, useEffect } from 'react';
import { api } from '../api/client';
import { RemoteLogEntry, LogFilters, LogsQueryResponse } from '../types';

interface UseLogsQueryOptions {
  pageSize?: number;
  autoFetch?: boolean;
}

export const useLogsQuery = (options: UseLogsQueryOptions = {}) => {
  const { pageSize = 50, autoFetch = true } = options;

  const [data, setData] = useState<LogsQueryResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [currentPage, setCurrentPage] = useState(1);
  const [filters, setFilters] = useState<LogFilters>({
    limit: pageSize,
    offset: 0,
  });

  // Fetch logs
  const fetchLogs = useCallback(
    async (page: number = 1, newFilters?: LogFilters) => {
      try {
        setIsLoading(true);
        setError(null);

        const offset = (page - 1) * pageSize;
        const query = newFilters || {
          ...filters,
          offset,
          limit: pageSize,
        };

        const response = await api.getLogs(query);
        setData(response);
        setCurrentPage(page);
        if (newFilters) {
          setFilters(newFilters);
        }
      } catch (err: any) {
        setError(new Error(err.message || 'Failed to fetch logs'));
      } finally {
        setIsLoading(false);
      }
    },
    [pageSize, filters]
  );

  // Initial fetch
  useEffect(() => {
    if (autoFetch) {
      fetchLogs(1);
    }
  }, [autoFetch, fetchLogs]);

  const handlePageChange = (page: number) => {
    fetchLogs(page);
  };

  const handleFiltersChange = (newFilters: LogFilters) => {
    fetchLogs(1, newFilters);
  };

  return {
    logs: data?.logs || [],
    isLoading,
    error,
    currentPage,
    totalLogs: data?.total_logs || 0,
    pageSize,
    filters,
    refetch: () => fetchLogs(currentPage),
    setPage: handlePageChange,
    setFilters: handleFiltersChange,
  };
};

export default useLogsQuery;
