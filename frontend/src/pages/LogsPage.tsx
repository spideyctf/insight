/**
 * Logs Page - Main table view with filters and pagination
 */

import React, { useState, useEffect } from 'react';
import { api } from '../api/client';
import { LogsTable } from '../components';
import Layout from '../components/Layout';
import { RemoteLogEntry, LogFilters } from '../types';

const LogsPage: React.FC = () => {
  // State
  const [logs, setLogs] = useState<RemoteLogEntry[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [currentPage, setCurrentPage] = useState(1);
  const [totalLogs, setTotalLogs] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [filters, setFilters] = useState<LogFilters>({
    limit: 50,
    offset: 0,
    severity: ['CRITICAL', 'HIGH'],
  });

  const pageSize = 50;

  // Fetch logs
  const fetchLogs = async (page: number, newFilters?: LogFilters) => {
    try {
      setIsLoading(true);
      setError(null);

      const offset = (page - 1) * pageSize;
      const query = newFilters || {
        ...filters,
        offset,
        limit: pageSize,
        search: searchQuery,
      };

      const response = await api.getLogs(query);
      setLogs(response.logs);
      setTotalLogs(response.total_logs);
      setCurrentPage(page);
    } catch (err: any) {
      setError(`Failed to load logs: ${err.message}`);
      console.error('Error fetching logs:', err);
    } finally {
      setIsLoading(false);
    }
  };

  // Initial load
  useEffect(() => {
    fetchLogs(1);
  }, []);

  // Handle page change
  const handlePageChange = (page: number) => {
    fetchLogs(page);
  };

  // Handle search
  const handleSearch = (query: string) => {
    setSearchQuery(query);
    fetchLogs(1, { ...filters, search: query });
  };

  // Handle filters change
  const handleFiltersChange = (newFilters: LogFilters) => {
    setFilters(newFilters);
    fetchLogs(1, newFilters);
  };

  return (
    <Layout alertCount={logs.filter((log) => log.severity === 'CRITICAL').length}>
      <div className="p-6">
        {/* Header */}
        <div className="mb-6">
          <h1 className="text-3xl font-bold text-white mb-2">Logs</h1>
          <p className="text-slate-400">
            {totalLogs.toLocaleString()} total logs · {logs.length} displayed
          </p>
        </div>

        {/* Error Message */}
        {error && (
          <div className="mb-6 p-4 bg-red-900/20 border border-red-800 rounded-lg text-red-200">
            {error}
          </div>
        )}

        {/* Stats Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
          <StatCard
            label="Total Logs"
            value={totalLogs.toLocaleString()}
            icon="📊"
          />
          <StatCard
            label="Critical"
            value={logs.filter((log) => log.severity === 'CRITICAL').length.toString()}
            icon="🔴"
            color="red"
          />
          <StatCard
            label="High"
            value={logs.filter((log) => log.severity === 'HIGH').length.toString()}
            icon="🟠"
            color="orange"
          />
          <StatCard
            label="Medium & Low"
            value={logs.filter((log) => log.severity === 'MEDIUM' || log.severity === 'LOW').length.toString()}
            icon="🟡"
            color="yellow"
          />
        </div>

        {/* Logs Table */}
        <LogsTable
          logs={logs}
          isLoading={isLoading}
          total={totalLogs}
          currentPage={currentPage}
          pageSize={pageSize}
          onPageChange={handlePageChange}
          onFiltersChange={handleFiltersChange}
          filters={filters}
        />
      </div>
    </Layout>
  );
};

/**
 * Stat Card Component
 */
interface StatCardProps {
  label: string;
  value: string;
  icon: string;
  color?: 'red' | 'orange' | 'yellow' | 'green';
}

const StatCard: React.FC<StatCardProps> = ({ label, value, icon, color }) => {
  const bgColor: Record<string, string> = {
    red: 'bg-red-900/20 border-red-800',
    orange: 'bg-orange-900/20 border-orange-800',
    yellow: 'bg-yellow-900/20 border-yellow-800',
    green: 'bg-green-900/20 border-green-800',
  };

  return (
    <div className={`p-4 rounded-lg border bg-slate-800/50 border-slate-700 ${color ? bgColor[color] : ''}`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-slate-400 text-sm mb-1">{label}</p>
          <p className="text-2xl font-bold text-white">{value}</p>
        </div>
        <div className="text-3xl">{icon}</div>
      </div>
    </div>
  );
};

export default LogsPage;
