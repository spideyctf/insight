/**
 * Logs Table Component with Pagination, Filters, and Expandable Details
 */

import React, { useState, useEffect, useCallback } from 'react';
import { RemoteLogEntry, SeverityLevel, LogFilters } from '../types';

interface LogsTableProps {
  logs: RemoteLogEntry[];
  isLoading?: boolean;
  total?: number;
  currentPage?: number;
  pageSize?: number;
  onPageChange?: (page: number) => void;
  onFiltersChange?: (filters: LogFilters) => void;
  filters?: LogFilters;
}

interface ExpandedLog {
  id: string;
  log: RemoteLogEntry;
  explanation?: string[];
}

const LogsTable: React.FC<LogsTableProps> = ({
  logs,
  isLoading = false,
  total = 0,
  currentPage = 1,
  pageSize = 50,
  onPageChange,
  onFiltersChange,
  filters = {},
}) => {
  const [expandedLog, setExpandedLog] = useState<ExpandedLog | null>(null);
  const [selectedSeverities, setSelectedSeverities] = useState<SeverityLevel[]>(
    filters.severity || ['CRITICAL', 'HIGH']
  );
  const [sortBy, setSortBy] = useState<'timestamp' | 'severity'>('timestamp');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');

  // Calculate pagination
  const totalPages = Math.ceil(total / pageSize);

  // Get severity color
  const getSeverityColor = (severity: SeverityLevel) => {
    switch (severity) {
      case 'CRITICAL':
        return 'bg-red-900 text-red-200';
      case 'HIGH':
        return 'bg-orange-900 text-orange-200';
      case 'MEDIUM':
        return 'bg-yellow-900 text-yellow-200';
      case 'LOW':
        return 'bg-green-900 text-green-200';
      default:
        return 'bg-slate-700 text-slate-200';
    }
  };

  // Get severity badge color for risk indicator
  const getSeverityBadgeColor = (severity: SeverityLevel) => {
    switch (severity) {
      case 'CRITICAL':
        return 'text-red-500';
      case 'HIGH':
        return 'text-orange-500';
      case 'MEDIUM':
        return 'text-yellow-500';
      case 'LOW':
        return 'text-green-500';
      default:
        return 'text-slate-400';
    }
  };

  // Truncate message
  const truncateMessage = (message: string, length: number = 60) => {
    return message.length > length ? `${message.substring(0, length)}...` : message;
  };

  // Format timestamp
  const formatTime = (timestamp: string) => {
    try {
      return new Date(timestamp).toLocaleString();
    } catch {
      return timestamp;
    }
  };

  // Handle severity filter toggle
  const handleSeverityToggle = (severity: SeverityLevel) => {
    const updated = selectedSeverities.includes(severity)
      ? selectedSeverities.filter((s) => s !== severity)
      : [...selectedSeverities, severity];
    setSelectedSeverities(updated);
    onFiltersChange?.({ ...filters, severity: updated });
  };

  // Handle sort
  const handleSort = (field: 'timestamp' | 'severity') => {
    if (sortBy === field) {
      setSortOrder(sortOrder === 'asc' ? 'desc' : 'asc');
    } else {
      setSortBy(field);
      setSortOrder('desc');
    }
  };

  // Sort logs
  const sortedLogs = React.useMemo(() => {
    const sorted = [...logs];
    sorted.sort((a, b) => {
      let aVal: any;
      let bVal: any;

      if (sortBy === 'timestamp') {
        aVal = new Date(a.timestamp).getTime();
        bVal = new Date(b.timestamp).getTime();
      } else if (sortBy === 'severity') {
        const severityOrder: Record<SeverityLevel, number> = {
          CRITICAL: 4,
          HIGH: 3,
          MEDIUM: 2,
          LOW: 1,
        };
        aVal = severityOrder[a.severity as SeverityLevel] || 0;
        bVal = severityOrder[b.severity as SeverityLevel] || 0;
      }

      return sortOrder === 'asc' ? aVal - bVal : bVal - aVal;
    });
    return sorted;
  }, [logs, sortBy, sortOrder]);

  return (
    <div className="w-full bg-slate-900 rounded-lg border border-slate-800 overflow-hidden">
      {/* Filters Bar */}
      <div className="p-4 border-b border-slate-800 flex items-center gap-3 flex-wrap">
        <span className="text-sm font-medium text-slate-300">Filter by Severity:</span>
        {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as SeverityLevel[]).map((severity) => (
          <button
            key={severity}
            onClick={() => handleSeverityToggle(severity)}
            className={`px-3 py-1 rounded text-sm font-medium transition-colors ${
              selectedSeverities.includes(severity)
                ? `${getSeverityColor(severity)} cursor-pointer`
                : 'bg-slate-800 text-slate-400 cursor-pointer hover:bg-slate-700'
            }`}
          >
            {severity}
          </button>
        ))}
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-800/50">
              <th className="px-6 py-3 text-left text-xs font-semibold text-slate-300 uppercase tracking-wider">
                <button
                  onClick={() => handleSort('timestamp')}
                  className="hover:text-white transition-colors flex items-center gap-1"
                >
                  Timestamp
                  {sortBy === 'timestamp' && (
                    <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
                      {sortOrder === 'desc' ? (
                        <path fillRule="evenodd" d="M14.707 12.707a1 1 0 01-1.414 0L10 9.414l-3.293 3.293a1 1 0 01-1.414-1.414l4-4a1 1 0 011.414 0l4 4a1 1 0 010 1.414z" clipRule="evenodd" />
                      ) : (
                        <path fillRule="evenodd" d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" clipRule="evenodd" />
                      )}
                    </svg>
                  )}
                </button>
              </th>
              <th className="px-6 py-3 text-left text-xs font-semibold text-slate-300 uppercase tracking-wider">
                Device
              </th>
              <th className="px-6 py-3 text-left text-xs font-semibold text-slate-300 uppercase tracking-wider">
                Source
              </th>
              <th className="px-6 py-3 text-left text-xs font-semibold text-slate-300 uppercase tracking-wider">
                Message
              </th>
              <th className="px-6 py-3 text-left text-xs font-semibold text-slate-300 uppercase tracking-wider">
                <button
                  onClick={() => handleSort('severity')}
                  className="hover:text-white transition-colors flex items-center gap-1"
                >
                  Severity
                  {sortBy === 'severity' && (
                    <svg className="w-4 h-4" fill="currentColor" viewBox="0 0 20 20">
                      {sortOrder === 'desc' ? (
                        <path fillRule="evenodd" d="M14.707 12.707a1 1 0 01-1.414 0L10 9.414l-3.293 3.293a1 1 0 01-1.414-1.414l4-4a1 1 0 011.414 0l4 4a1 1 0 010 1.414z" clipRule="evenodd" />
                      ) : (
                        <path fillRule="evenodd" d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" clipRule="evenodd" />
                      )}
                    </svg>
                  )}
                </button>
              </th>
              <th className="px-6 py-3 text-left text-xs font-semibold text-slate-300 uppercase tracking-wider">
                Action
              </th>
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={6} className="px-6 py-8 text-center text-slate-400">
                  <div className="flex items-center justify-center gap-2">
                    <div className="w-4 h-4 bg-red-600 rounded-full animate-pulse"></div>
                    Loading logs...
                  </div>
                </td>
              </tr>
            ) : sortedLogs.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-6 py-8 text-center text-slate-400">
                  No logs found
                </td>
              </tr>
            ) : (
              sortedLogs.map((log, idx) => (
                <tr
                  key={log.id || idx}
                  className="border-b border-slate-800 hover:bg-slate-800/50 transition-colors"
                >
                  <td className="px-6 py-4 text-sm text-slate-300 whitespace-nowrap">
                    {formatTime(log.timestamp)}
                  </td>
                  <td className="px-6 py-4 text-sm text-slate-300 whitespace-nowrap">
                    <span className="px-2 py-1 bg-slate-700 rounded text-xs">{log.device_id || 'N/A'}</span>
                  </td>
                  <td className="px-6 py-4 text-sm text-slate-300 whitespace-nowrap">
                    {log.source}
                  </td>
                  <td className="px-6 py-4 text-sm text-slate-300 max-w-xs">
                    {truncateMessage(log.message)}
                  </td>
                  <td className="px-6 py-4 text-sm whitespace-nowrap">
                    <span className={`px-2 py-1 rounded-full text-xs font-semibold ${getSeverityColor(log.severity)}`}>
                      {log.severity}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-sm">
                    <button
                      onClick={() => setExpandedLog({ id: log.id || String(idx), log })}
                      className="text-red-500 hover:text-red-400 transition-colors"
                    >
                      Details
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {!isLoading && totalPages > 1 && (
        <div className="px-6 py-4 border-t border-slate-800 flex items-center justify-between">
          <div className="text-sm text-slate-400">
            Showing {(currentPage - 1) * pageSize + 1} to {Math.min(currentPage * pageSize, total)} of {total} logs
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => onPageChange?.(Math.max(1, currentPage - 1))}
              disabled={currentPage === 1}
              className="px-3 py-2 rounded bg-slate-800 text-slate-300 hover:bg-slate-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              ← Previous
            </button>
            <div className="flex items-center gap-1">
              {Array.from({ length: Math.min(5, totalPages) }, (_, i) => {
                const page = currentPage - 2 + i;
                return page > 0 && page <= totalPages ? (
                  <button
                    key={page}
                    onClick={() => onPageChange?.(page)}
                    className={`px-2 py-1 rounded text-sm transition-colors ${
                      page === currentPage
                        ? 'bg-red-600 text-white'
                        : 'bg-slate-800 text-slate-300 hover:bg-slate-700'
                    }`}
                  >
                    {page}
                  </button>
                ) : null;
              })}
            </div>
            <button
              onClick={() => onPageChange?.(Math.min(totalPages, currentPage + 1))}
              disabled={currentPage === totalPages}
              className="px-3 py-2 rounded bg-slate-800 text-slate-300 hover:bg-slate-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              Next →
            </button>
          </div>
        </div>
      )}

      {/* Expanded Log Modal */}
      {expandedLog && (
        <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 rounded-lg border border-slate-800 max-w-2xl w-full max-h-[80vh] overflow-y-auto">
            {/* Modal Header */}
            <div className="sticky top-0 p-6 border-b border-slate-800 flex items-center justify-between bg-slate-900">
              <h2 className="text-lg font-bold text-white">Log Details</h2>
              <button
                onClick={() => setExpandedLog(null)}
                className="text-slate-400 hover:text-white transition-colors"
              >
                <svg className="w-6 h-6" fill="currentColor" viewBox="0 0 20 20">
                  <path fillRule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clipRule="evenodd" />
                </svg>
              </button>
            </div>

            {/* Modal Content */}
            <div className="p-6 space-y-6">
              {/* Log Metadata */}
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-xs text-slate-400 uppercase tracking-wider">Device</p>
                  <p className="text-white font-mono text-sm mt-1">{expandedLog.log.device_id || 'N/A'}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400 uppercase tracking-wider">Timestamp</p>
                  <p className="text-white font-mono text-sm mt-1">{formatTime(expandedLog.log.timestamp)}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400 uppercase tracking-wider">Source</p>
                  <p className="text-white font-mono text-sm mt-1">{expandedLog.log.source}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400 uppercase tracking-wider">Severity</p>
                  <p className={`font-semibold text-sm mt-1 ${getSeverityBadgeColor(expandedLog.log.severity)}`}>
                    {expandedLog.log.severity}
                  </p>
                </div>
              </div>

              {/* Full Message */}
              <div>
                <p className="text-xs text-slate-400 uppercase tracking-wider mb-2">Full Message</p>
                <div className="bg-slate-800 rounded p-4 font-mono text-sm text-slate-200 break-words max-h-48 overflow-y-auto">
                  {expandedLog.log.message}
                </div>
              </div>

              {/* Explanation (if from risk scoring) */}
              {expandedLog.explanation && (
                <div>
                  <p className="text-xs text-slate-400 uppercase tracking-wider mb-2">Risk Factors</p>
                  <div className="space-y-2">
                    {expandedLog.explanation.map((factor, idx) => (
                      <div key={idx} className="flex items-start gap-2 p-2 bg-slate-800 rounded">
                        <svg className="w-4 h-4 text-red-500 flex-shrink-0 mt-0.5" fill="currentColor" viewBox="0 0 20 20">
                          <path fillRule="evenodd" d="M12.316 3.051a1 1 0 01.633 1.265l-4 12a1 1 0 11-1.898-.632l4-12a1 1 0 011.265-.633zM5.707 6.293a1 1 0 010 1.414L3.414 10l2.293 2.293a1 1 0 11-1.414 1.414l-3-3a1 1 0 010-1.414l3-3a1 1 0 011.414 0zm8.586 0a1 1 0 011.414 0l3 3a1 1 0 010 1.414l-3 3a1 1 0 11-1.414-1.414L16.586 10l-2.293-2.293a1 1 0 010-1.414z" clipRule="evenodd" />
                        </svg>
                        <span className="text-slate-200 text-sm">{factor}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Extra Data */}
              {expandedLog.log.extra && Object.keys(expandedLog.log.extra).length > 0 && (
                <div>
                  <p className="text-xs text-slate-400 uppercase tracking-wider mb-2">Additional Data</p>
                  <pre className="bg-slate-800 rounded p-4 font-mono text-xs text-slate-200 overflow-x-auto max-h-40 overflow-y-auto">
                    {JSON.stringify(expandedLog.log.extra, null, 2)}
                  </pre>
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="p-6 border-t border-slate-800 flex justify-end gap-2">
              <button
                onClick={() => setExpandedLog(null)}
                className="px-4 py-2 rounded bg-slate-800 text-slate-300 hover:bg-slate-700 transition-colors"
              >
                Close
              </button>
              <button className="px-4 py-2 rounded bg-red-600 text-white hover:bg-red-700 transition-colors">
                Export Log
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default LogsTable;
