import React, { useState, useMemo } from "react";
import { Search, Filter, ChevronDown, X, Eye } from "lucide-react";
import { Layout } from "../components/Layout";
import { TopbarFilters } from "../components/Topbar";
import api from "../api/client";

interface Log {
  source: string;
  message: string;
  timestamp: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  logfile?: string;
  device_id: string;
  hostname?: string;
  event_id?: number;
  user?: string;
  extra?: Record<string, unknown>;
}

interface LogsPageProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const getSeverityColor = (severity: string) => {
  switch (severity) {
    case "CRITICAL":
      return "bg-red-500/20 text-red-400 border border-red-500/30";
    case "HIGH":
      return "bg-orange-500/20 text-orange-400 border border-orange-500/30";
    case "MEDIUM":
      return "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30";
    default:
      return "bg-green-500/20 text-green-400 border border-green-500/30";
  }
};

const getSeverityBgRow = (severity: string) => {
  switch (severity) {
    case "CRITICAL":
      return "hover:bg-red-950/10";
    case "HIGH":
      return "hover:bg-orange-950/10";
    case "MEDIUM":
      return "hover:bg-yellow-950/10";
    default:
      return "hover:bg-green-950/10";
  }
};

export const LogsPage: React.FC<LogsPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const [logs, setLogs] = useState<Log[]>([]);
  const [totalLogsCount, setTotalLogsCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [isInitialLoad, setIsInitialLoad] = useState(true);
  const [searchText, setSearchText] = useState("");
  const [currentPage_, setCurrentPage_] = useState(1);
  const [pageSize] = useState(50);
  const [selectedSeverities, setSelectedSeverities] = useState<string[]>([
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
  ]);
  const [selectedDevices, setSelectedDevices] = useState<string[]>([]);
  const [expandedLog, setExpandedLog] = useState<Log | null>(null);
  const [sortBy, setSortBy] = useState<"timestamp" | "severity">("timestamp");
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("desc");
  const scrollContainerRef = React.useRef<HTMLDivElement>(null);

  // Generate stable unique key for each log to prevent scroll reset
  const getLogKey = (log: Log): string => {
    return `${log.device_id}-${log.timestamp}-${log.source}-${log.event_id || ""}-${log.severity}`;
  };

  // Fetch logs on mount and set up polling for real-time updates
  React.useEffect(() => {
    const fetchLogs = async () => {
      try {
        // Only show loading on initial load, not on polls
        if (isInitialLoad) {
          setLoading(true);
        }
        
        const response = await api.getLogs(1, 10000);
        
        // Handle response in ApiResponse format
        if (response && response.data) {
          let logsData: Log[] = [];
          let total = 0;
          
          // Type cast if needed - backend returns raw logs with message, not LogEntry
          if (Array.isArray(response.data)) {
            logsData = response.data as unknown as Log[];
          }
          
          // Get total count from backend meta if available, otherwise use returned logs length
          if (response.meta && typeof response.meta === 'object' && 'total' in response.meta) {
            total = (response.meta as any).total;
          } else {
            total = logsData.length;
          }
          
          setLogs(logsData);
          setTotalLogsCount(total);
          
          // Mark initial load as complete
          if (isInitialLoad) {
            setIsInitialLoad(false);
            setLoading(false);
          }
        }
      } catch (error) {
        console.error("Error fetching logs:", error);
        if (isInitialLoad) {
          setLoading(false);
          setIsInitialLoad(false);
        }
      }
    };

    // Initial fetch
    fetchLogs();
    
    // Poll for new logs every 3 seconds for real-time feel from remote agents
    // Don't reset scroll on update - maintain user's scroll position
    const pollInterval = setInterval(fetchLogs, 3000);
    
    return () => clearInterval(pollInterval);
  }, [isInitialLoad]);

  // Get unique devices
  const uniqueDevices = useMemo(() => {
    return [...new Set(logs.map((log) => log.device_id))].sort();
  }, [logs]);

  // Filter logs
  const filteredLogs = useMemo(() => {
    return logs.filter((log) => {
      // Severity filter
      if (!selectedSeverities.includes(log.severity)) return false;

      // Device filter
      if (selectedDevices.length > 0 && !selectedDevices.includes(log.device_id))
        return false;

      // Search filter
      if (searchText) {
        const searchLower = searchText.toLowerCase();
        return (
          log.message.toLowerCase().includes(searchLower) ||
          log.device_id.toLowerCase().includes(searchLower) ||
          (log.hostname && log.hostname.toLowerCase().includes(searchLower)) ||
          (log.user && log.user.toLowerCase().includes(searchLower))
        );
      }

      return true;
    });
  }, [logs, selectedSeverities, selectedDevices, searchText]);

  // Sort logs
  const sortedLogs = useMemo(() => {
    const sorted = [...filteredLogs];
    sorted.sort((a, b) => {
      if (sortBy === "timestamp") {
        const timeA = new Date(a.timestamp).getTime();
        const timeB = new Date(b.timestamp).getTime();
        return sortOrder === "desc" ? timeB - timeA : timeA - timeB;
      } else {
        const sevA = SEVERITY_ORDER[a.severity] || 99;
        const sevB = SEVERITY_ORDER[b.severity] || 99;
        return sortOrder === "asc" ? sevA - sevB : sevB - sevA;
      }
    });
    return sorted;
  }, [filteredLogs, sortBy, sortOrder]);

  // Paginate
  const paginatedLogs = useMemo(() => {
    const start = (currentPage_ - 1) * pageSize;
    const end = start + pageSize;
    return sortedLogs.slice(start, end);
  }, [sortedLogs, currentPage_, pageSize]);

  const totalPages = Math.ceil(sortedLogs.length / pageSize);

  const handleFilterChange = (filters: TopbarFilters) => {
    // Apply filters from topbar
    console.log("Filters:", filters);
  };

  const toggleSeverity = (severity: string) => {
    setSelectedSeverities((prev) =>
      prev.includes(severity)
        ? prev.filter((s) => s !== severity)
        : [...prev, severity]
    );
    setCurrentPage_(1);
  };

  const toggleDevice = (device: string) => {
    setSelectedDevices((prev) =>
      prev.includes(device)
        ? prev.filter((d) => d !== device)
        : [...prev, device]
    );
    setCurrentPage_(1);
  };

  const clearFilters = () => {
    setSelectedSeverities(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
    setSelectedDevices([]);
    setSearchText("");
    setCurrentPage_(1);
  };

  return (
    <Layout
      currentPage={currentPage}
      onPageChange={onPageChange}
      onFilterChange={handleFilterChange}
      notificationCount={logs.filter((l) => l.severity === "CRITICAL").length}
    >
      <div className="space-y-6">
        {/* Page Header */}
        <div>
          <h1 className="text-4xl font-bold text-white mb-2">Security Logs</h1>
          <p className="text-slate-400">
            {totalLogsCount.toLocaleString()} total logs • Viewing{" "}
            {paginatedLogs.length} per page
          </p>
        </div>

        {/* Search & Quick Filters */}
        <div className="space-y-4">
          {/* Search Bar */}
          <div className="relative">
            <Search className="absolute left-4 top-1/2 transform -translate-y-1/2 w-5 h-5 text-slate-400" />
            <input
              type="text"
              placeholder="Search by message, device, hostname, or user..."
              value={searchText}
              onChange={(e) => {
                setSearchText(e.target.value);
                setCurrentPage_(1);
              }}
              className="w-full pl-12 pr-4 py-3 bg-slate-800/50 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50"
            />
          </div>

          {/* Severity Filter */}
          <div className="flex flex-wrap gap-2">
            <span className="text-sm text-slate-400 self-center">Severity:</span>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((severity) => (
              <button
                key={severity}
                onClick={() => toggleSeverity(severity)}
                className={`px-3 py-1.5 rounded text-sm font-medium transition-all ${
                  selectedSeverities.includes(severity)
                    ? getSeverityColor(severity)
                    : "bg-slate-800/30 text-slate-400 border border-slate-700 hover:border-slate-600"
                }`}
              >
                {severity}
              </button>
            ))}
          </div>

          {/* Device Filter */}
          {uniqueDevices.length > 0 && (
            <div className="flex flex-wrap gap-2">
              <span className="text-sm text-slate-400 self-center">
                Devices:
              </span>
              {uniqueDevices.slice(0, 8).map((device) => (
                <button
                  key={device}
                  onClick={() => toggleDevice(device)}
                  className={`px-3 py-1.5 rounded text-sm font-medium transition-all ${
                    selectedDevices.includes(device)
                      ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/50"
                      : "bg-slate-800/30 text-slate-400 border border-slate-700 hover:border-slate-600"
                  }`}
                >
                  {device}
                </button>
              ))}
              {uniqueDevices.length > 8 && (
                <span className="text-sm text-slate-500">
                  +{uniqueDevices.length - 8} more
                </span>
              )}
            </div>
          )}

          {/* Active Filters & Clear Button */}
          {(selectedDevices.length > 0 ||
            selectedSeverities.length < 4 ||
            searchText) && (
            <div className="flex items-center gap-2 p-2 bg-slate-800/20 rounded border border-slate-700/50">
              <Filter className="w-4 h-4 text-slate-400" />
              <span className="text-sm text-slate-400">
                {selectedSeverities.length < 4 &&
                  `${4 - selectedSeverities.length} severity filter(s)`}
                {selectedDevices.length > 0 &&
                  selectedSeverities.length < 4 &&
                  " • "}
                {selectedDevices.length > 0 &&
                  `${selectedDevices.length} device filter(s)`}
                {searchText && (selectedDevices.length > 0 || selectedSeverities.length < 4) && " • "}
                {searchText && `Search: "${searchText}"`}
              </span>
              <button
                onClick={clearFilters}
                className="ml-auto text-slate-400 hover:text-slate-200 transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>

        {/* Logs Table */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl overflow-hidden shadow-xl">
          {loading ? (
            <div className="flex items-center justify-center h-64">
              <div className="flex flex-col items-center gap-4">
                <div className="animate-spin">
                  <div className="w-8 h-8 border-2 border-slate-600 border-t-cyan-500 rounded-full" />
                </div>
                <div className="text-slate-400">Loading logs...</div>
              </div>
            </div>
          ) : paginatedLogs.length === 0 ? (
            <div className="flex items-center justify-center h-64">
              <div className="text-slate-400">
                {logs.length === 0
                  ? "No logs available"
                  : "No logs match your filters"}
              </div>
            </div>
          ) : (
            <>
              <div className="overflow-x-auto" ref={scrollContainerRef}>
                <table className="w-full">
                  <thead className="sticky top-0 border-b border-cyan-500/30 bg-black-800/60 backdrop-blur-md z-10">
                    <tr>
                      <th className="px-6 py-3 text-left text-xs font-semibold text-cyan-400 uppercase tracking-wider">
                        <button
                          onClick={() => {
                            if (sortBy === "timestamp") {
                              setSortOrder(sortOrder === "asc" ? "desc" : "asc");
                            } else {
                              setSortBy("timestamp");
                              setSortOrder("desc");
                            }
                          }}
                          className="flex items-center gap-2 hover:text-cyan-300 transition-colors duration-200"
                        >
                          Timestamp
                          {sortBy === "timestamp" && (
                            <ChevronDown
                              className={`w-4 h-4 transform transition-transform duration-200 ${
                                sortOrder === "desc" ? "" : "rotate-180"
                              }`}
                            />
                          )}
                        </button>
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-semibold text-cyan-400 uppercase tracking-wider">
                        Device
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-semibold text-cyan-400 uppercase tracking-wider">
                        Type
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-semibold text-cyan-400 uppercase tracking-wider">
                        <button
                          onClick={() => {
                            if (sortBy === "severity") {
                              setSortOrder(sortOrder === "asc" ? "desc" : "asc");
                            } else {
                              setSortBy("severity");
                              setSortOrder("asc");
                            }
                          }}
                          className="flex items-center gap-2 hover:text-cyan-400 transition-colors duration-200"
                        >
                          Severity
                          {sortBy === "severity" && (
                            <ChevronDown
                              className={`w-4 h-4 transform transition-transform duration-200 ${
                                sortOrder === "desc" ? "" : "rotate-180"
                              }`}
                            />
                          )}
                        </button>
                      </th>
                      <th className="px-6 py-3 text-left text-xs font-semibold text-cyan-400 uppercase tracking-wider">
                        Message
                      </th>
                      <th className="px-6 py-3 text-center text-xs font-semibold text-cyan-400 uppercase tracking-wider">
                        Action
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-cyan-500/20">
                    {paginatedLogs.map((log) => (
                      <tr
                        key={getLogKey(log)}
                        className={`transition-all duration-200 border-l-4 ${getSeverityBgRow(
                          log.severity
                        )} hover:scale-x-[1.01] group cursor-pointer`}
                        style={{
                          borderLeftColor:
                            log.severity === "CRITICAL"
                              ? "#ef4444"
                              : log.severity === "HIGH"
                              ? "#f97316"
                              : log.severity === "MEDIUM"
                              ? "#eab308"
                              : "#22c55e",
                          backgroundColor:
                            log.severity === "CRITICAL"
                              ? "rgba(239, 68, 68, 0.05)"
                              : log.severity === "HIGH"
                              ? "rgba(249, 115, 22, 0.05)"
                              : log.severity === "MEDIUM"
                              ? "rgba(234, 179, 8, 0.05)"
                              : "rgba(34, 197, 94, 0.05)",
                        }}
                      >
                        <td className="px-6 py-4 text-sm text-slate-300 whitespace-nowrap group-hover:text-slate-100 transition-colors">
                          {new Date(log.timestamp).toLocaleString()}
                        </td>
                        <td className="px-6 py-4 text-sm text-slate-300 group-hover:text-slate-100 transition-colors">
                          <div className="flex flex-col">
                            <span className="font-medium">{log.device_id}</span>
                            {log.hostname && (
                              <span className="text-xs text-slate-500">
                                {log.hostname}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-6 py-4 text-sm text-slate-300">
                          <span className="px-2 py-1 rounded text-xs bg-slate-700/50 text-slate-300 group-hover:bg-slate-700 transition-colors">
                            {log.source}
                          </span>
                        </td>
                        <td className="px-6 py-4 text-sm">
                          <span
                            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all duration-200 ${getSeverityColor(
                              log.severity
                            )} group-hover:shadow-lg`}
                          >
                            {log.severity}
                          </span>
                        </td>
                        <td className="px-6 py-4 text-sm text-slate-300 max-w-md truncate group-hover:text-slate-100 transition-colors">
                          {log.message}
                        </td>
                        <td className="px-6 py-4 text-center">
                          <button
                            onClick={() => setExpandedLog(log)}
                            className="inline-flex items-center justify-center p-2 hover:bg-slate-600/60 rounded-lg transition-all duration-200 text-slate-400 hover:text-slate-100 group-hover:shadow-lg hover:shadow-cyan-500/20"
                            title="View details"
                          >
                            <Eye className="w-5 h-5" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Pagination */}
              <div className="px-6 py-4 border-t border-slate-700/50 flex items-center justify-between bg-slate-800/20 backdrop-blur-sm">
                <div className="text-sm text-slate-400">
                  Showing {((currentPage_ - 1) * pageSize + 1).toLocaleString()}{" "}
                  to {Math.min(currentPage_ * pageSize, sortedLogs.length).toLocaleString()} of{" "}
                  {sortedLogs.length.toLocaleString()} logs
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setCurrentPage_(currentPage_ - 1)}
                    disabled={currentPage_ === 1}
                    className="px-4 py-2 bg-slate-700/40 hover:bg-slate-600/60 disabled:bg-slate-800/40 disabled:opacity-50 disabled:cursor-not-allowed text-slate-300 hover:text-slate-100 rounded-lg text-sm font-medium transition-all duration-200 border border-slate-600/30 hover:border-slate-500/50 disabled:border-slate-700/30"
                  >
                    Previous
                  </button>

                  <div className="flex items-center gap-1">
                    {Array.from({ length: Math.min(5, totalPages) })
                      .map((_, i) => {
                        let page = i + 1;
                        if (totalPages > 5 && currentPage_ > 3) {
                          page = currentPage_ - 2 + i;
                        }
                        if (page > totalPages) return null;
                        return (
                          <button
                            key={page}
                            onClick={() => setCurrentPage_(page)}
                            className={`px-3 py-2 rounded-lg text-sm font-medium transition-all duration-200 ${
                              page === currentPage_
                                ? "bg-gradient-to-r from-cyan-500 to-cyan-600 text-slate-900 shadow-lg shadow-cyan-500/30 hover:shadow-cyan-500/50"
                                : "bg-slate-700/40 hover:bg-slate-600/60 text-slate-300 hover:text-slate-100 border border-slate-600/30 hover:border-slate-500/50"
                            }`}
                          >
                            {page}
                          </button>
                        );
                      })
                      .filter(Boolean)}
                  </div>

                  <button
                    onClick={() => setCurrentPage_(currentPage_ + 1)}
                    disabled={currentPage_ === totalPages}
                    className="px-4 py-2 bg-slate-700/40 hover:bg-slate-600/60 disabled:bg-slate-800/40 disabled:opacity-50 disabled:cursor-not-allowed text-slate-300 hover:text-slate-100 rounded-lg text-sm font-medium transition-all duration-200 border border-slate-600/30 hover:border-slate-500/50 disabled:border-slate-700/30"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Log Details Modal */}
      {expandedLog && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-lg max-w-2xl w-full max-h-[80vh] overflow-y-auto">
            {/* Modal Header */}
            <div className="sticky top-0 flex items-center justify-between p-6 border-b border-slate-700 bg-slate-800/50 backdrop-blur">
              <h2 className="text-xl font-bold text-white">Log Details</h2>
              <button
                onClick={() => setExpandedLog(null)}
                className="p-1 hover:bg-slate-700 rounded transition-colors text-slate-400 hover:text-slate-200"
              >
                <X className="w-6 h-6" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 space-y-6">
              {/* Header Info */}
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">
                    Timestamp
                  </p>
                  <p className="text-white font-mono">
                    {new Date(expandedLog.timestamp).toLocaleString()}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">
                    Severity
                  </p>
                  <div>
                    <span
                      className={`px-2 py-1 rounded text-sm font-semibold ${getSeverityColor(
                        expandedLog.severity
                      )}`}
                    >
                      {expandedLog.severity}
                    </span>
                  </div>
                </div>
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">
                    Device
                  </p>
                  <p className="text-white font-mono">{expandedLog.device_id}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-500 uppercase tracking-wider mb-1">
                    Source
                  </p>
                  <p className="text-white font-mono">{expandedLog.source}</p>
                </div>
              </div>

              <div className="border-t border-slate-700 pt-6">
                <p className="text-xs text-slate-500 uppercase tracking-wider mb-2">
                  Message
                </p>
                <p className="text-slate-300 break-words">
                  {expandedLog.message}
                </p>
              </div>

              {/* Additional Details */}
              {(expandedLog.hostname ||
                expandedLog.user ||
                expandedLog.event_id ||
                expandedLog.logfile) && (
                <div className="border-t border-slate-700 pt-6 space-y-3">
                  <p className="text-xs text-slate-500 uppercase tracking-wider">
                    Additional Info
                  </p>
                  {expandedLog.hostname && (
                    <div className="flex justify-between">
                      <span className="text-slate-400">Hostname:</span>
                      <span className="text-white font-mono">
                        {expandedLog.hostname}
                      </span>
                    </div>
                  )}
                  {expandedLog.user && (
                    <div className="flex justify-between">
                      <span className="text-slate-400">User:</span>
                      <span className="text-white font-mono">
                        {expandedLog.user}
                      </span>
                    </div>
                  )}
                  {expandedLog.event_id && (
                    <div className="flex justify-between">
                      <span className="text-slate-400">Event ID:</span>
                      <span className="text-white font-mono">
                        {expandedLog.event_id}
                      </span>
                    </div>
                  )}
                  {expandedLog.logfile && (
                    <div className="flex justify-between">
                      <span className="text-slate-400">Log File:</span>
                      <span className="text-white font-mono">
                        {expandedLog.logfile}
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="border-t border-slate-700 p-6 bg-slate-800/30 flex justify-end">
              <button
                onClick={() => setExpandedLog(null)}
                className="px-4 py-2 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-400 rounded border border-cyan-500/30 font-medium transition-all"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </Layout>
  );
};
