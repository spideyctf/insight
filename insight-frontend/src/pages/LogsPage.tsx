import React, { useState, useMemo } from "react";
import { Search, Filter, ChevronDown, X, Eye, Zap } from "lucide-react";
import { Layout } from "../components/Layout";
import { TopbarFilters } from "../components/Topbar";
import { useLogStream } from "../hooks/useLogStream";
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
      return "bg-red-500/10 text-red-500 border border-red-500/20";
    case "HIGH":
      return "bg-orange-500/10 text-orange-500 border border-orange-500/20";
    case "MEDIUM":
      return "bg-amber-500/10 text-amber-500 border border-amber-500/20";
    default:
      return "bg-emerald-500/10 text-emerald-500 border border-emerald-500/20";
  }
};

export const LogsPage: React.FC<LogsPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const [logs, setLogs] = useState<Log[]>([]);
  const [pollFallback, setPollFallback] = useState(false);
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

  // Try to use SSE streaming
  const streamState = useLogStream({ enabled: !pollFallback });

  React.useEffect(() => {
    if (!pollFallback && streamState.isConnected) {
      setLogs(streamState.logs);
      setTotalLogsCount(streamState.totalReceived);
      if (isInitialLoad && streamState.logs.length > 0) {
        setIsInitialLoad(false);
        setLoading(false);
      }
    } else if (pollFallback) {
      const fetchLogs = async () => {
        try {
          if (isInitialLoad) setLoading(true);
          const response = await api.getLogs(1, 10000);
          if (response && response.data) {
            let logsData: Log[] = Array.isArray(response.data) ? response.data : [];
            setLogs(logsData);
            setTotalLogsCount(logsData.length);
            if (isInitialLoad) { setIsInitialLoad(false); setLoading(false); }
          }
        } catch (error) {
          console.error("Error fetching logs:", error);
          setLoading(false);
          setIsInitialLoad(false);
        }
      };
      fetchLogs();
      const pollInterval = setInterval(fetchLogs, 3000);
      return () => clearInterval(pollInterval);
    }
  }, [pollFallback, streamState.logs, streamState.isConnected, isInitialLoad]);

  React.useEffect(() => {
    if (streamState.error && !pollFallback) {
      setPollFallback(true);
    }
  }, [streamState.error, pollFallback]);

  const uniqueDevices = useMemo(() => [...new Set(logs.map((log) => log.device_id))].sort(), [logs]);

  const filteredLogs = useMemo(() => {
    return logs.filter((log) => {
      if (!selectedSeverities.includes(log.severity)) return false;
      if (selectedDevices.length > 0 && !selectedDevices.includes(log.device_id)) return false;
      if (searchText) {
        const s = searchText.toLowerCase();
        return log.message.toLowerCase().includes(s) || log.device_id.toLowerCase().includes(s);
      }
      return true;
    });
  }, [logs, selectedSeverities, selectedDevices, searchText]);

  const sortedLogs = useMemo(() => {
    const sorted = [...filteredLogs];
    sorted.sort((a, b) => {
      if (sortBy === "timestamp") {
        return sortOrder === "desc" 
          ? new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
          : new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
      }
      const sevA = SEVERITY_ORDER[a.severity] || 99;
      const sevB = SEVERITY_ORDER[b.severity] || 99;
      return sortOrder === "asc" ? sevA - sevB : sevB - sevA;
    });
    return sorted;
  }, [filteredLogs, sortBy, sortOrder]);

  const paginatedLogs = useMemo(() => {
    const start = (currentPage_ - 1) * pageSize;
    return sortedLogs.slice(start, start + pageSize);
  }, [sortedLogs, currentPage_, pageSize]);

  const totalPages = Math.ceil(sortedLogs.length / pageSize);

  return (
    <Layout currentPage={currentPage} onPageChange={onPageChange} notificationCount={logs.filter(l => l.severity === "CRITICAL").length}>
      <div className="space-y-12">
        {/* Header */}
        <div className="flex items-end justify-between">
          <div>
            <h1 className="text-5xl font-light tracking-tighter text-matte-white lowercase">Telemetry</h1>
            <div className="flex items-center gap-6 mt-4">
              <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted font-mono">
                {totalLogsCount.toLocaleString()} TOTAL_EVENTS
              </p>
              <div className={`flex items-center gap-2 px-3 py-1 text-[9px] uppercase tracking-widest font-bold border ${streamState.isConnected ? 'border-emerald-500/30 text-emerald-500 bg-emerald-500/5' : 'border-matte-silver-muted/30 text-matte-silver-muted'}`}>
                <div className={`w-1 h-1 rounded-full ${streamState.isConnected ? 'bg-emerald-500 animate-pulse' : 'bg-matte-silver-muted'}`} />
                {streamState.isConnected ? "LIVE_FEED" : "OFFLINE"}
              </div>
            </div>
          </div>
        </div>

        {/* Filters */}
        <div className="space-y-6">
          <div className="relative group">
            <Search className="absolute left-6 top-1/2 transform -translate-y-1/2 w-4 h-4 text-matte-silver-muted group-focus-within:text-matte-silver transition-colors" />
            <input
              type="text"
              placeholder="Filter by message content or origin..."
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              className="w-full pl-14 pr-6 py-5 bg-matte-black border border-matte-silver-muted/10 text-matte-white placeholder-matte-silver-muted/40 focus:outline-none focus:border-matte-silver/30 transition-all text-sm font-light tracking-wide uppercase"
            />
          </div>

          <div className="flex flex-wrap gap-12">
            <div className="flex items-center gap-4">
              <span className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Severity:</span>
              <div className="flex gap-px bg-matte-silver-muted/10 border border-matte-silver-muted/10">
                {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                  <button
                    key={s}
                    onClick={() => toggleSeverity(s)}
                    className={`px-4 py-2 text-[10px] uppercase tracking-widest transition-all ${
                      selectedSeverities.includes(s)
                        ? getSeverityColor(s)
                        : "bg-matte-black text-matte-silver-muted hover:text-matte-silver"
                    }`}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
            {uniqueDevices.length > 0 && (
              <div className="flex items-center gap-4">
                <span className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Source:</span>
                <div className="flex gap-4">
                  {uniqueDevices.slice(0, 4).map((d) => (
                    <button
                      key={d}
                      onClick={() => toggleDevice(d)}
                      className={`text-[10px] uppercase tracking-widest transition-all ${
                        selectedDevices.includes(d) ? "text-matte-white underline underline-offset-8" : "text-matte-silver-muted hover:text-matte-silver"
                      }`}
                    >
                      {d}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Table */}
        <div className="border border-matte-silver-muted/10 overflow-hidden">
          <table className="w-full border-collapse">
            <thead>
              <tr className="bg-matte-silver-muted/5 border-b border-matte-silver-muted/10">
                <th className="px-6 py-4 text-left text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Timestamp</th>
                <th className="px-6 py-4 text-left text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Identifier</th>
                <th className="px-6 py-4 text-left text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Vector</th>
                <th className="px-6 py-4 text-left text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Message Payload</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-matte-silver-muted/5 font-mono text-[11px]">
              {paginatedLogs.map((log, i) => (
                <tr key={i} className="hover:bg-matte-silver/5 transition-colors group">
                  <td className="px-6 py-4 text-matte-silver-muted whitespace-nowrap">{new Date(log.timestamp).toLocaleTimeString()}</td>
                  <td className="px-6 py-4 text-matte-white lowercase tracking-tighter">{log.device_id}</td>
                  <td className="px-6 py-4">
                    <span className={`px-2 py-0.5 border text-[9px] font-bold ${getSeverityColor(log.severity)}`}>
                      {log.severity}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-matte-silver font-light tracking-wide leading-relaxed truncate max-w-xl">
                    {log.message}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && (
            <div className="flex items-center justify-center p-24 border-t border-matte-silver-muted/5">
              <div className="w-10 h-[1px] bg-matte-silver/20 animate-pulse" />
            </div>
          )}
        </div>
      </div>
    </Layout>
  );

  function toggleSeverity(s: string) {
    setSelectedSeverities(p => p.includes(s) ? p.filter(x => x !== s) : [...p, s]);
    setCurrentPage_(1);
  }
  function toggleDevice(d: string) {
    setSelectedDevices(p => p.includes(d) ? p.filter(x => x !== d) : [...p, d]);
    setCurrentPage_(1);
  }
};