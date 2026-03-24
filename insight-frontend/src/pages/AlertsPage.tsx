import React, { useState, useEffect, useMemo } from "react";
import { AlertTriangle, Search } from "lucide-react";
import { Layout } from "../components/Layout";
import { TopbarFilters } from "../components/Topbar";
import api from "../api/client";

interface Alert {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  timestamp: string;
  message: string;
  device_id: string;
  user?: string;
  affected_items?: string[];
}

interface AlertsPageProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

const getSeverityStyle = (severity: string) => {
  switch (severity) {
    case "CRITICAL":
      return "bg-gradient-to-r from-red-500/15 to-red-600/5 text-red-400 border-l-4 border-red-500 shadow-lg shadow-red-500/20 hover:shadow-red-500/40";
    case "HIGH":
      return "bg-gradient-to-r from-orange-500/15 to-orange-600/5 text-orange-400 border-l-4 border-orange-500 shadow-lg shadow-orange-500/20 hover:shadow-orange-500/40";
    case "MEDIUM":
      return "bg-gradient-to-r from-yellow-500/15 to-yellow-600/5 text-yellow-400 border-l-4 border-yellow-500 shadow-lg shadow-yellow-500/20 hover:shadow-yellow-500/40";
    default:
      return "bg-gradient-to-r from-green-500/15 to-green-600/5 text-green-400 border-l-4 border-green-500 shadow-lg shadow-green-500/20 hover:shadow-green-500/40";
  }
};

const getSeverityBadge = (severity: string) => {
  switch (severity) {
    case "CRITICAL":
      return "bg-red-500/40 text-red-300 shadow-lg shadow-red-500/20";
    case "HIGH":
      return "bg-orange-500/40 text-orange-300 shadow-lg shadow-orange-500/20";
    case "MEDIUM":
      return "bg-yellow-500/40 text-yellow-300 shadow-lg shadow-yellow-500/20";
    default:
      return "bg-green-500/40 text-green-300 shadow-lg shadow-green-500/20";
  }
};

export const AlertsPage: React.FC<AlertsPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedSeverities, setSelectedSeverities] = useState<string[]>([
    "CRITICAL",
    "HIGH",
  ]);
  const [searchText, setSearchText] = useState("");

  // Fetch logs and create alerts from high-severity entries
  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        setLoading(true);
        const response = await api.getLogs(1, 5000);
        let logData: any[] = [];

        if (Array.isArray(response.data)) {
          logData = response.data;
        } else if (response.data?.logs) {
          logData = response.data.logs;
        }

        // Convert high-severity logs to alerts
        const generatedAlerts = logData
          .filter((log) => ["CRITICAL", "HIGH"].includes(log.severity))
          .map((log) => ({
            severity: log.severity,
            timestamp: log.timestamp,
            message: log.message,
            device_id: log.device_id,
            user: log.user,
            affected_items: [log.device_id, log.hostname || log.device_id],
          }))
          .slice(0, 100) // Limit to 100 most recent
          .sort(
            (a, b) =>
              new Date(b.timestamp).getTime() -
              new Date(a.timestamp).getTime()
          );

        setAlerts(generatedAlerts);
      } catch (error) {
        console.error("Error fetching alerts:", error);
      } finally {
        setLoading(false);
      }
    };

    fetchAlerts();
    
    // Poll for new alerts every 3 seconds for real-time feel
    const pollInterval = setInterval(fetchAlerts, 3000);
    
    return () => clearInterval(pollInterval);
  }, []);

  // Filter alerts
  const filteredAlerts = useMemo(() => {
    return alerts.filter((alert) => {
      if (!selectedSeverities.includes(alert.severity)) return false;

      if (searchText) {
        const searchLower = searchText.toLowerCase();
        return (
          alert.message.toLowerCase().includes(searchLower) ||
          alert.device_id.toLowerCase().includes(searchLower) ||
          (alert.user && alert.user.toLowerCase().includes(searchLower))
        );
      }

      return true;
    });
  }, [alerts, selectedSeverities, searchText]);

  const handleFilterChange = (filters: TopbarFilters) => {
    console.log("Filters:", filters);
  };

  const toggleSeverity = (severity: string) => {
    setSelectedSeverities((prev) =>
      prev.includes(severity)
        ? prev.filter((s) => s !== severity)
        : [...prev, severity]
    );
  };

  const criticalCount = alerts.filter(
    (a) => a.severity === "CRITICAL"
  ).length;
  const highCount = alerts.filter((a) => a.severity === "HIGH").length;

  return (
    <Layout
      currentPage={currentPage}
      onPageChange={onPageChange}
      onFilterChange={handleFilterChange}
      notificationCount={criticalCount}
    >
      <div className="space-y-6">
        {/* Page Header */}
        <div>
          <h1 className="text-4xl font-bold text-white mb-2">Security Alerts</h1>
          <p className="text-slate-400">
            {criticalCount} Critical • {highCount} High
          </p>
        </div>

        {/* Critical Count Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="relative overflow-hidden bg-gradient-to-br from-red-500/20 to-red-600/5 border border-red-500/40 rounded-xl p-6 shadow-lg shadow-red-500/20 group hover:shadow-red-500/40 transition-all duration-300">
            <div className="absolute inset-0 bg-gradient-to-br from-red-500/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity duration-300" />
            <div className="relative z-10 flex items-start justify-between">
              <div>
                <p className="text-red-400/70 text-xs font-semibold mb-2 uppercase tracking-wider">
                  CRITICAL ALERTS
                </p>
                <p className="text-4xl font-bold text-red-400">
                  {criticalCount}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-red-500/20 group-hover:bg-red-500/30 transition-colors">
                <AlertTriangle className="w-6 h-6 text-red-500" />
              </div>
            </div>
          </div>

          <div className="relative overflow-hidden bg-gradient-to-br from-orange-500/20 to-orange-600/5 border border-orange-500/40 rounded-xl p-6 shadow-lg shadow-orange-500/20 group hover:shadow-orange-500/40 transition-all duration-300">
            <div className="absolute inset-0 bg-gradient-to-br from-orange-500/10 to-transparent opacity-0 group-hover:opacity-100 transition-opacity duration-300" />
            <div className="relative z-10 flex items-start justify-between">
              <div>
                <p className="text-orange-400/70 text-xs font-semibold mb-2 uppercase tracking-wider">
                  HIGH ALERTS
                </p>
                <p className="text-4xl font-bold text-orange-400">
                  {highCount}
                </p>
              </div>
              <div className="p-3 rounded-lg bg-orange-500/20 group-hover:bg-orange-500/30 transition-colors">
                <AlertTriangle className="w-6 h-6 text-orange-500" />
              </div>
            </div>
          </div>
        </div>

        {/* Filters */}
        <div className="space-y-4">
          <div className="relative">
            <Search className="absolute left-4 top-1/2 transform -translate-y-1/2 w-5 h-5 text-slate-400" />
            <input
              type="text"
              placeholder="Search alerts..."
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              className="w-full pl-12 pr-4 py-3 bg-slate-800/40 border border-slate-700/50 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/30 transition-all duration-300"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <span className="text-sm text-slate-400 self-center">Severity:</span>
            {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((severity) => (
              <button
                key={severity}
                onClick={() => toggleSeverity(severity)}
                className={`px-4 py-2 rounded-lg text-sm font-medium transition-all duration-200 ${
                  selectedSeverities.includes(severity)
                    ? `${getSeverityBadge(severity)} shadow-lg hover:shadow-xl scale-105`
                    : "bg-slate-800/40 text-slate-400 border border-slate-700/50 hover:border-slate-600/50 hover:text-slate-300"
                }`}
              >
                {severity}
              </button>
            ))}
          </div>
        </div>

        {/* Alerts List */}
        <div className="space-y-3">
          {loading ? (
            <div className="flex items-center justify-center h-64">
              <div className="flex flex-col items-center gap-4">
                <div className="animate-spin">
                  <div className="w-8 h-8 border-2 border-slate-600 border-t-cyan-500 rounded-full" />
                </div>
                <div className="text-slate-400">Loading alerts...</div>
              </div>
            </div>
          ) : filteredAlerts.length === 0 ? (
            <div className="flex items-center justify-center h-64 text-slate-400">
              No alerts found
            </div>
          ) : (
            filteredAlerts.map((alert, idx) => (
              <div
                key={`${alert.timestamp}-${idx}`}
                className={`p-5 rounded-xl transition-all duration-300 transform hover:scale-102 animate-fadeIn group ${getSeverityStyle(
                  alert.severity
                )}`}
                style={{
                  animationDelay: `${idx * 50}ms`,
                }}
              >
                <div className="flex items-start justify-between gap-4">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-3 mb-3">
                      <span
                        className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all duration-200 ${getSeverityBadge(
                          alert.severity
                        )}`}
                      >
                        {alert.severity}
                      </span>
                      <span className="text-xs text-slate-400">
                        {new Date(alert.timestamp).toLocaleString()}
                      </span>
                    </div>
                    <p className="font-semibold text-sm mb-3 group-hover:text-white/90 transition-colors">
                      {alert.message}
                    </p>
                    <div className="flex flex-wrap gap-4 text-xs">
                      <span className="text-slate-300">
                        <span className="font-semibold">Device:</span>{" "}
                        {alert.device_id}
                      </span>
                      {alert.user && (
                        <span className="text-slate-300">
                          <span className="font-semibold">User:</span>{" "}
                          {alert.user}
                        </span>
                      )}
                    </div>
                  </div>
                  <button className="px-4 py-2 bg-slate-700/40 hover:bg-slate-600/60 rounded-lg text-xs font-semibold transition-all duration-200 text-slate-300 hover:text-slate-100 border border-slate-600/30 hover:border-slate-500/50 whitespace-nowrap shadow-md hover:shadow-lg hover:shadow-cyan-500/20">
                    Investigate
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </Layout>
  );
};
