import React, { useState, useMemo, useEffect } from "react";
import { Search, AlertTriangle, Wifi } from "lucide-react";
import { Layout } from "../components/Layout";
import { TopbarFilters } from "../components/Topbar";
import { DeviceTable } from "../components/DeviceTable";
import { DeviceDetailsModal } from "../components/DeviceDetailsModal";
import { Device } from "../types/index";
import api from "../api/client";

interface DevicesPageProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

export const DevicesPage: React.FC<DevicesPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const [devices, setDevices] = useState<Device[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchText, setSearchText] = useState("");
  const [selectedStatuses, setSelectedStatuses] = useState<string[]>([
    "online",
    "offline",
  ]);
  const [selectedRiskLevels, setSelectedRiskLevels] = useState<string[]>([
    "low",
    "medium",
    "high",
    "critical",
  ]);
  const [selectedDevice, setSelectedDevice] = useState<Device | null>(null);
  const [sortBy, setSortBy] = useState<"device_id" | "risk_score" | "status">(
    "device_id"
  );
  const [sortOrder, setSortOrder] = useState<"asc" | "desc">("asc");
  const [currentPage_, setCurrentPage_] = useState(1);
  const [pageSize] = useState(50);

  // Fetch devices on mount and set up polling
  useEffect(() => {
    const fetchDevices = async () => {
      try {
        setLoading(true);
        const response = await api.getDevices();

        if (response && response.data) {
          if (Array.isArray(response.data)) {
            setDevices(response.data);
          } else if (typeof response.data === "object") {
            const dataArray = Object.values(response.data) as Device[];
            setDevices(dataArray);
          }
        }
      } catch (error) {
        console.error("Error fetching devices:", error);
      } finally {
        setLoading(false);
      }
    };

    fetchDevices();

    // Poll every 5 seconds for real-time updates
    const pollInterval = setInterval(fetchDevices, 5000);

    return () => clearInterval(pollInterval);
  }, []);

  // Get risk level category
  const getRiskLevel = (score: number): string => {
    if (score >= 70) return "critical";
    if (score >= 50) return "high";
    if (score >= 30) return "medium";
    return "low";
  };

  // Filter devices
  const filteredDevices = useMemo(() => {
    return devices.filter((device) => {
      // Status filter
      if (!selectedStatuses.includes(device.status)) return false;

      // Risk level filter
      const riskLevel = getRiskLevel(device.risk_score);
      if (!selectedRiskLevels.includes(riskLevel)) return false;

      // Search filter
      if (searchText) {
        const searchLower = searchText.toLowerCase();
        return (
          device.device_id.toLowerCase().includes(searchLower) ||
          device.ip.toLowerCase().includes(searchLower) ||
          device.os.toLowerCase().includes(searchLower)
        );
      }

      return true;
    });
  }, [devices, selectedStatuses, selectedRiskLevels, searchText]);

  // Sort devices
  const sortedDevices = useMemo(() => {
    const sorted = [...filteredDevices];
    sorted.sort((a, b) => {
      let compareValue = 0;

      if (sortBy === "device_id") {
        compareValue = a.device_id.localeCompare(b.device_id);
      } else if (sortBy === "risk_score") {
        compareValue = a.risk_score - b.risk_score;
      } else if (sortBy === "status") {
        compareValue = a.status.localeCompare(b.status);
      }

      return sortOrder === "asc" ? compareValue : -compareValue;
    });

    return sorted;
  }, [filteredDevices, sortBy, sortOrder]);

  // Paginate
  const paginatedDevices = useMemo(() => {
    const start = (currentPage_ - 1) * pageSize;
    const end = start + pageSize;
    return sortedDevices.slice(start, end);
  }, [sortedDevices, currentPage_, pageSize]);

  const totalPages = Math.ceil(sortedDevices.length / pageSize);

  // Calculate stats
  const onlineCount = useMemo(
    () => devices.filter((d) => d.status === "online").length,
    [devices]
  );
  const offlineCount = useMemo(
    () => devices.filter((d) => d.status === "offline").length,
    [devices]
  );
  const criticalCount = useMemo(
    () => devices.filter((d) => d.risk_score >= 70).length,
    [devices]
  );
  const highRiskCount = useMemo(
    () =>
      devices.filter((d) => d.risk_score >= 50 && d.risk_score < 70).length,
    [devices]
  );

  const handleSort = (key: "device_id" | "risk_score" | "status") => {
    if (sortBy === key) {
      setSortOrder(sortOrder === "asc" ? "desc" : "asc");
    } else {
      setSortBy(key);
      setSortOrder("asc");
    }
  };

  const toggleStatus = (status: string) => {
    setSelectedStatuses((prev) =>
      prev.includes(status)
        ? prev.filter((s) => s !== status)
        : [...prev, status]
    );
    setCurrentPage_(1);
  };

  const toggleRiskLevel = (level: string) => {
    setSelectedRiskLevels((prev) =>
      prev.includes(level)
        ? prev.filter((l) => l !== level)
        : [...prev, level]
    );
    setCurrentPage_(1);
  };

  const clearFilters = () => {
    setSelectedStatuses(["online", "offline"]);
    setSelectedRiskLevels(["low", "medium", "high", "critical"]);
    setSearchText("");
    setCurrentPage_(1);
  };

  const handleFilterChange = (filters: TopbarFilters) => {
    console.log("Filters:", filters);
  };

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
          <h1 className="text-4xl font-bold text-white mb-2">Devices</h1>
          <p className="text-slate-400">
            Monitor all {devices.length.toLocaleString()} connected endpoints
          </p>
        </div>

        {/* Stats Row */}
        <div className="grid grid-cols-4 gap-4">
          <div className="bg-black-800/40 border border-gray-800 rounded-lg p-4">
            <p className="text-xs uppercase tracking-wider text-cyan-400/70 mb-2">
              Total Devices
            </p>
            <p className="text-2xl font-bold text-white">
              {devices.length.toLocaleString()}
            </p>
          </div>
          <div className="bg-black-800/40 border border-gray-800 rounded-lg p-4">
            <p className="text-xs uppercase tracking-wider text-green-400/70 mb-2 flex items-center gap-2">
              <Wifi className="w-3 h-3" /> Online
            </p>
            <p className="text-2xl font-bold text-green-400">
              {onlineCount.toLocaleString()}
            </p>
          </div>
          <div className="bg-black-800/40 border border-gray-800 rounded-lg p-4">
            <p className="text-xs uppercase tracking-wider text-red-400/70 mb-2 flex items-center gap-2">
              <Wifi className="w-3 h-3" /> Offline
            </p>
            <p className="text-2xl font-bold text-red-400">
              {offlineCount.toLocaleString()}
            </p>
          </div>
          <div className="bg-black-800/40 border border-gray-800 rounded-lg p-4">
            <p className="text-xs uppercase tracking-wider text-orange-400/70 mb-2 flex items-center gap-2">
              <AlertTriangle className="w-3 h-3" /> At Risk
            </p>
            <p className="text-2xl font-bold text-orange-400">
              {(criticalCount + highRiskCount).toLocaleString()}
            </p>
          </div>
        </div>

        {/* Search & Quick Filters */}
        <div className="space-y-4">
          {/* Search Bar */}
          <div className="relative">
            <Search className="absolute left-4 top-1/2 transform -translate-y-1/2 w-5 h-5 text-slate-400" />
            <input
              type="text"
              placeholder="Search by device name, IP address, or OS..."
              value={searchText}
              onChange={(e) => {
                setSearchText(e.target.value);
                setCurrentPage_(1);
              }}
              className="w-full pl-12 pr-4 py-3 bg-slate-800/50 border border-slate-700 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50"
            />
          </div>

          {/* Status Filter */}
          <div className="flex flex-wrap gap-2">
            <span className="text-sm text-slate-400 self-center">
              Status:
            </span>
            {["online", "offline"].map((status) => (
              <button
                key={status}
                onClick={() => toggleStatus(status)}
                className={`px-3 py-1.5 rounded text-sm font-medium transition-all ${
                  selectedStatuses.includes(status)
                    ? status === "online"
                      ? "bg-green-500/30 text-green-400 border border-green-500/50"
                      : "bg-red-500/30 text-red-400 border border-red-500/50"
                    : "bg-slate-800/30 text-slate-400 border border-slate-700 hover:border-slate-600"
                }`}
              >
                {status.toUpperCase()}
              </button>
            ))}
          </div>

          {/* Risk Level Filter */}
          <div className="flex flex-wrap gap-2">
            <span className="text-sm text-slate-400 self-center">
              Risk Level:
            </span>
            {["low", "medium", "high", "critical"].map((level) => {
              const colors = {
                low: "bg-green-500/30 text-green-400 border-green-500/50",
                medium:
                  "bg-yellow-500/30 text-yellow-400 border-yellow-500/50",
                high: "bg-orange-500/30 text-orange-400 border-orange-500/50",
                critical: "bg-red-500/30 text-red-400 border-red-500/50",
              };

              return (
                <button
                  key={level}
                  onClick={() => toggleRiskLevel(level)}
                  className={`px-3 py-1.5 rounded text-sm font-medium transition-all border ${
                    selectedRiskLevels.includes(level)
                      ? colors[level as keyof typeof colors]
                      : "bg-slate-800/30 text-slate-400 border-slate-700 hover:border-slate-600"
                  }`}
                >
                  {level.toUpperCase()}
                </button>
              );
            })}
          </div>

          {/* Clear Filters */}
          {(searchText ||
            selectedStatuses.length < 2 ||
            selectedRiskLevels.length < 4) && (
            <button
              onClick={clearFilters}
              className="text-sm text-cyan-400 hover:text-cyan-300 transition-colors"
            >
              Clear all filters
            </button>
          )}
        </div>

        {/* Results Summary */}
        <div className="text-sm text-slate-400">
          Showing {paginatedDevices.length} of {sortedDevices.length} device
          {sortedDevices.length !== 1 ? "s" : ""}
          {filteredDevices.length !== devices.length &&
            ` (filtered from ${devices.length} total)`}
        </div>

        {/* Devices Table */}
        <DeviceTable
          devices={paginatedDevices}
          isLoading={loading}
          onRowClick={setSelectedDevice}
          sortBy={sortBy}
          sortOrder={sortOrder}
          onSort={handleSort}
        />

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="flex items-center justify-center gap-2">
            <button
              onClick={() =>
                setCurrentPage_(Math.max(1, currentPage_ - 1))
              }
              disabled={currentPage_ === 1}
              className="px-3 py-1.5 rounded border border-gray-800 text-slate-400 hover:text-white hover:border-gray-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              Previous
            </button>
            {Array.from({ length: totalPages }, (_, i) => i + 1).map(
              (page) => (
                <button
                  key={page}
                  onClick={() => setCurrentPage_(page)}
                  className={`px-3 py-1.5 rounded border transition-colors ${
                    currentPage_ === page
                      ? "border-cyan-500/50 bg-cyan-500/20 text-cyan-400"
                      : "border-gray-800 text-slate-400 hover:text-white hover:border-gray-700"
                  }`}
                >
                  {page}
                </button>
              )
            )}
            <button
              onClick={() =>
                setCurrentPage_(Math.min(totalPages, currentPage_ + 1))
              }
              disabled={currentPage_ === totalPages}
              className="px-3 py-1.5 rounded border border-gray-800 text-slate-400 hover:text-white hover:border-gray-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
            >
              Next
            </button>
          </div>
        )}

        {/* Device Details Modal */}
        <DeviceDetailsModal
          device={selectedDevice}
          isOpen={!!selectedDevice}
          onClose={() => setSelectedDevice(null)}
        />
      </div>
    </Layout>
  );
};
