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
      <div className="space-y-12">
        {/* Page Header */}
        <div>
          <h1 className="text-5xl font-light tracking-tighter text-matte-white lowercase">Entities</h1>
          <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted mt-4 font-mono">
            Indexing {devices.length.toLocaleString()} Active Nodes
          </p>
        </div>

        {/* Stats Row */}
        <div className="grid grid-cols-4 gap-px bg-matte-silver-muted/5 border border-matte-silver-muted/5">
          <div className="bg-matte-black p-6">
            <p className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted mb-3 font-semibold">
              Registry Total
            </p>
            <p className="text-3xl font-light text-matte-white tracking-tighter">
              {devices.length.toLocaleString()}
            </p>
          </div>
          <div className="bg-matte-black p-6">
            <p className="text-[9px] uppercase tracking-[0.3em] text-emerald-500/70 mb-3 font-semibold flex items-center gap-2">
              <Wifi className="w-3 h-3" /> Link Active
            </p>
            <p className="text-3xl font-light text-emerald-500 tracking-tighter">
              {onlineCount.toLocaleString()}
            </p>
          </div>
          <div className="bg-matte-black p-6">
            <p className="text-[9px] uppercase tracking-[0.3em] text-red-500/70 mb-3 font-semibold flex items-center gap-2">
              <Wifi className="w-3 h-3" /> Link Dead
            </p>
            <p className="text-3xl font-light text-red-500 tracking-tighter">
              {offlineCount.toLocaleString()}
            </p>
          </div>
          <div className="bg-matte-black p-6">
            <p className="text-[9px] uppercase tracking-[0.3em] text-orange-500/70 mb-3 font-semibold flex items-center gap-2">
              <AlertTriangle className="w-3 h-3" /> Compromised
            </p>
            <p className="text-3xl font-light text-orange-500 tracking-tighter">
              {(criticalCount + highRiskCount).toLocaleString()}
            </p>
          </div>
        </div>

        {/* Search & Quick Filters */}
        <div className="space-y-6">
          {/* Search Bar */}
          <div className="relative group">
            <Search className="absolute left-6 top-1/2 transform -translate-y-1/2 w-4 h-4 text-matte-silver-muted group-focus-within:text-matte-silver transition-colors" />
            <input
              type="text"
              placeholder="Query identifier, address, or architecture..."
              value={searchText}
              onChange={(e) => {
                setSearchText(e.target.value);
                setCurrentPage_(1);
              }}
              className="w-full pl-14 pr-6 py-5 bg-matte-black border border-matte-silver-muted/10 text-matte-white placeholder-matte-silver-muted/40 focus:outline-none focus:border-matte-silver/30 transition-all text-sm font-light tracking-wide uppercase"
            />
          </div>

          <div className="flex flex-col md:flex-row justify-between gap-6">
            <div className="flex flex-wrap items-center gap-6">
              {/* Status Filter */}
              <div className="flex items-center gap-3">
                <span className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">
                  State:
                </span>
                <div className="flex gap-px bg-matte-silver-muted/10 border border-matte-silver-muted/10">
                  {["online", "offline"].map((status) => (
                    <button
                      key={status}
                      onClick={() => toggleStatus(status)}
                      className={`px-4 py-2 text-[10px] uppercase tracking-widest transition-all ${
                        selectedStatuses.includes(status)
                          ? status === "online"
                            ? "bg-emerald-500/10 text-emerald-500"
                            : "bg-red-500/10 text-red-500"
                          : "bg-matte-black text-matte-silver-muted hover:text-matte-silver"
                      }`}
                    >
                      {status}
                    </button>
                  ))}
                </div>
              </div>

              {/* Risk Level Filter */}
              <div className="flex items-center gap-3">
                <span className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">
                  Vector:
                </span>
                <div className="flex gap-px bg-matte-silver-muted/10 border border-matte-silver-muted/10">
                  {["low", "medium", "high", "critical"].map((level) => {
                    const colors = {
                      low: "text-emerald-500 bg-emerald-500/5",
                      medium: "text-amber-500 bg-amber-500/5",
                      high: "text-orange-500 bg-orange-500/5",
                      critical: "text-red-500 bg-red-500/5",
                    };

                    return (
                      <button
                        key={level}
                        onClick={() => toggleRiskLevel(level)}
                        className={`px-4 py-2 text-[10px] uppercase tracking-widest transition-all ${
                          selectedRiskLevels.includes(level)
                            ? colors[level as keyof typeof colors]
                            : "bg-matte-black text-matte-silver-muted hover:text-matte-silver"
                        }`}
                      >
                        {level}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Clear Filters */}
            {(searchText ||
              selectedStatuses.length < 2 ||
              selectedRiskLevels.length < 4) && (
              <button
                onClick={clearFilters}
                className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted hover:text-matte-white transition-all underline underline-offset-8 decoration-matte-silver-muted/20"
              >
                Reset Parameters
              </button>
            )}
          </div>
        </div>

        {/* Results Summary */}
        <div className="text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-mono bg-matte-silver-muted/5 py-2 px-4 inline-block">
          MATCH_COUNT: {sortedDevices.length} / PAGE_SIZE: {paginatedDevices.length}
        </div>

        {/* Devices Table */}
        <div className="border border-matte-silver-muted/10">
          <DeviceTable
            devices={paginatedDevices}
            isLoading={loading}
            onRowClick={setSelectedDevice}
            sortBy={sortBy}
            sortOrder={sortOrder}
            onSort={handleSort}
          />
        </div>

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