import React, { useState, useCallback } from "react";
import { Search, Bell, User, Filter, Calendar, X } from "lucide-react";
import { SeverityLevel } from "../types/index";

export interface TopbarFilters {
  searchQuery: string;
  severity: SeverityLevel[];
  timeRange: "1h" | "6h" | "24h" | "7d" | "all";
}

interface TopbarProps {
  onFilterChange?: (filters: TopbarFilters) => void;
  notificationCount?: number;
}

export const Topbar: React.FC<TopbarProps> = ({ onFilterChange, notificationCount = 0 }) => {
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedSeverities, setSelectedSeverities] = useState<SeverityLevel[]>([]);
  const [timeRange, setTimeRange] = useState<"1h" | "6h" | "24h" | "7d" | "all">("24h");
  const [showFilters, setShowFilters] = useState(false);

  const severityOptions: { label: string; value: SeverityLevel; color: string }[] = [
    { label: "Critical", value: "CRITICAL", color: "text-red-500" },
    { label: "High", value: "HIGH", color: "text-orange-500" },
    { label: "Medium", value: "MEDIUM", color: "text-amber-500" },
    { label: "Low", value: "LOW", color: "text-emerald-500" },
  ];

  const toggleSeverity = (severity: SeverityLevel) => {
    const updated = selectedSeverities.includes(severity)
      ? selectedSeverities.filter((s) => s !== severity)
      : [...selectedSeverities, severity];
    setSelectedSeverities(updated);
    notifyFilterChange(searchQuery, updated, timeRange);
  };

  const notifyFilterChange = useCallback(
    (query: string, severities: SeverityLevel[], time: typeof timeRange) => {
      if (onFilterChange) {
        onFilterChange({
          searchQuery: query,
          severity: severities,
          timeRange: time,
        });
      }
    },
    [onFilterChange]
  );

  const handleSearchChange = (query: string) => {
    setSearchQuery(query);
    notifyFilterChange(query, selectedSeverities, timeRange);
  };

  const handleTimeRangeChange = (time: typeof timeRange) => {
    setTimeRange(time);
    notifyFilterChange(searchQuery, selectedSeverities, time);
  };

  const clearFilters = () => {
    setSearchQuery("");
    setSelectedSeverities([]);
    setTimeRange("24h");
    notifyFilterChange("", [], "24h");
  };

  const hasFilters = searchQuery || selectedSeverities.length > 0 || timeRange !== "24h";

  return (
    <div className="sticky top-0 z-30 bg-black-900/95 backdrop-blur border-b border-gray-800 h-16 flex items-center px-6">
      <div className="flex items-center justify-between gap-4 w-full">
        {/* Search Bar */}
        <div className="flex-1 max-w-2xl relative group">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-cyan-500/50 group-focus-within:text-cyan-400 transition-colors" />
          <input
            type="text"
            placeholder="Search logs, users, devices..."
            value={searchQuery}
            onChange={(e) => handleSearchChange(e.target.value)}
            className="w-full pl-10 pr-4 py-2.5 bg-black-800/50 border border-cyan-500/30 rounded-lg text-sm text-cyan-400 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:bg-black-800 transition-colors focus:shadow-lg focus:shadow-cyan-500/30"
          />
        </div>

        {/* Filters and Actions */}
        <div className="flex items-center gap-3">
          {/* Filter Button */}
          <div className="relative">
            <button
              onClick={() => setShowFilters(!showFilters)}
              className={`p-2.5 rounded-lg transition-all ${
                hasFilters
                  ? "bg-cyan-500/20 text-cyan-400 border border-cyan-500/30"
                  : "hover:bg-slate-800 text-slate-400"
              }`}
              title="Filters"
            >
              <Filter className="w-5 h-5" />
              {hasFilters && (
                <span className="absolute top-1 right-1 w-2 h-2 bg-cyan-400 rounded-full"></span>
              )}
            </button>

            {/* Filter Dropdown */}
            {showFilters && (
              <div className="absolute right-0 mt-2 w-80 bg-black-800 border border-cyan-500/30 rounded-lg shadow-xl shadow-cyan-500/20 z-50 p-4 space-y-4">
                {/* Severity Filter */}
                <div>
                  <h4 className="text-sm font-semibold text-cyan-400 mb-2">Severity</h4>
                  <div className="grid grid-cols-2 gap-2">
                    {severityOptions.map((option) => (
                      <label
                        key={option.value}
                        className="flex items-center gap-2 cursor-pointer hover:bg-black-700/50 px-2 py-1 rounded transition-colors"
                      >
                        <input
                          type="checkbox"
                          checked={selectedSeverities.includes(option.value)}
                          onChange={() => toggleSeverity(option.value)}
                          className="w-4 h-4 accent-cyan-400 cursor-pointer"
                        />
                        <span className={`text-sm ${option.color}`}>{option.label}</span>
                      </label>
                    ))}
                  </div>
                </div>

                {/* Time Range Filter */}
                <div>
                  <h4 className="text-sm font-semibold text-cyan-400 mb-2 flex items-center gap-2">
                    <Calendar className="w-4 h-4" />
                    Time Range
                  </h4>
                  <div className="grid grid-cols-3 gap-2">
                    {(["1h", "6h", "24h", "7d", "all"] as const).map((time) => (
                      <button
                        key={time}
                        onClick={() => handleTimeRangeChange(time)}
                        className={`px-3 py-1.5 text-xs font-medium rounded transition-all ${
                          timeRange === time
                            ? "bg-cyan-500/40 text-cyan-400 border border-cyan-500/70 shadow-lg shadow-cyan-500/20"
                            : "bg-black-700/50 text-slate-300 hover:bg-black-700"
                        }`}
                      >
                        {time.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Clear Filters */}
                {hasFilters && (
                  <button
                    onClick={clearFilters}
                    className="w-full text-xs font-medium text-slate-400 hover:text-slate-200 py-1 transition-colors"
                  >
                    Clear Filters
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Notifications */}
          <button className="relative p-2.5 hover:bg-black-800 rounded-lg text-cyan-400 hover:text-cyan-300 hover:shadow-lg hover:shadow-cyan-500/30 transition-all">
            <Bell className="w-5 h-5" />
            {notificationCount > 0 && (
              <span className="absolute top-1 right-1 w-5 h-5 bg-red-500 text-white text-xs font-bold rounded-full flex items-center justify-center">
                {notificationCount > 9 ? "9+" : notificationCount}
              </span>
            )}
          </button>

          {/* User Profile */}
          <button className="p-2.5 hover:bg-black-800 rounded-lg text-cyan-400 hover:text-cyan-300 hover:shadow-lg hover:shadow-cyan-500/30 transition-all">
            <User className="w-5 h-5" />
          </button>
        </div>
      </div>

      {/* Active Filters Display */}
      {hasFilters && (
        <div className="mt-3 flex flex-wrap gap-2 items-center">
          <span className="text-xs text-slate-500">Active filters:</span>
          {selectedSeverities.map((severity) => (
            <button
              key={severity}
              onClick={() => toggleSeverity(severity)}
              className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 rounded text-xs text-slate-300 transition-colors"
            >
              {severity}
              <X className="w-3 h-3" />
            </button>
          ))}
          {searchQuery && (
            <button
              onClick={() => handleSearchChange("")}
              className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-800 hover:bg-slate-700 rounded text-xs text-slate-300"
            >
              Search: {searchQuery}
              <X className="w-3 h-3" />
            </button>
          )}
          {timeRange !== "24h" && (
            <span className="px-2 py-1 bg-slate-800 rounded text-xs text-slate-300">{timeRange}</span>
          )}
        </div>
      )}
    </div>
  );
};
