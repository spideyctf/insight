import React, { useState, useCallback } from "react";
import { Search, Bell, User, Filter, Calendar } from "lucide-react";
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
    <div className="sticky top-0 z-30 bg-matte-black/95 backdrop-blur-md border-b border-matte-silver-muted/20 h-20 flex items-center px-10">
      <div className="flex items-center justify-between gap-6 w-full">
        {/* Search Bar */}
        <div className="flex-1 max-w-xl relative group">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-matte-silver-muted group-focus-within:text-matte-silver transition-colors" />
          <input
            type="text"
            placeholder="Search Intelligence System..."
            value={searchQuery}
            onChange={(e) => handleSearchChange(e.target.value)}
            className="w-full pl-10 pr-4 py-2 bg-matte-dark/50 border border-matte-silver-muted/30 rounded text-xs text-matte-white placeholder-matte-silver-muted focus:outline-none focus:border-matte-silver/50 focus:bg-matte-dark transition-all lowercase"
          />
        </div>

        {/* Filters and Actions */}
        <div className="flex items-center gap-6">
          {/* Filter Button */}
          <div className="relative">
            <button
              onClick={() => setShowFilters(!showFilters)}
              className={`flex items-center gap-2 px-3 py-1.5 rounded text-[10px] uppercase tracking-widest transition-all ${
                hasFilters
                  ? "text-matte-white border border-matte-silver/50"
                  : "text-matte-silver-muted hover:text-matte-silver"
              }`}
            >
              <Filter className="w-3.5 h-3.5" />
              <span>Criteria</span>
            </button>

            {/* Filter Dropdown */}
            {showFilters && (
              <div className="absolute right-0 mt-2 w-80 bg-matte-dark border border-matte-silver-muted/30 rounded shadow-2xl z-50 p-6 space-y-6">
                {/* Severity Filter */}
                <div>
                  <h4 className="text-[10px] font-medium text-matte-silver-muted mb-4 uppercase tracking-[0.2em]">Severity</h4>
                  <div className="grid grid-cols-2 gap-3">
                    {severityOptions.map((option) => (
                      <label
                        key={option.value}
                        className="flex items-center gap-2.5 cursor-pointer hover:text-matte-white transition-colors py-1 group"
                      >
                        <input
                          type="checkbox"
                          checked={selectedSeverities.includes(option.value)}
                          onChange={() => toggleSeverity(option.value)}
                          className="w-3 h-3 appearance-none border border-matte-silver-muted/50 rounded-none checked:bg-matte-silver checked:border-matte-silver transition-all cursor-pointer"
                        />
                        <span className={`text-[10px] uppercase tracking-wider font-light ${selectedSeverities.includes(option.value) ? 'text-matte-white' : 'text-matte-silver-muted'}`}>{option.label}</span>
                      </label>
                    ))}
                  </div>
                </div>

                {/* Time Range Filter */}
                <div>
                  <h4 className="text-[10px] font-medium text-matte-silver-muted mb-4 uppercase tracking-[0.2em] flex items-center gap-2">
                    <Calendar className="w-3.5 h-3.5" />
                    Timeline
                  </h4>
                  <div className="grid grid-cols-3 gap-2">
                    {(["1h", "6h", "24h", "7d", "all"] as const).map((time) => (
                      <button
                        key={time}
                        onClick={() => handleTimeRangeChange(time)}
                        className={`px-2 py-2 text-[9px] uppercase tracking-tighter transition-all border ${
                          timeRange === time
                            ? "bg-matte-silver text-matte-black border-matte-silver"
                            : "bg-transparent text-matte-silver-muted border-matte-silver-muted/30 hover:border-matte-silver/50"
                        }`}
                      >
                        {time}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Clear Filters */}
                {hasFilters && (
                  <button
                    onClick={clearFilters}
                    className="w-full py-2.5 text-[9px] uppercase tracking-[0.2em] border border-red-500/20 text-red-500 hover:bg-red-500/10 transition-all font-medium pt-3 mt-4 border-t border-matte-silver-muted/10"
                  >
                    Reset Intelligence Parameters
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Notifications */}
          <button className="relative p-2 hover:text-matte-silver transition-colors">
            <Bell className="w-4 h-4 text-matte-silver-muted" />
            {notificationCount > 0 && (
              <span className="absolute top-0 right-0 w-2 h-2 bg-red-500 rounded-full"></span>
            )}
          </button>

          {/* User Profile */}
          <button className="p-2 hover:text-matte-silver transition-colors">
            <User className="w-4 h-4 text-matte-silver-muted" />
          </button>
        </div>
      </div>
    </div>
  );
};