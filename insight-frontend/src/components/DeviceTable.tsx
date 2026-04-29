import React from "react";
import { ChevronDown } from "lucide-react";
import { Device } from "../types/index";

interface DeviceTableProps {
  devices: Device[];
  isLoading?: boolean;
  onRowClick?: (device: Device) => void;
  sortBy?: "device_id" | "risk_score" | "status";
  sortOrder?: "asc" | "desc";
  onSort?: (sortBy: "device_id" | "risk_score" | "status") => void;
}

const getRiskScoreColor = (score: number) => {
  if (score >= 70) return "text-red-500";
  if (score >= 50) return "text-orange-500";
  if (score >= 30) return "text-amber-500";
  return "text-emerald-500";
};

const getStatusBadgeStyles = (status: string) => {
  if (status === "online") {
    return "text-emerald-500 border-emerald-500/20";
  }
  return "text-red-500 border-red-500/20";
};

const SortableHeader: React.FC<{
  label: string;
  sortKey?: "device_id" | "risk_score" | "status";
  currentSort?: "device_id" | "risk_score" | "status";
  sortOrder?: "asc" | "desc";
  onSort?: (key: "device_id" | "risk_score" | "status") => void;
}> = ({ label, sortKey, currentSort, sortOrder, onSort }) => {
  const isActive = sortKey && sortKey === currentSort;

  return (
    <button
      onClick={() => sortKey && onSort?.(sortKey)}
      className={`flex items-center gap-2 text-left text-[10px] uppercase tracking-[0.2em] transition-all ${
        isActive
          ? "text-matte-white font-bold"
          : "text-matte-silver-muted hover:text-matte-silver"
      }`}
      disabled={!sortKey}
    >
      {label}
      {isActive && sortKey && (
        <ChevronDown
          className={`w-3 h-3 transition-transform ${
            sortOrder === "desc" ? "rotate-0" : "rotate-180"
          }`}
        />
      )}
    </button>
  );
};

export const DeviceTable: React.FC<DeviceTableProps> = ({
  devices,
  isLoading,
  onRowClick,
  sortBy,
  sortOrder,
  onSort,
}) => {
  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="w-10 h-[1px] bg-matte-silver/20 animate-pulse"></div>
      </div>
    );
  }

  if (!devices.length) {
    return (
      <div className="flex flex-col items-center justify-center h-96 border border-matte-silver-muted/10">
        <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted font-light">Zero Entities Identified</p>
      </div>
    );
  }

  return (
    <div className="w-full">
      <div className="overflow-x-auto">
        <table className="w-full border-collapse">
          <thead>
            <tr className="border-b border-matte-silver-muted/10 text-left">
              <th className="px-6 py-4">
                <SortableHeader
                  label="Identifier"
                  sortKey="device_id"
                  currentSort={sortBy}
                  sortOrder={sortOrder}
                  onSort={onSort}
                />
              </th>
              <th className="px-6 py-4 text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-medium">
                Network Address
              </th>
              <th className="px-6 py-4 text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-medium">
                OS Architecture
              </th>
              <th className="px-6 py-4">
                <SortableHeader
                  label="Link State"
                  sortKey="status"
                  currentSort={sortBy}
                  sortOrder={sortOrder}
                  onSort={onSort}
                />
              </th>
              <th className="px-6 py-4">
                <SortableHeader
                  label="Risk Matrix"
                  sortKey="risk_score"
                  currentSort={sortBy}
                  sortOrder={sortOrder}
                  onSort={onSort}
                />
              </th>
              <th className="px-6 py-4 text-[10px] uppercase tracking-[0.2em] text-matte-silver-muted font-medium">
                Log Telemetry
              </th>
            </tr>
          </thead>
          <tbody>
            {devices.map((device) => (
              <tr
                key={device.device_id}
                onClick={() => onRowClick?.(device)}
                className={`group border-b border-matte-silver-muted/5 transition-all duration-300 ${
                  onRowClick
                    ? "hover:bg-matte-silver/5 cursor-pointer"
                    : ""
                }`}
              >
                <td className="px-6 py-6 text-sm font-light text-matte-white tracking-tight lowercase">
                  {device.device_id}
                </td>
                <td className="px-6 py-6 text-[11px] text-matte-silver-muted font-mono tracking-wider">
                  {device.ip}
                </td>
                <td className="px-6 py-6 text-[10px] text-matte-silver-muted uppercase tracking-widest font-light">
                  {device.os}
                </td>
                <td className="px-6 py-6 border-transparent">
                  <div className="flex items-center gap-3">
                    <div className={`w-1 h-1 rounded-full ${device.status === 'online' ? 'bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.4)]' : 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.4)]'}`} />
                    <span className={`text-[9px] uppercase tracking-[0.2em] font-bold ${getStatusBadgeStyles(device.status)}`}>
                      {device.status}
                    </span>
                  </div>
                </td>
                <td className="px-6 py-6">
                  <div className="flex items-baseline gap-1">
                    <span className={`text-xl font-light tracking-tighter ${getRiskScoreColor(device.risk_score)}`}>
                      {device.risk_score}
                    </span>
                    <span className="text-[9px] text-matte-silver-muted uppercase tracking-tighter opacity-50">/100</span>
                  </div>
                </td>
                <td className="px-6 py-6 text-sm font-light text-matte-white tracking-tight">
                  {device.log_count.toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};