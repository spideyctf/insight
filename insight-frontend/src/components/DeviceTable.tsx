import React from "react";
import { ChevronDown, Zap, Wifi } from "lucide-react";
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
  if (score >= 70) return "text-red-400 bg-red-500/10";
  if (score >= 50) return "text-orange-400 bg-orange-500/10";
  if (score >= 30) return "text-yellow-400 bg-yellow-500/10";
  return "text-green-400 bg-green-500/10";
};

const getStatusBadge = (status: string) => {
  if (status === "online") {
    return "bg-green-500/20 text-green-400 border border-green-500/30";
  }
  return "bg-red-500/20 text-red-400 border border-red-500/30";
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
      className={`flex items-center gap-2 text-left font-semibold transition-colors ${
        isActive
          ? "text-cyan-400"
          : "text-cyan-400/70 hover:text-cyan-400"
      }`}
      disabled={!sortKey}
    >
      {label}
      {isActive && sortKey && (
        <ChevronDown
          className={`w-4 h-4 transition-transform ${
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
        <div className="animate-spin">
          <div className="w-8 h-8 border-4 border-slate-700 border-t-cyan-400 rounded-full"></div>
        </div>
      </div>
    );
  }

  if (!devices.length) {
    return (
      <div className="flex flex-col items-center justify-center h-96 text-slate-500">
        <p className="text-lg font-medium">No devices found</p>
        <p className="text-sm mt-2">Try adjusting your filters</p>
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-lg border border-gray-800">
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-gray-800 bg-black-900/40">
              <th className="px-6 py-4 text-left">
                <SortableHeader
                  label="Device Name"
                  sortKey="device_id"
                  currentSort={sortBy}
                  sortOrder={sortOrder}
                  onSort={onSort}
                />
              </th>
              <th className="px-6 py-4 text-left text-cyan-400/70 font-semibold">
                IP Address
              </th>
              <th className="px-6 py-4 text-left text-cyan-400/70 font-semibold">
                OS
              </th>
              <th className="px-6 py-4 text-left">
                <SortableHeader
                  label="Status"
                  sortKey="status"
                  currentSort={sortBy}
                  sortOrder={sortOrder}
                  onSort={onSort}
                />
              </th>
              <th className="px-6 py-4 text-left">
                <SortableHeader
                  label="Risk Score"
                  sortKey="risk_score"
                  currentSort={sortBy}
                  sortOrder={sortOrder}
                  onSort={onSort}
                />
              </th>
              <th className="px-6 py-4 text-left text-cyan-400/70 font-semibold">
                Total Logs
              </th>
              <th className="px-6 py-4 text-left text-cyan-400/70 font-semibold">
                Last Seen
              </th>
            </tr>
          </thead>
          <tbody>
            {devices.map((device, index) => (
              <tr
                key={device.device_id}
                onClick={() => onRowClick?.(device)}
                className={`border-b border-gray-800/50 transition-colors ${
                  onRowClick
                    ? "hover:bg-gray-800/30 cursor-pointer"
                    : ""
                } ${index % 2 === 0 ? "bg-black-950/20" : ""}`}
              >
                <td className="px-6 py-4 text-sm font-medium text-white">
                  {device.device_id}
                </td>
                <td className="px-6 py-4 text-sm text-slate-400 font-mono">
                  {device.ip}
                </td>
                <td className="px-6 py-4 text-sm text-slate-400">
                  {device.os}
                </td>
                <td className="px-6 py-4 text-sm">
                  <div className="flex items-center gap-2">
                    <Wifi
                      className={`w-4 h-4 ${
                        device.status === "online"
                          ? "text-green-400"
                          : "text-red-400"
                      }`}
                    />
                    <span
                      className={`px-3 py-1 rounded-full text-xs font-semibold border ${getStatusBadge(
                        device.status
                      )}`}
                    >
                      {device.status.toUpperCase()}
                    </span>
                  </div>
                </td>
                <td className="px-6 py-4">
                  <div className="flex items-center gap-2">
                    <Zap
                      className={`w-4 h-4 ${getRiskScoreColor(
                        device.risk_score
                      ).split(" ")[0]}`}
                    />
                    <span
                      className={`px-3 py-1 rounded-lg text-sm font-semibold ${getRiskScoreColor(
                        device.risk_score
                      )}`}
                    >
                      {device.risk_score}
                    </span>
                  </div>
                </td>
                <td className="px-6 py-4 text-sm text-cyan-400 font-medium">
                  {device.log_count.toLocaleString()}
                </td>
                <td className="px-6 py-4 text-sm text-slate-500">
                  {new Date(device.last_seen).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
