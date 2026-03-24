import React from "react";
import { X, AlertTriangle, Wifi, Zap } from "lucide-react";
import { Device } from "../types/index";

interface DeviceDetailsModalProps {
  device: Device | null;
  isOpen: boolean;
  onClose: () => void;
}

const getRiskScoreColor = (score: number) => {
  if (score >= 70) return "text-red-400";
  if (score >= 50) return "text-orange-400";
  if (score >= 30) return "text-yellow-400";
  return "text-green-400";
};

const getRiskScoreBg = (score: number) => {
  if (score >= 70) return "bg-red-500/20 border-red-500/30";
  if (score >= 50) return "bg-orange-500/20 border-orange-500/30";
  if (score >= 30) return "bg-yellow-500/20 border-yellow-500/30";
  return "bg-green-500/20 border-green-500/30";
};

const getStatusBadge = (status: string) => {
  if (status === "online") {
    return "bg-green-500/20 text-green-400 border-green-500/30";
  }
  return "bg-red-500/20 text-red-400 border-red-500/30";
};

export const DeviceDetailsModal: React.FC<DeviceDetailsModalProps> = ({
  device,
  isOpen,
  onClose,
}) => {
  if (!isOpen || !device) return null;

  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-black-800/95 border border-gray-800 rounded-xl max-w-2xl w-full max-h-[90vh] overflow-y-auto shadow-2xl">
        {/* Header */}
        <div className="sticky top-0 flex items-center justify-between p-6 border-b border-gray-800/50 bg-black-800/80 backdrop-blur">
          <div>
            <h2 className="text-2xl font-bold text-white">{device.device_id}</h2>
            <p className="text-sm text-slate-400 mt-1">{device.ip}</p>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-gray-800/50 rounded-lg transition-colors"
          >
            <X className="w-5 h-5 text-slate-400" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-6">
          {/* Device Info Grid */}
          <div className="grid grid-cols-2 gap-4">
            {/* Operating System */}
            <div className="bg-black-900/40 border border-gray-800/50 rounded-lg p-4">
              <p className="text-xs uppercase tracking-wider text-cyan-400/70 mb-2">
                Operating System
              </p>
              <p className="text-lg font-semibold text-white">{device.os}</p>
            </div>

            {/* Status */}
            <div className="bg-black-900/40 border border-gray-800/50 rounded-lg p-4">
              <p className="text-xs uppercase tracking-wider text-cyan-400/70 mb-2">
                Status
              </p>
              <div className="flex items-center gap-2">
                <Wifi
                  className={`w-4 h-4 ${
                    device.status === "online"
                      ? "text-green-400"
                      : "text-red-400"
                  }`}
                />
                <span
                  className={`px-3 py-1 rounded-full text-sm font-semibold border ${getStatusBadge(
                    device.status
                  )}`}
                >
                  {device.status.toUpperCase()}
                </span>
              </div>
            </div>

            {/* Risk Score */}
            <div className="bg-black-900/40 border border-gray-800/50 rounded-lg p-4">
              <p className="text-xs uppercase tracking-wider text-cyan-400/70 mb-2">
                Risk Score
              </p>
              <div className="flex items-center gap-3">
                <Zap className={`w-5 h-5 ${getRiskScoreColor(device.risk_score)}`} />
                <span
                  className={`text-2xl font-bold ${getRiskScoreColor(
                    device.risk_score
                  )}`}
                >
                  {device.risk_score}
                </span>
              </div>
            </div>

            {/* Total Logs */}
            <div className="bg-black-900/40 border border-gray-800/50 rounded-lg p-4">
              <p className="text-xs uppercase tracking-wider text-cyan-400/70 mb-2">
                Total Logs
              </p>
              <p className="text-2xl font-bold text-cyan-400">
                {device.log_count.toLocaleString()}
              </p>
            </div>
          </div>

          {/* Last Seen */}
          <div className="bg-black-900/40 border border-gray-800/50 rounded-lg p-4">
            <p className="text-xs uppercase tracking-wider text-cyan-400/70 mb-2">
              Last Seen
            </p>
            <p className="text-white font-medium">
              {new Date(device.last_seen).toLocaleString()}
            </p>
            <p className="text-xs text-slate-400 mt-1">
              {Math.floor(
                (Date.now() - new Date(device.last_seen).getTime()) / 60000
              )}
              {" "}
              minutes ago
            </p>
          </div>

          {/* Risk Badge */}
          {device.risk_score >= 50 && (
            <div
              className={`flex items-start gap-3 p-4 rounded-lg border ${getRiskScoreBg(
                device.risk_score
              )}`}
            >
              <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">
                  {device.risk_score >= 70
                    ? "Critical Risk"
                    : device.risk_score >= 50
                      ? "High Risk"
                      : "Medium Risk"}
                </p>
                <p className="text-sm mt-1 opacity-90">
                  This device has{" "}
                  {device.risk_score >= 70
                    ? "critical"
                    : device.risk_score >= 50
                      ? "high"
                      : "medium"}{" "}
                  threat indicators. Review logs and security posture.
                </p>
              </div>
            </div>
          )}

          {/* Close Button */}
          <button
            onClick={onClose}
            className="w-full px-4 py-2.5 bg-gray-800 hover:bg-gray-700 text-white rounded-lg transition-colors font-medium"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
