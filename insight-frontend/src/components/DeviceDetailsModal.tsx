import React from "react";
import { X, AlertTriangle, Wifi, Zap } from "lucide-react";
import { Device } from "../types/index";

interface DeviceDetailsModalProps {
  device: Device | null;
  isOpen: boolean;
  onClose: () => void;
}

const getRiskScoreColor = (score: number) => {
  if (score >= 70) return "text-red-500";
  if (score >= 50) return "text-orange-500";
  if (score >= 30) return "text-amber-500";
  return "text-emerald-500";
};

const getRiskScoreBg = (score: number) => {
  if (score >= 70) return "bg-red-500/10 border-red-500/20";
  if (score >= 50) return "bg-orange-500/10 border-orange-500/20";
  if (score >= 30) return "bg-amber-500/10 border-amber-500/20";
  return "bg-emerald-500/10 border-emerald-500/20";
};

const getStatusBadge = (status: string) => {
  if (status === "online") {
    return "text-emerald-500 border-emerald-500/20";
  }
  return "text-red-500 border-red-500/20";
};

export const DeviceDetailsModal: React.FC<DeviceDetailsModalProps> = ({
  device,
  isOpen,
  onClose,
}) => {
  if (!isOpen || !device) return null;

  return (
    <div className="fixed inset-0 bg-matte-black/90 backdrop-blur-md z-50 flex items-center justify-center p-4">
      <div className="bg-matte-black border border-matte-silver-muted/10 max-w-2xl w-full max-h-[90vh] overflow-y-auto shadow-[0_0_50px_rgba(0,0,0,0.5)] rounded-none">
        {/* Header */}
        <div className="sticky top-0 flex items-center justify-between p-8 border-b border-matte-silver-muted/5 bg-matte-black/80 backdrop-blur-xl z-10 text-matte-white">
          <div>
            <h2 className="text-3xl font-light tracking-tighter lowercase">{device.device_id}</h2>
            <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted mt-2 font-mono">
              {device.ip}
            </p>
          </div>
          <button
            onClick={onClose}
            className="p-2 hover:bg-matte-silver/5 transition-all text-matte-silver-muted hover:text-matte-white"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content */}
        <div className="p-8 space-y-8">
          {/* Device Info Grid */}
          <div className="grid grid-cols-2 gap-px bg-matte-silver-muted/5 border border-matte-silver-muted/5">
            {/* Operating System */}
            <div className="bg-matte-black p-6">
              <p className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted mb-3 font-semibold">
                Architecture
              </p>
              <p className="text-sm font-light text-matte-white tracking-wide">{device.os}</p>
            </div>

            {/* Status */}
            <div className="bg-matte-black p-6">
              <p className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted mb-3 font-semibold">
                Connection
              </p>
              <div className="flex items-center gap-3">
                <Wifi
                  className={`w-3.5 h-3.5 ${
                    device.status === "online"
                      ? "text-emerald-500"
                      : "text-red-500"
                  }`}
                />
                <span className={`text-[10px] uppercase tracking-[0.2em] font-bold ${getStatusBadge(device.status)}`}>
                  {device.status}
                </span>
              </div>
            </div>

            {/* Risk Score */}
            <div className="bg-matte-black p-6">
              <p className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted mb-3 font-semibold">
                Risk Index
              </p>
              <div className="flex items-baseline gap-2">
                <Zap className={`w-3.5 h-3.5 ${getRiskScoreColor(device.risk_score)}`} />
                <span className={`text-4xl font-light tracking-tighter ${getRiskScoreColor(device.risk_score)}`}>
                  {device.risk_score}
                </span>
                <span className="text-[10px] text-matte-silver-muted/40 uppercase tracking-widest">/100</span>
              </div>
            </div>

            {/* Total Logs */}
            <div className="bg-matte-black p-6">
              <p className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted mb-3 font-semibold">
                Telemetry
              </p>
              <p className="text-2xl font-light text-matte-white tracking-tighter">
                {device.log_count.toLocaleString()}
                <span className="text-[10px] text-matte-silver-muted/40 uppercase tracking-widest ml-2">events</span>
              </p>
            </div>
          </div>

          {/* XAI Stats Section */}
          {device.xai_details && (
            <div className="space-y-6">
              <div className="flex items-center gap-4">
                <div className="h-px flex-1 bg-matte-silver-muted/10"></div>
                <h3 className="text-[10px] uppercase tracking-[0.5em] text-matte-silver-muted font-bold">Explainable AI Insights</h3>
                <div className="h-px flex-1 bg-matte-silver-muted/10"></div>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div className="bg-matte-silver/5 p-5 border border-matte-silver-muted/5">
                  <p className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted mb-2">Intent Classification</p>
                  <p className="text-lg font-light tracking-tight text-white mb-1">{device.xai_details.intent_label}</p>
                  <div className="w-full bg-matte-black h-1 mt-2">
                    <div 
                      className="bg-emerald-500 h-full transition-all duration-1000" 
                      style={{ width: `${(device.xai_details.intent_confidence || 0) * 100}%` }}
                    ></div>
                  </div>
                  <p className="text-[8px] text-matte-silver-muted/60 mt-1">CONFIDENCE: {Math.round((device.xai_details.intent_confidence || 0) * 100)}%</p>
                </div>

                <div className="bg-matte-silver/5 p-5 border border-matte-silver-muted/5">
                  <p className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted mb-2">Anomaly Detection</p>
                  <p className={`text-lg font-light tracking-tight mb-1 ${device.xai_details.anomaly_label === 'anomaly' ? 'text-red-400' : 'text-emerald-400'}`}>
                    {device.xai_details.anomaly_label.toUpperCase()}
                  </p>
                  <p className="text-[10px] text-matte-silver/40 font-mono">SCORE: {device.xai_details.anomaly_score.toFixed(4)}</p>
                </div>
              </div>

              {device.xai_details.explanations && device.xai_details.explanations.length > 0 && (
                <div className="bg-matte-black/40 border border-matte-silver-muted/10 p-5">
                  <p className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted mb-4">Evidence & Indicators</p>
                  <ul className="space-y-3">
                    {device.xai_details.explanations.map((exp, idx) => (
                      <li key={idx} className="flex gap-3 text-xs font-light text-matte-silver leading-relaxed italic">
                        <span className="text-emerald-500/50">•</span>
                        {exp}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* Last Seen */}
          <div className="bg-matte-black border border-matte-silver-muted/10 p-6">
            <p className="text-[9px] uppercase tracking-[0.3em] text-matte-silver-muted mb-3 font-semibold">
              Temporal Presence
            </p>
            <p className="text-sm font-light text-matte-white lowercase tracking-tight">
              {new Date(device.last_seen).toLocaleString()}
            </p>
            <p className="text-[10px] text-matte-silver-muted/60 mt-2 italic">
              Offset: {Math.floor((Date.now() - new Date(device.last_seen).getTime()) / 60000)} minutes ago
            </p>
          </div>

          {/* Risk Badge */}
          {device.risk_score >= 50 && (
            <div
              className={`flex items-start gap-5 p-6 border ${getRiskScoreBg(device.risk_score)}`}
            >
              <AlertTriangle className={`w-5 h-5 flex-shrink-0 mt-0.5 ${getRiskScoreColor(device.risk_score)}`} />
              <div>
                <p className={`text-[10px] uppercase tracking-[0.2em] font-bold ${getRiskScoreColor(device.risk_score)}`}>
                  {device.risk_score >= 70 ? "Critical Threat Detected" : "High Severity Warning"}
                </p>
                <p className="text-xs mt-2 text-matte-silver leading-relaxed font-light opacity-80">
                  Instance tracking indicates {device.risk_score >= 70 ? "imminent" : "elevated"} threat patterns. 
                  Coordinate with security protocols immediately to mitigate potential exfiltration.
                </p>
              </div>
            </div>
          )}

          {/* Action Footer */}
          <div className="flex gap-4 pt-4">
            <button
                className="flex-1 px-8 py-4 bg-matte-silver hover:bg-white text-matte-black text-[10px] font-bold uppercase tracking-[0.3em] transition-all duration-300"
                onClick={onClose}
            >
                ACKNOWLEDGE
            </button>
            <button
                className="px-8 py-4 bg-transparent border border-matte-silver-muted/20 hover:bg-matte-silver/5 text-matte-silver text-[10px] font-bold uppercase tracking-[0.3em] transition-all"
                onClick={onClose}
            >
                CLOSE
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};