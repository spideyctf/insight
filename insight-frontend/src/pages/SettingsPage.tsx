import React, { useState } from "react";
import {
  Save,
  AlertCircle,
  Check,
  Shield,
  Bell,
  Database,
  Cpu,
  RotateCw,
  GitBranch,
  Cloud,
} from "lucide-react";
import { Layout } from "../components/Layout";
import { TopbarFilters } from "../components/Topbar";

interface SettingsPageProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

interface SettingsState {
  detection: {
    riskThreshold: number;
    anomalySensitivity: "Low" | "Medium" | "High";
  };
  alerts: {
    enableAlerts: boolean;
    severityThreshold: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
    notifyUI: boolean;
    notifyEmail: boolean;
  };
  data: {
    logRetention: "7days" | "30days" | "90days" | "1year";
    logsPerPage: number;
    realtimePolling: boolean;
  };
  device: {
    heartbeatInterval: number;
    autoRemoveInactive: boolean;
  };
  model: {
    modelType: string;
    lastTrained: string;
  };
  system: {
    backendUrl: string;
    connectionStatus: "connected" | "disconnected" | "error";
  };
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const [settings, setSettings] = useState<SettingsState>({
    detection: {
      riskThreshold: 65,
      anomalySensitivity: "Medium",
    },
    alerts: {
      enableAlerts: true,
      severityThreshold: "HIGH",
      notifyUI: true,
      notifyEmail: false,
    },
    data: {
      logRetention: "30days",
      logsPerPage: 50,
      realtimePolling: true,
    },
    device: {
      heartbeatInterval: 30,
      autoRemoveInactive: true,
    },
    model: {
      modelType: "Isolation Forest + Random Forest",
      lastTrained: "2026-03-24 14:32:15 UTC",
    },
    system: {
      backendUrl: "http://localhost:8000",
      connectionStatus: "connected",
    },
  });

  const [saveStatus, setSaveStatus] = useState<"idle" | "saving" | "saved">(
    "idle"
  );
  const [hasChanges, setHasChanges] = useState(false);

  const handleFilterChange = (filters: TopbarFilters) => {
    console.log("Filters:", filters);
  };

  const handleSaveSettings = () => {
    setSaveStatus("saving");
    setTimeout(() => {
      setSaveStatus("saved");
      setHasChanges(false);
      setTimeout(() => setSaveStatus("idle"), 2000);
    }, 800);
  };

  const updateDetection = (field: "riskThreshold" | "anomalySensitivity", value: unknown) => {
    setSettings((prev) => ({
      ...prev,
      detection: { ...prev.detection, [field]: value },
    }));
    setHasChanges(true);
  };

  const updateAlerts = (field: keyof SettingsState["alerts"], value: unknown) => {
    setSettings((prev) => ({
      ...prev,
      alerts: { ...prev.alerts, [field]: value },
    }));
    setHasChanges(true);
  };

  const updateData = (field: keyof SettingsState["data"], value: unknown) => {
    setSettings((prev) => ({
      ...prev,
      data: { ...prev.data, [field]: value },
    }));
    setHasChanges(true);
  };

  const updateDevice = (field: keyof SettingsState["device"], value: unknown) => {
    setSettings((prev) => ({
      ...prev,
      device: { ...prev.device, [field]: value },
    }));
    setHasChanges(true);
  };

  const updateSystem = (field: keyof SettingsState["system"], value: unknown) => {
    setSettings((prev) => ({
      ...prev,
      system: { ...prev.system, [field]: value },
    }));
    setHasChanges(true);
  };

  const handleRetrainModel = () => {
    setSaveStatus("saving");
    setTimeout(() => {
      setSettings((prev) => ({
        ...prev,
        model: {
          ...prev.model,
          lastTrained: new Date().toLocaleString("en-US", {
            timeZone: "UTC",
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          }) + " UTC",
        },
      }));
      setSaveStatus("saved");
      setTimeout(() => setSaveStatus("idle"), 2000);
    }, 2000);
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case "connected":
        return "text-green-400";
      case "disconnected":
        return "text-red-400";
      case "error":
        return "text-orange-400";
      default:
        return "text-slate-400";
    }
  };

  const getStatusBg = (status: string) => {
    switch (status) {
      case "connected":
        return "bg-green-500/20 border border-green-500/30";
      case "disconnected":
        return "bg-red-500/20 border border-red-500/30";
      case "error":
        return "bg-orange-500/20 border border-orange-500/30";
      default:
        return "bg-slate-500/20 border border-slate-500/30";
    }
  };

  return (
    <Layout
      currentPage={currentPage}
      onPageChange={onPageChange}
      onFilterChange={handleFilterChange}
      notificationCount={0}
    >
      <div className="space-y-6 pb-12">
        {/* Page Header */}
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-4xl font-bold text-white mb-2">Settings</h1>
            <p className="text-slate-400">
              Configure detection, alerts, and system behavior
            </p>
          </div>
          {saveStatus !== "idle" && (
            <div
              className={`flex items-center gap-2 px-4 py-2 rounded-lg transition-all duration-300 ${
                saveStatus === "saved"
                  ? "bg-green-500/20 text-green-400 border border-green-500/30"
                  : "bg-cyan-500/20 text-cyan-400 border border-cyan-500/30"
              }`}
            >
              {saveStatus === "saved" ? (
                <>
                  <Check className="w-4 h-4" />
                  Saved
                </>
              ) : (
                <>
                  <RotateCw className="w-4 h-4 animate-spin" />
                  Saving...
                </>
              )}
            </div>
          )}
        </div>

        {/* Detection Settings */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl p-6 shadow-xl">
          <div className="flex items-center gap-3 mb-6">
            <Shield className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">Detection Settings</h2>
          </div>

          <div className="space-y-6">
            {/* Risk Threshold Slider */}
            <div>
              <div className="flex items-center justify-between mb-3">
                <label className="text-sm font-semibold text-slate-300">
                  Risk Threshold
                </label>
                <span className="text-lg font-bold text-cyan-400">
                  {settings.detection.riskThreshold}
                </span>
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={settings.detection.riskThreshold}
                onChange={(e) =>
                  updateDetection("riskThreshold", parseInt(e.target.value))
                }
                className="w-full h-2 bg-slate-700 rounded-lg appearance-none cursor-pointer accent-cyan-500"
              />
              <p className="text-xs text-slate-500 mt-2">
                Flags events with risk score above this threshold
              </p>
            </div>

            {/* Anomaly Sensitivity */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Anomaly Sensitivity
              </label>
              <div className="flex gap-3">
                {["Low", "Medium", "High"].map((level) => (
                  <button
                    key={level}
                    onClick={() =>
                      updateDetection(
                        "anomalySensitivity",
                        level as "Low" | "Medium" | "High"
                      )
                    }
                    className={`px-4 py-2 rounded-lg font-medium transition-all duration-200 ${
                      settings.detection.anomalySensitivity === level
                        ? "bg-cyan-500/30 text-cyan-400 border border-cyan-500/60"
                        : "bg-slate-800/30 text-slate-400 border border-slate-700 hover:border-slate-600"
                    }`}
                  >
                    {level}
                  </button>
                ))}
              </div>
              <p className="text-xs text-slate-500 mt-2">
                Low = conservative, High = aggressive detections
              </p>
            </div>
          </div>
        </div>

        {/* Alert Settings */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl p-6 shadow-xl">
          <div className="flex items-center gap-3 mb-6">
            <Bell className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">Alert Settings</h2>
          </div>

          <div className="space-y-6">
            {/* Enable Alerts Toggle */}
            <div className="flex items-center justify-between p-4 bg-slate-800/20 rounded-lg border border-slate-700/50">
              <div>
                <p className="font-medium text-slate-300">Enable Alerts</p>
                <p className="text-xs text-slate-500 mt-1">
                  Turn alerts on/off globally
                </p>
              </div>
              <button
                onClick={() =>
                  updateAlerts("enableAlerts", !settings.alerts.enableAlerts)
                }
                className={`relative inline-flex h-8 w-14 rounded-full transition-colors ${
                  settings.alerts.enableAlerts
                    ? "bg-cyan-500/30 border border-cyan-500/60"
                    : "bg-slate-700/50 border border-slate-600"
                }`}
              >
                <span
                  className={`inline-block h-6 w-6 transform rounded-full bg-white transition-transform ${
                    settings.alerts.enableAlerts
                      ? "translate-x-7"
                      : "translate-x-1"
                  } mt-1`}
                />
              </button>
            </div>

            {/* Severity Threshold */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Minimum Severity to Alert
              </label>
              <select
                value={settings.alerts.severityThreshold}
                onChange={(e) =>
                  updateAlerts(
                    "severityThreshold",
                    e.target.value as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
                  )
                }
                className="w-full px-4 py-2.5 bg-slate-800/50 border border-slate-700 rounded-lg text-slate-300 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
              >
                <option value="CRITICAL">Critical Only</option>
                <option value="HIGH">Critical & High</option>
                <option value="MEDIUM">Critical, High & Medium</option>
                <option value="LOW">All Severity Levels</option>
              </select>
            </div>

            {/* Notification Toggles */}
            <div className="space-y-3">
              <label className="text-sm font-semibold text-slate-300 block">
                Notification Channels
              </label>

              <div className="flex items-center justify-between p-4 bg-slate-800/20 rounded-lg border border-slate-700/50">
                <div>
                  <p className="font-medium text-slate-300">UI Notifications</p>
                  <p className="text-xs text-slate-500 mt-1">
                    Show alerts in dashboard
                  </p>
                </div>
                <button
                  onClick={() =>
                    updateAlerts("notifyUI", !settings.alerts.notifyUI)
                  }
                  className={`relative inline-flex h-8 w-14 rounded-full transition-colors ${
                    settings.alerts.notifyUI
                      ? "bg-cyan-500/30 border border-cyan-500/60"
                      : "bg-slate-700/50 border border-slate-600"
                  }`}
                >
                  <span
                    className={`inline-block h-6 w-6 transform rounded-full bg-white transition-transform ${
                      settings.alerts.notifyUI ? "translate-x-7" : "translate-x-1"
                    } mt-1`}
                  />
                </button>
              </div>

              <div className="flex items-center justify-between p-4 bg-slate-800/20 rounded-lg border border-slate-700/50">
                <div>
                  <p className="font-medium text-slate-300">Email Alerts</p>
                  <p className="text-xs text-slate-500 mt-1">
                    Send critical alert emails
                  </p>
                </div>
                <button
                  onClick={() =>
                    updateAlerts(
                      "notifyEmail",
                      !settings.alerts.notifyEmail
                    )
                  }
                  className={`relative inline-flex h-8 w-14 rounded-full transition-colors ${
                    settings.alerts.notifyEmail
                      ? "bg-cyan-500/30 border border-cyan-500/60"
                      : "bg-slate-700/50 border border-slate-600"
                  }`}
                >
                  <span
                    className={`inline-block h-6 w-6 transform rounded-full bg-white transition-transform ${
                      settings.alerts.notifyEmail
                        ? "translate-x-7"
                        : "translate-x-1"
                    } mt-1`}
                  />
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Data Settings */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl p-6 shadow-xl">
          <div className="flex items-center gap-3 mb-6">
            <Database className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">Data Settings</h2>
          </div>

          <div className="space-y-6">
            {/* Log Retention */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Log Retention Policy
              </label>
              <select
                value={settings.data.logRetention}
                onChange={(e) =>
                  updateData(
                    "logRetention",
                    e.target.value as "7days" | "30days" | "90days" | "1year"
                  )
                }
                className="w-full px-4 py-2.5 bg-slate-800/50 border border-slate-700 rounded-lg text-slate-300 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
              >
                <option value="7days">7 Days</option>
                <option value="30days">30 Days</option>
                <option value="90days">90 Days</option>
                <option value="1year">1 Year</option>
              </select>
              <p className="text-xs text-slate-500 mt-2">
                Older logs will be automatically archived
              </p>
            </div>

            {/* Logs Per Page */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Logs Per Page
              </label>
              <input
                type="number"
                min="10"
                max="500"
                step="10"
                value={settings.data.logsPerPage}
                onChange={(e) =>
                  updateData("logsPerPage", parseInt(e.target.value))
                }
                className="w-full px-4 py-2.5 bg-slate-800/50 border border-slate-700 rounded-lg text-slate-300 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
              />
            </div>

            {/* Real-time Polling */}
            <div className="flex items-center justify-between p-4 bg-slate-800/20 rounded-lg border border-slate-700/50">
              <div>
                <p className="font-medium text-slate-300">Real-time Polling</p>
                <p className="text-xs text-slate-500 mt-1">
                  Update dashboard every 3 seconds
                </p>
              </div>
              <button
                onClick={() =>
                  updateData(
                    "realtimePolling",
                    !settings.data.realtimePolling
                  )
                }
                className={`relative inline-flex h-8 w-14 rounded-full transition-colors ${
                  settings.data.realtimePolling
                    ? "bg-cyan-500/30 border border-cyan-500/60"
                    : "bg-slate-700/50 border border-slate-600"
                }`}
              >
                <span
                  className={`inline-block h-6 w-6 transform rounded-full bg-white transition-transform ${
                    settings.data.realtimePolling
                      ? "translate-x-7"
                      : "translate-x-1"
                  } mt-1`}
                />
              </button>
            </div>
          </div>
        </div>

        {/* Device Settings */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl p-6 shadow-xl">
          <div className="flex items-center gap-3 mb-6">
            <Cpu className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">Device Settings</h2>
          </div>

          <div className="space-y-6">
            {/* Heartbeat Interval */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Agent Heartbeat Interval (seconds)
              </label>
              <input
                type="number"
                min="10"
                max="300"
                step="5"
                value={settings.device.heartbeatInterval}
                onChange={(e) =>
                  updateDevice("heartbeatInterval", parseInt(e.target.value))
                }
                className="w-full px-4 py-2.5 bg-slate-800/50 border border-slate-700 rounded-lg text-slate-300 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all"
              />
              <p className="text-xs text-slate-500 mt-2">
                Time between agent health checks
              </p>
            </div>

            {/* Auto-remove Inactive */}
            <div className="flex items-center justify-between p-4 bg-slate-800/20 rounded-lg border border-slate-700/50">
              <div>
                <p className="font-medium text-slate-300">
                  Auto-remove Inactive Devices
                </p>
                <p className="text-xs text-slate-500 mt-1">
                  Remove devices without heartbeat for 24h
                </p>
              </div>
              <button
                onClick={() =>
                  updateDevice(
                    "autoRemoveInactive",
                    !settings.device.autoRemoveInactive
                  )
                }
                className={`relative inline-flex h-8 w-14 rounded-full transition-colors ${
                  settings.device.autoRemoveInactive
                    ? "bg-cyan-500/30 border border-cyan-500/60"
                    : "bg-slate-700/50 border border-slate-600"
                }`}
              >
                <span
                  className={`inline-block h-6 w-6 transform rounded-full bg-white transition-transform ${
                    settings.device.autoRemoveInactive
                      ? "translate-x-7"
                      : "translate-x-1"
                  } mt-1`}
                />
              </button>
            </div>
          </div>
        </div>

        {/* Model Settings */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl p-6 shadow-xl">
          <div className="flex items-center gap-3 mb-6">
            <GitBranch className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">Model Settings</h2>
          </div>

          <div className="space-y-6">
            {/* Model Type (Read-only) */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Active Model Type
              </label>
              <div className="px-4 py-3 bg-slate-800/30 border border-slate-700/50 rounded-lg text-slate-300 font-mono text-sm">
                {settings.model.modelType}
              </div>
            </div>

            {/* Last Trained (Read-only) */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Last Trained
              </label>
              <div className="px-4 py-3 bg-slate-800/30 border border-slate-700/50 rounded-lg text-slate-300 font-mono text-sm">
                {settings.model.lastTrained}
              </div>
            </div>

            {/* Retrain Button */}
            <button
              onClick={handleRetrainModel}
              disabled={saveStatus === "saving"}
              className="w-full px-4 py-3 bg-gradient-to-r from-orange-500/30 to-orange-600/10 hover:from-orange-500/40 hover:to-orange-600/20 text-orange-400 hover:text-orange-300 rounded-lg border border-orange-500/40 hover:border-orange-500/60 transition-all duration-200 font-medium disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-orange-500/40 hover:shadow-orange-500/60 flex items-center justify-center gap-2"
            >
              <RotateCw className={`w-4 h-4 ${saveStatus === "saving" ? "animate-spin" : ""}`} />
              {saveStatus === "saving" ? "Retraining..." : "Retrain Model"}
            </button>
            <p className="text-xs text-slate-500">
              Model retraining may take 2-5 minutes
            </p>
          </div>
        </div>

        {/* System Settings */}
        <div className="bg-slate-900/30 border border-slate-800/60 rounded-xl p-6 shadow-xl">
          <div className="flex items-center gap-3 mb-6">
            <Cloud className="w-5 h-5 text-cyan-400" />
            <h2 className="text-xl font-bold text-white">System Settings</h2>
          </div>

          <div className="space-y-6">
            {/* Backend URL */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Backend API URL
              </label>
              <input
                type="text"
                value={settings.system.backendUrl}
                onChange={(e) =>
                  updateSystem("backendUrl", e.target.value)
                }
                className="w-full px-4 py-2.5 bg-slate-800/50 border border-slate-700 rounded-lg text-slate-300 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 transition-all font-mono text-sm"
              />
            </div>

            {/* Connection Status */}
            <div>
              <label className="text-sm font-semibold text-slate-300 block mb-3">
                Connection Status
              </label>
              <div
                className={`px-4 py-3 rounded-lg border flex items-center gap-3 font-medium ${getStatusBg(
                  settings.system.connectionStatus
                )}`}
              >
                <div
                  className={`w-3 h-3 rounded-full ${
                    settings.system.connectionStatus === "connected"
                      ? "bg-green-400 animate-pulse"
                      : settings.system.connectionStatus === "error"
                      ? "bg-orange-400"
                      : "bg-red-400"
                  }`}
                />
                <span className={getStatusColor(settings.system.connectionStatus)}>
                  {settings.system.connectionStatus === "connected"
                    ? "Connected"
                    : settings.system.connectionStatus === "error"
                    ? "Connection Error"
                    : "Disconnected"}
                </span>
              </div>
            </div>

            {/* Connection Info */}
            {settings.system.connectionStatus === "error" && (
              <div className="p-4 bg-orange-500/10 border border-orange-500/30 rounded-lg flex gap-3">
                <AlertCircle className="w-5 h-5 text-orange-400 flex-shrink-0 mt-0.5" />
                <div>
                  <p className="text-sm font-medium text-orange-400">
                    Connection Issue
                  </p>
                  <p className="text-xs text-orange-300/70 mt-1">
                    Check backend URL and ensure the API server is running
                  </p>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Save Button */}
        <div className="sticky bottom-6 flex gap-3">
          <button
            onClick={handleSaveSettings}
            disabled={!hasChanges || saveStatus === "saving"}
            className="flex-1 px-6 py-3 bg-gradient-to-r from-cyan-500/30 to-cyan-600/10 hover:from-cyan-500/40 hover:to-cyan-600/20 text-cyan-400 hover:text-cyan-300 rounded-lg border border-cyan-500/40 hover:border-cyan-500/60 transition-all duration-200 font-semibold disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-cyan-500/40 hover:shadow-cyan-500/60 flex items-center justify-center gap-2"
          >
            <Save className={`w-5 h-5 ${saveStatus === "saving" ? "animate-spin" : ""}`} />
            {saveStatus === "saving" ? "Saving..." : "Save Settings"}
          </button>
        </div>
      </div>
    </Layout>
  );
};
