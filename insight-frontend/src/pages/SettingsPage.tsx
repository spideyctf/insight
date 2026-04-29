import React, { useState } from "react";
import {
  Save,
  Check,
  Shield,
  Bell,
  Database,
  Cpu,
  RotateCw,
  GitBranch,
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
    detection: { riskThreshold: 65, anomalySensitivity: "Medium" },
    alerts: { enableAlerts: true, severityThreshold: "HIGH", notifyUI: true, notifyEmail: false },
    data: { logRetention: "30days", logsPerPage: 50, realtimePolling: true },
    device: { heartbeatInterval: 30, autoRemoveInactive: true },
    model: { modelType: "Isolation Forest + Random Forest", lastTrained: "2026-03-24 14:32:15 UTC" },
    system: { backendUrl: "http://localhost:8000", connectionStatus: "connected" },
  });

  const [saveStatus, setSaveStatus] = useState<"idle" | "saving" | "saved">("idle");
  const [hasChanges, setHasChanges] = useState(false);

  const handleSaveSettings = () => {
    setSaveStatus("saving");
    setTimeout(() => {
      setSaveStatus("saved");
      setHasChanges(false);
      setTimeout(() => setSaveStatus("idle"), 2000);
    }, 800);
  };

  return (
    <Layout currentPage={currentPage} onPageChange={onPageChange}>
      <div className="space-y-12 pb-24">
        {/* Header */}
        <div className="flex items-end justify-between">
          <div>
            <h1 className="text-5xl font-light tracking-tighter text-matte-white lowercase">Preferences</h1>
            <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted mt-4 font-mono">
              System Configuration & Protocol Overrides
            </p>
          </div>
          <button
            onClick={handleSaveSettings}
            className={`px-10 py-4 text-[10px] font-bold uppercase tracking-[0.3em] transition-all ${
              saveStatus === "saved" 
                ? "bg-emerald-500 text-matte-black" 
                : "bg-matte-silver hover:bg-white text-matte-black"
            }`}
          >
            {saveStatus === "saving" ? "SYNCING..." : saveStatus === "saved" ? "COMMITTED" : "COMMIT_CHANGES"}
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-px bg-matte-silver-muted/5 border border-matte-silver-muted/5">
          {/* Detection */}
          <div className="bg-matte-black p-8">
            <div className="flex items-center gap-4 mb-8">
              <Shield className="w-4 h-4 text-matte-silver" />
              <h2 className="text-[10px] uppercase tracking-[0.3em] text-matte-white font-bold">Detection Architecture</h2>
            </div>
            <div className="space-y-8">
              <div>
                <div className="flex justify-between mb-4">
                  <label className="text-[10px] uppercase tracking-widest text-matte-silver-muted">Risk_Threshold</label>
                  <span className="text-xl font-light text-matte-white">{settings.detection.riskThreshold}</span>
                </div>
                <input
                  type="range"
                  value={settings.detection.riskThreshold}
                  onChange={(e) => {
                    setSettings({...settings, detection: {...settings.detection, riskThreshold: parseInt(e.target.value)}});
                    setHasChanges(true);
                  }}
                  className="w-full h-1 bg-matte-silver-muted/20 appearance-none cursor-pointer accent-matte-silver"
                />
              </div>
              <div>
                <label className="text-[10px] uppercase tracking-widest text-matte-silver-muted block mb-4">Sensitivity_Mode</label>
                <div className="flex gap-px bg-matte-silver-muted/10 border border-matte-silver-muted/10">
                  {["Low", "Medium", "High"].map((level) => (
                    <button
                      key={level}
                      onClick={() => {
                        setSettings({...settings, detection: {...settings.detection, anomalySensitivity: level as any}});
                        setHasChanges(true);
                      }}
                      className={`flex-1 py-3 text-[10px] uppercase tracking-widest transition-all ${
                        settings.detection.anomalySensitivity === level
                          ? "bg-matte-silver/10 text-matte-white"
                          : "bg-matte-black text-matte-silver-muted hover:text-matte-silver"
                      }`}
                    >
                      {level}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Alerts */}
          <div className="bg-matte-black p-8">
            <div className="flex items-center gap-4 mb-8">
              <Bell className="w-4 h-4 text-matte-silver" />
              <h2 className="text-[10px] uppercase tracking-[0.3em] text-matte-white font-bold">Signal Propagation</h2>
            </div>
            <div className="space-y-6">
              {[
                { label: "UI_NOTIFICATIONS", key: "notifyUI" },
                { label: "EMAIL_DISPATCH", key: "notifyEmail" },
              ].map((item) => (
                <div key={item.key} className="flex items-center justify-between p-4 border border-matte-silver-muted/5">
                  <span className="text-[10px] uppercase tracking-widest text-matte-silver-muted">{item.label}</span>
                  <button
                    onClick={() => {
                      setSettings({...settings, alerts: {...settings.alerts, [item.key]: !settings.alerts[item.key as keyof SettingsState['alerts']]}});
                      setHasChanges(true);
                    }}
                    className={`w-12 h-6 border transition-all relative ${
                      settings.alerts[item.key as keyof SettingsState['alerts']] ? "border-emerald-500/50 bg-emerald-500/10" : "border-matte-silver-muted/20"
                    }`}
                  >
                    <div className={`absolute top-1 w-4 h-4 transition-all ${
                      settings.alerts[item.key as keyof SettingsState['alerts']] ? "right-1 bg-emerald-500" : "left-1 bg-matte-silver-muted/40"
                    }`} />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Model */}
          <div className="bg-matte-black p-8">
            <div className="flex items-center gap-4 mb-8">
              <Cpu className="w-4 h-4 text-matte-silver" />
              <h2 className="text-[10px] uppercase tracking-[0.3em] text-matte-white font-bold">Neural Core</h2>
            </div>
            <div className="p-6 border border-matte-silver-muted/10">
              <p className="text-[9px] uppercase tracking-widest text-matte-silver-muted mb-2">Active_Engine</p>
              <p className="text-sm font-light text-matte-white mb-4 lowercase">{settings.model.modelType}</p>
              <p className="text-[9px] uppercase tracking-widest text-matte-silver-muted mb-2">Last_Synchronized</p>
              <p className="text-sm font-light text-matte-white lowercase">{settings.model.lastTrained}</p>
              <button className="mt-8 w-full py-4 border border-matte-silver-muted/20 text-[10px] uppercase tracking-[0.3em] text-matte-silver-muted hover:text-matte-white hover:border-matte-silver transition-all">
                FORCE_RECALIBRATION
              </button>
            </div>
          </div>

          {/* System */}
          <div className="bg-matte-black p-8">
            <div className="flex items-center gap-4 mb-8">
              <GitBranch className="w-4 h-4 text-matte-silver" />
              <h2 className="text-[10px] uppercase tracking-[0.3em] text-matte-white font-bold">Network Link</h2>
            </div>
            <div className="space-y-6">
               <div className="p-6 border border-matte-silver-muted/10">
                <p className="text-[9px] uppercase tracking-widest text-matte-silver-muted mb-2">Remote_Endpoint</p>
                <p className="text-sm font-mono text-matte-silver lowercase">{settings.system.backendUrl}</p>
                <div className="flex items-center gap-3 mt-6">
                  <div className="w-2 h-2 rounded-full bg-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.4)]" />
                  <span className="text-[10px] uppercase tracking-widest text-emerald-500 font-bold">LINK_ESTABLISHED</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </Layout>
  );
};