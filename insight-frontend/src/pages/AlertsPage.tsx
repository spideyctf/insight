import React, { useState, useEffect, useMemo } from "react";
import { AlertTriangle, Search, ShieldAlert, Crosshair, ChevronDown, ChevronUp, Terminal, Sparkles } from "lucide-react";
import { Layout } from "../components/Layout";
import api from "../api/client";

interface Alert {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  timestamp: string;
  message: string;
  device_id: string;
  user?: string;
  simple_explanation?: string;
}

interface AlertsPageProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

const getSeverityColor = (severity: string) => {
  switch (severity) {
    case "CRITICAL": return "text-red-500 border-red-500/20 bg-red-500/5";
    case "HIGH": return "text-orange-500 border-orange-500/20 bg-orange-500/5";
    case "MEDIUM": return "text-amber-500 border-amber-500/20 bg-amber-500/5";
    default: return "text-emerald-500 border-emerald-500/20 bg-emerald-500/5";
  }
};

export const AlertsPage: React.FC<AlertsPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedSeverities, setSelectedSeverities] = useState<string[]>(["CRITICAL", "HIGH", "MEDIUM"]);
  const [searchText, setSearchText] = useState("");
  const [expandedId, setExpandedId] = useState<number | null>(null);

  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        const response = await api.getAlerts(100, undefined, true);
        const logData: any[] = Array.isArray(response.data) ? response.data : [];

        const generated = logData
          .map(l => ({
            severity: l.severity,
            timestamp: l.timestamp,
            message: l.message,
            device_id: l.device_id,
            user: l.user,
            simple_explanation: l.simple_explanation || l.message
          }))
          .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

        setAlerts(generated);
      } catch (e) {
        console.error("Failed to fetch alerts:", e);
      } finally {
        setLoading(false);
      }
    };

    fetchAlerts();
    const interval = setInterval(fetchAlerts, 30000); // Slower interval since explanations are server-side
    return () => clearInterval(interval);
  }, []);

  const filtered = useMemo(() => {
    return alerts.filter(a => {
      if (!selectedSeverities.includes(a.severity)) return false;
      if (searchText) {
        const s = searchText.toLowerCase();
        return (
          a.message.toLowerCase().includes(s) || 
          a.simple_explanation?.toLowerCase().includes(s) ||
          a.device_id.toLowerCase().includes(s)
        );
      }
      return true;
    });
  }, [alerts, selectedSeverities, searchText]);

  const stats = {
    critical: alerts.filter(a => a.severity === "CRITICAL").length,
    high: alerts.filter(a => a.severity === "HIGH").length,
    medium: alerts.filter(a => a.severity === "MEDIUM").length
  };

  return (
    <Layout currentPage={currentPage} onPageChange={onPageChange} notificationCount={stats.critical}>
      <div className="space-y-12 pb-20">
        <div className="flex justify-between items-end">
          <div>
            <h1 className="text-5xl font-light tracking-tighter text-matte-white lowercase">Threat Intelligence</h1>
            <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted mt-4 font-mono">
              Active Countermeasures & AI-Translated Signal Stream
            </p>
          </div>
          <div className="flex items-center gap-3 px-4 py-2 border border-matte-silver/10 bg-matte-silver/5">
            <Sparkles className="w-3 h-3 text-matte-silver" />
            <span className="text-[9px] uppercase tracking-widest text-matte-silver font-bold">Explainer_Agent_Active</span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-px bg-matte-silver-muted/5 border border-matte-silver-muted/5">
          <div className="bg-matte-black p-8 group overflow-hidden relative">
            <div className="absolute top-0 right-0 p-4 opacity-5 group-hover:opacity-10 transition-opacity">
              <ShieldAlert className="w-24 h-24 text-red-500" />
            </div>
            <p className="text-[9px] uppercase tracking-[0.3em] text-red-500/70 mb-3 font-semibold">Priority_Zero</p>
            <p className="text-4xl font-light text-red-500 tracking-tighter">{stats.critical}</p>
            <p className="text-[10px] text-matte-silver-muted mt-2 lowercase font-mono">Immediate containment required</p>
          </div>
          <div className="bg-matte-black p-8 group overflow-hidden relative">
             <div className="absolute top-0 right-0 p-4 opacity-5 group-hover:opacity-10 transition-opacity">
              <AlertTriangle className="w-24 h-24 text-orange-500" />
            </div>
            <p className="text-[9px] uppercase tracking-[0.3em] text-orange-500/70 mb-3 font-semibold">Priority_One</p>
            <p className="text-4xl font-light text-orange-500 tracking-tighter">{stats.high}</p>
            <p className="text-[10px] text-matte-silver-muted mt-2 lowercase font-mono">Elevated risk trajectory detected</p>
          </div>
          <div className="bg-matte-black p-8 group overflow-hidden relative">
             <div className="absolute top-0 right-0 p-4 opacity-5 group-hover:opacity-10 transition-opacity">
              <Crosshair className="w-24 h-24 text-amber-500" />
            </div>
            <p className="text-[9px] uppercase tracking-[0.3em] text-amber-500/70 mb-3 font-semibold">Priority_Two</p>
            <p className="text-4xl font-light text-amber-500 tracking-tighter">{stats.medium}</p>
            <p className="text-[10px] text-matte-silver-muted mt-2 lowercase font-mono">Anomalous pattern verification</p>
          </div>
        </div>

        <div className="space-y-6">
          <div className="relative group">
            <Search className="absolute left-6 top-1/2 transform -translate-y-1/2 w-4 h-4 text-matte-silver-muted group-focus-within:text-matte-silver transition-colors" />
            <input
              type="text"
              placeholder="Filter by agent explanation or signal metadata..."
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              className="w-full pl-14 pr-6 py-5 bg-matte-black border border-matte-silver-muted/10 text-matte-white placeholder-matte-silver-muted/40 focus:outline-none focus:border-matte-silver/30 transition-all text-sm font-light tracking-wide uppercase"
            />
          </div>

          <div className="flex items-center gap-4">
            <span className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold">Protocol_Filter:</span>
            <div className="flex gap-px bg-matte-silver-muted/10 border border-matte-silver-muted/10">
              {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                <button
                  key={s}
                  onClick={() => {
                    setSelectedSeverities(p => p.includes(s) ? p.filter(x => x !== s) : [...p, s]);
                  }}
                  className={`px-4 py-2 text-[10px] uppercase tracking-widest transition-all ${
                    selectedSeverities.includes(s)
                      ? getSeverityColor(s)
                      : "bg-matte-black text-matte-silver-muted hover:text-matte-silver"
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="space-y-px bg-matte-silver-muted/5 border border-matte-silver-muted/5">
          {loading ? (
            <div className="bg-matte-black p-20 flex justify-center">
              <div className="w-10 h-[1px] bg-matte-silver/20 animate-pulse" />
            </div>
          ) : filtered.length === 0 ? (
            <div className="bg-matte-black p-20 text-center text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted">
              Zero active signals match current parameters
            </div>
          ) : (
            filtered.map((alert, i) => (
              <div key={i} className="bg-matte-black transition-all">
                <div 
                  className="p-8 group hover:bg-matte-silver/[0.02] cursor-pointer flex items-start justify-between gap-12"
                  onClick={() => setExpandedId(expandedId === i ? null : i)}
                >
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-6 mb-4">
                      <span className={`px-4 py-1 text-[9px] font-bold border ${getSeverityColor(alert.severity)}`}>
                        {alert.severity}
                      </span>
                      <span className="text-[10px] font-mono text-matte-silver-muted uppercase tracking-widest">
                        [{new Date(alert.timestamp).toLocaleTimeString()}]
                      </span>
                      <span className="text-[10px] font-mono text-matte-silver-muted/40 lowercase">ID_{alert.device_id}</span>
                    </div>
                    
                    <h3 className="text-xl font-light text-matte-white tracking-wide leading-relaxed group-hover:text-white transition-colors">
                      {alert.simple_explanation}
                    </h3>

                    <div className="mt-4 flex gap-8">
                       <div className="flex items-center gap-2">
                          <span className="text-[9px] uppercase tracking-widest text-matte-silver-muted">Target_Origin:</span>
                          <span className="text-[10px] text-matte-silver font-mono lowercase">{alert.device_id}</span>
                       </div>
                       <div className="flex items-center gap-2 ml-auto">
                          <span className="text-[9px] uppercase tracking-widest text-matte-silver-muted">
                            {expandedId === i ? "Hide Meta" : "View Meta"}
                          </span>
                          {expandedId === i ? <ChevronUp className="w-3 h-3 text-matte-silver-muted" /> : <ChevronDown className="w-3 h-3 text-matte-silver-muted" />}
                       </div>
                    </div>
                  </div>
                </div>
                
                {expandedId === i && (
                  <div className="px-8 pb-8 animate-in fade-in slide-in-from-top-2 duration-300">
                    <div className="bg-matte-black border border-matte-silver-muted/10 p-6 flex flex-col gap-4">
                      <div className="flex items-center gap-3">
                        <Terminal className="w-3 h-3 text-matte-silver-muted" />
                        <span className="text-[9px] uppercase tracking-[0.2em] text-matte-silver-muted font-bold font-mono">Telemetry_Raw_Buffer:</span>
                      </div>
                      <code className="text-[11px] font-mono text-matte-silver/80 bg-black/40 p-4 break-all leading-relaxed border-l-2 border-matte-silver/30">
                        {alert.message}
                      </code>
                      <div className="flex gap-4">
                        <button className="flex-1 py-3 border border-matte-silver-muted/20 text-[9px] font-bold uppercase tracking-[0.3em] text-matte-silver/60 hover:text-matte-black hover:bg-matte-silver hover:border-matte-silver transition-all">
                          Copy_Log_Hash
                        </button>
                        <button className="flex-1 py-3 border border-red-500/20 text-[9px] font-bold uppercase tracking-[0.3em] text-red-500 hover:text-white hover:bg-red-500 transition-all">
                          Lock_Account
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </Layout>
  );
};