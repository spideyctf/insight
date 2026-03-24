import React from "react";
import { TrendingUp, TrendingDown } from "lucide-react";

export interface StatCardProps {
  title: string;
  value: string | number;
  icon: React.ReactNode;
  trend?: {
    percentage: number;
    isPositive: boolean;
  };
  status?: "critical" | "high" | "medium" | "low" | "normal";
  onClick?: () => void;
}

const statusColors = {
  critical: "bg-gradient-to-br from-red-500/15 to-red-600/5 border-red-500/40 text-red-400 shadow-lg shadow-red-500/40",
  high: "bg-gradient-to-br from-orange-500/15 to-orange-600/5 border-orange-500/40 text-orange-400 shadow-lg shadow-orange-500/40",
  medium: "bg-gradient-to-br from-amber-500/15 to-amber-600/5 border-amber-500/40 text-amber-400 shadow-lg shadow-amber-500/40",
  low: "bg-gradient-to-br from-emerald-500/15 to-emerald-600/5 border-emerald-500/40 text-emerald-400 shadow-lg shadow-emerald-500/40",
  normal: "bg-gradient-to-br from-cyan-500/15 to-cyan-600/5 border-cyan-500/40 text-cyan-400 shadow-lg shadow-cyan-500/40",
};

const statusIconBg = {
  critical: "bg-gradient-to-br from-red-500/30 to-red-500/10 shadow-lg shadow-red-500/40",
  high: "bg-gradient-to-br from-orange-500/30 to-orange-500/10 shadow-lg shadow-orange-500/40",
  medium: "bg-gradient-to-br from-amber-500/30 to-amber-500/10 shadow-lg shadow-amber-500/40",
  low: "bg-gradient-to-br from-emerald-500/30 to-emerald-500/10 shadow-lg shadow-emerald-500/40",
  normal: "bg-gradient-to-br from-cyan-500/30 to-cyan-500/10 shadow-lg shadow-cyan-500/40",
};

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  icon,
  trend,
  status = "normal",
  onClick,
}) => {
  return (
    <div
      onClick={onClick}
      className={`relative p-6 rounded-xl border backdrop-blur-md overflow-hidden group transition-all duration-300 min-h-[180px] flex flex-col justify-between ${
        statusColors[status]
      } ${
        onClick
          ? "cursor-pointer hover:scale-105 hover:shadow-2xl hover:border-opacity-100"
          : "hover:border-opacity-70"
      }`}
    >
      {/* Animated gradient background on hover */}
      {onClick && (
        <div className="absolute inset-0 bg-gradient-to-br from-white/5 to-transparent opacity-0 group-hover:opacity-100 transition-opacity duration-300 pointer-events-none" />
      )}

      <div className="relative z-10">
        <div className="flex items-start justify-between mb-4">
          <div>
            <p className="text-xs font-semibold text-cyan-300/80 mb-2 uppercase tracking-wider">{title}</p>
            <h3 className="text-3xl font-bold text-white">{value}</h3>
          </div>
          <div className={`p-3 rounded-xl ${statusIconBg[status]} transition-all duration-300 group-hover:scale-110 group-hover:shadow-xl`}>
            {icon}
          </div>
        </div>

        {trend && (
          <div className="flex items-center gap-2 pt-3 border-t border-white/10">
            <div
              className={`flex items-center gap-1 text-xs font-semibold ${
                trend.isPositive ? "text-red-400" : "text-emerald-400"
              }`}
            >
              {trend.isPositive ? (
                <TrendingUp className="w-3 h-3" />
              ) : (
                <TrendingDown className="w-3 h-3" />
              )}
              {Math.abs(trend.percentage)}%
            </div>
            <span className="text-xs text-slate-500">from last 24h</span>
          </div>
        )}
      </div>
    </div>
  );
};
