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
  critical: "bg-matte-dark border-matte-silver-muted/30 text-red-500",
  high: "bg-matte-dark border-matte-silver-muted/30 text-orange-500",
  medium: "bg-matte-dark border-matte-silver-muted/30 text-amber-500",
  low: "bg-matte-dark border-matte-silver-muted/30 text-emerald-500",
  normal: "bg-matte-dark border-matte-silver-muted/30 text-matte-white",
};

const statusIconBg = {
  critical: "text-red-500 bg-red-500/5 border border-red-500/20",
  high: "text-orange-500 bg-orange-500/5 border border-orange-500/20",
  medium: "text-amber-500 bg-amber-500/5 border border-amber-500/20",
  low: "text-emerald-500 bg-emerald-500/5 border border-emerald-500/20",
  normal: "text-matte-silver bg-matte-silver/5 border border-matte-silver/20",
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
      className={`relative p-8 border transition-all duration-500 min-h-[160px] flex flex-col justify-between ${
        statusColors[status]
      } ${
        onClick
          ? "cursor-pointer hover:border-matte-silver/50"
          : "hover:border-matte-silver-muted/50"
      }`}
    >
      <div className="relative z-10">
        <div className="flex items-start justify-between mb-6">
          <div>
            <p className="text-[10px] font-medium text-matte-silver-muted mb-3 uppercase tracking-[0.4em]">{title}</p>
            <h3 className="text-4xl font-light tracking-tight text-white">{value}</h3>
          </div>
          <div className={`p-2.5 rounded-none ${statusIconBg[status]} transition-all duration-500 shadow-[0_0_15px_rgba(0,0,0,0.3)]`}>
            {React.cloneElement(icon as React.ReactElement, { className: "w-4 h-4" })}
          </div>
        </div>

        {trend && (
          <div className="flex items-center gap-3 pt-5 mt-auto border-t border-matte-silver-muted/10 opacity-60 hover:opacity-100 transition-opacity">
            <div
              className={`flex items-center gap-1.5 text-[10px] font-medium tracking-widest uppercase ${
                trend.isPositive ? "text-red-500/80" : "text-emerald-500/80"
              }`}
            >
              {trend.isPositive ? (
                <TrendingUp className="w-3 h-3" />
              ) : (
                <TrendingDown className="w-3 h-3" />
              )}
              {Math.abs(trend.percentage)}%
            </div>
            <span className="text-[9px] text-matte-silver-muted/50 uppercase tracking-[0.1em]">Metric Delta</span>
          </div>
        )}
      </div>
      {/* Premium accent line */}
      <div className={`absolute top-0 right-0 w-[2px] h-0 group-hover:h-full transition-all duration-700 bg-matte-silver/30`} />
    </div>
  );
};
