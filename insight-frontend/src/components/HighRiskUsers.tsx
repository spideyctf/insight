import React, { useMemo } from "react";
import { RiskUser } from "../types/index";

interface HighRiskUsersProps {
  data: RiskUser[];
  isLoading?: boolean;
  onUserClick?: (userId: string) => void;
}

const getSeverityStyles = (level: string) => {
  switch (level) {
    case "CRITICAL":
      return "text-red-500 border-red-500/20";
    case "HIGH":
      return "text-orange-500 border-orange-500/20";
    case "MEDIUM":
      return "text-amber-500 border-amber-500/20";
    case "LOW":
      return "text-emerald-500 border-emerald-500/20";
    default:
      return "text-matte-silver-muted border-matte-silver-muted/20";
  }
};

export const HighRiskUsers: React.FC<HighRiskUsersProps> = ({
  data,
  isLoading,
  onUserClick,
}) => {
  const sortedData = useMemo(() => {
    return [...data]
      .filter(u => u.user_id !== null && u.user_id !== undefined)
      .sort((a, b) => b.risk_score - a.risk_score);
  }, [data]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="w-10 h-[1px] bg-matte-silver/20 animate-pulse"></div>
      </div>
    );
  }

  if (!sortedData.length) {
    return (
      <div className="flex flex-col items-center justify-center h-96 border border-matte-silver-muted/10">
        <p className="text-[10px] uppercase tracking-[0.4em] text-matte-silver-muted font-light">Zero High Risk Targets</p>
      </div>
    );
  }

  return (
    <div className="w-full">
      <table className="w-full border-collapse">
        <thead>
          <tr className="border-b border-matte-silver-muted/10">
            <th className="pb-4 text-left text-[10px] uppercase tracking-[0.3em] font-medium text-matte-silver-muted px-4">Entity Identity</th>
            <th className="pb-4 text-left text-[10px] uppercase tracking-[0.3em] font-medium text-matte-silver-muted px-4">Threat Score</th>
            <th className="pb-4 text-left text-[10px] uppercase tracking-[0.3em] font-medium text-matte-silver-muted px-4">Clearance</th>
          </tr>
        </thead>
        <tbody>
          {sortedData.map((user, index) => (
            <tr
              key={user.user_id}
              onClick={() => onUserClick?.(user.user_id)}
              className={`group border-b border-matte-silver-muted/5 transition-all duration-300 ${
                onUserClick ? "cursor-pointer hover:bg-matte-silver/5" : ""
              }`}
            >
              <td className="py-6 px-4">
                <div className="flex items-center gap-4">
                  <div className={`w-1 h-1 rounded-full ${index === 0 ? 'bg-red-500 animate-pulse' : 'bg-matte-silver-muted'}`} />
                  <span className="text-sm font-light text-matte-white tracking-tight lowercase">
                    {user.user_id}
                  </span>
                  {index === 0 && (
                    <span className="text-[8px] uppercase tracking-[0.2em] px-2 py-0.5 border border-red-500/30 text-red-500 font-bold ml-2">
                       Primary
                    </span>
                  )}
                </div>
              </td>
              <td className="py-6 px-4">
                <div className="flex items-baseline gap-1">
                  <span className={`text-xl font-light tracking-tighter ${getSeverityStyles(user.risk_level).split(' ')[0]}`}>
                    {Math.round(user.risk_score)}
                  </span>
                  <span className="text-[9px] text-matte-silver-muted uppercase tracking-tighter opacity-50">/100</span>
                </div>
              </td>
              <td className="py-6 px-4">
                <div className={`inline-block px-3 py-1 border text-[9px] uppercase tracking-[0.2em] font-bold ${getSeverityStyles(user.risk_level)}`}>
                  {user.risk_level}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};