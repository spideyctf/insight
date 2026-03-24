import React, { useMemo } from "react";
import { AlertTriangle, TrendingUp } from "lucide-react";
import { RiskUser } from "../types/index";

interface HighRiskUsersProps {
  data: RiskUser[];
  isLoading?: boolean;
  onUserClick?: (userId: string) => void;
}

const getSeverityColor = (level: string) => {
  switch (level) {
    case "CRITICAL":
      return "text-red-500 bg-red-500/10 border-red-500/30";
    case "HIGH":
      return "text-orange-500 bg-orange-500/10 border-orange-500/30";
    case "MEDIUM":
      return "text-amber-500 bg-amber-500/10 border-amber-500/30";
    case "LOW":
      return "text-emerald-500 bg-emerald-500/10 border-emerald-500/30";
    default:
      return "text-slate-400 bg-slate-500/10 border-slate-500/30";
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
      .sort((a, b) => {
        if (b.risk_score !== a.risk_score) return b.risk_score - a.risk_score;
        return b.anomalyCount - a.anomalyCount;
      });
  }, [data]);

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="animate-spin">
          <div className="w-8 h-8 border-4 border-slate-700 border-t-cyan-400 rounded-full"></div>
        </div>
      </div>
    );
  }

  if (!sortedData.length) {
    return (
      <div className="flex flex-col items-center justify-center h-96 text-slate-500">
        <AlertTriangle className="w-12 h-12 mb-3 opacity-50" />
        <p>No high-risk users detected</p>
      </div>
    );
  }

  return (
    <div className="overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-gray-800">
              <th className="px-6 py-3 text-left text-sm font-semibold text-cyan-400">
                User ID
              </th>
              <th className="px-6 py-3 text-left text-sm font-semibold text-cyan-400">
                Risk Score
              </th>
              <th className="px-6 py-3 text-left text-sm font-semibold text-cyan-400">
                Level
              </th>
              <th className="px-6 py-3 text-left text-sm font-semibold text-cyan-400">
                Intent
              </th>
              <th className="px-6 py-3 text-left text-sm font-semibold text-cyan-400">
                Anomalies
              </th>
              <th className="px-6 py-3 text-left text-sm font-semibold text-cyan-400">
                Last Activity
              </th>
            </tr>
          </thead>
          <tbody>
            {sortedData.map((user, index) => (
              <tr
                key={user.user_id}
                onClick={() => onUserClick?.(user.user_id)}
                className={`border-b border-gray-800/50 transition-colors ${
                  onUserClick ? "hover:bg-gray-800/30 cursor-pointer" : ""
                } ${index === 0 ? "bg-red-500/5" : ""}`}
              >
                <td className="px-6 py-4 text-sm font-medium text-white">
                  {user.user_id}
                  {index === 0 && (
                    <span className="ml-2 inline-flex items-center gap-1 px-2 py-1 bg-red-500/20 text-red-400 rounded text-xs font-semibold border border-red-500/30">
                      <TrendingUp className="w-3 h-3" />
                      Top Risk
                    </span>
                  )}
                </td>
                <td className="px-6 py-4 text-sm font-semibold text-cyan-400">
                  {user.risk_score.toFixed(1)}
                </td>
                <td className="px-6 py-4 text-sm">
                  <span
                    className={`px-3 py-1 rounded-full text-xs font-semibold border ${getSeverityColor(
                      user.risk_level
                    )}`}
                  >
                    {user.risk_level}
                  </span>
                </td>
                <td className="px-6 py-4 text-sm text-slate-400">
                  {user.intent_classification}
                </td>
                <td className="px-6 py-4 text-sm text-orange-400 font-semibold">
                  {user.anomalyCount}
                </td>
                <td className="px-6 py-4 text-sm text-slate-500">
                  {new Date(user.lastActivity).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
