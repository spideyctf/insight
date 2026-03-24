import React, { useMemo } from "react";
import {
  Activity,
  Users,
  AlertTriangle,
  TrendingUp,
  RefreshCw,
} from "lucide-react";
import { Layout } from "../components/Layout";
import { StatCard } from "../components/StatCard";
import { RiskDistributionChart } from "../components/RiskDistributionChart";
import { ActivityTimeline } from "../components/ActivityTimeline";
import { HighRiskUsers } from "../components/HighRiskUsers";
import {
  useDashboardStats,
  useRiskDistribution,
  useActivityTimeline,
  useHighRiskUsers,
  useRefreshInterval,
} from "../hooks/index";
import { TopbarFilters } from "../components/Topbar";

interface DashboardPageProps {
  currentPage: string;
  onPageChange: (page: string) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({
  currentPage,
  onPageChange,
}) => {
  const { data: stats, isLoading: statsLoading, refetch: refetchStats } =
    useDashboardStats();
  const { data: riskDistribution, isLoading: riskLoading } =
    useRiskDistribution();
  const { data: activityData, isLoading: activityLoading } =
    useActivityTimeline(24);
  const { data: riskUsers, isLoading: usersLoading } = useHighRiskUsers(5);

  // Auto-refresh dashboard every 3 seconds for real-time feel with remote agent data
  useRefreshInterval(refetchStats, 3000);

  const notificationCount = useMemo(() => {
    return stats?.criticalAlerts || 0;
  }, [stats]);

  const handleFilterChange = (filters: TopbarFilters) => {
    // TODO: Apply filters to dashboard
    console.log("Filters updated:", filters);
  };

  const handleRefresh = () => {
    refetchStats();
  };

  return (
    <Layout
      currentPage={currentPage}
      onPageChange={onPageChange}
      onFilterChange={handleFilterChange}
      notificationCount={notificationCount}
    >
      {/* Dashboard Header */}
      <div className="flex items-center justify-between mb-8 animate-fadeIn">
        <div>
          <h1 className="text-4xl font-bold text-white mb-2">Dashboard</h1>
          <p className="text-slate-400">
            Real-time insights into insider threat activity
          </p>
        </div>
        <button
          onClick={handleRefresh}
          disabled={statsLoading}
          className="flex items-center gap-2 px-5 py-2.5 bg-gradient-to-r from-cyan-500/30 to-cyan-600/10 hover:from-cyan-500/40 hover:to-cyan-600/20 text-cyan-400 hover:text-cyan-300 rounded-lg border border-cyan-500/40 hover:border-cyan-500/60 transition-all duration-200 shadow-lg shadow-cyan-500/40 hover:shadow-cyan-500/60 disabled:opacity-50 disabled:cursor-not-allowed group"
          title="Refresh data"
        >
          <RefreshCw className={`w-4 h-4 group-hover:text-cyan-300 transition-colors ${statsLoading ? "animate-spin" : "group-hover:scale-110 transition-transform"}`} />
          Refresh
        </button>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
        <StatCard
          title="Total Logs"
          value={stats?.totalLogs ? stats.totalLogs.toLocaleString() : "—"}
          icon={<Activity className="w-6 h-6" />}
          status="normal"
          trend={{
            percentage: 5,
            isPositive: true,
          }}
        />

        <StatCard
          title="Critical Alerts"
          value={stats?.criticalAlerts || 0}
          icon={<AlertTriangle className="w-6 h-6" />}
          status={stats && stats.criticalAlerts > 0 ? "critical" : "normal"}
          trend={{
            percentage: 2,
            isPositive: stats && stats.criticalAlerts > 0,
          }}
        />

        <StatCard
          title="High-Risk Users"
          value={stats?.highRiskUsers || 0}
          icon={<Users className="w-6 h-6" />}
          status={
            stats
              ? stats.highRiskUsers > 5
                ? "high"
                : stats.highRiskUsers > 0
                  ? "medium"
                  : "normal"
              : "normal"
          }
        />

        <StatCard
          title="Detection Rate"
          value={(stats?.detectionRate ? stats.detectionRate.toFixed(1) : 0) + "%"}
          icon={<TrendingUp className="w-6 h-6" />}
          status="normal"
          trend={{
            percentage: 1,
            isPositive: true,
          }}
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
        {/* Risk Distribution Pie Chart */}
        <div className="bg-black-800/40 border border-cyan-500/30 rounded-lg p-6 shadow-lg shadow-cyan-500/10">
          <h2 className="text-lg font-semibold text-cyan-400 mb-4">
            Risk Distribution
          </h2>
          <RiskDistributionChart
            data={riskDistribution || []}
            isLoading={riskLoading}
          />
        </div>

        {/* Activity Timeline Line Chart */}
        <div className="bg-black-800/40 border border-cyan-500/30 rounded-lg p-6 shadow-lg shadow-cyan-500/10">
          <h2 className="text-lg font-semibold text-cyan-400 mb-4">
            Activity Timeline (24h)
          </h2>
          <ActivityTimeline data={activityData || []} isLoading={activityLoading} />
        </div>
      </div>

      {/* High-Risk Users Table */}
      <div className="bg-black-800/40 border border-cyan-500/30 rounded-lg p-6 shadow-lg shadow-cyan-500/10">
        <h2 className="text-lg font-semibold text-cyan-400 mb-6 flex items-center gap-2">
          <Users className="w-5 h-5 text-orange-400" />
          Top High-Risk Users
        </h2>
        <HighRiskUsers data={riskUsers || []} isLoading={usersLoading} />
      </div>

      {/* Loading Overlay Indicator */}
      {(statsLoading || riskLoading || activityLoading || usersLoading) && (
        <div className="fixed bottom-6 right-6 flex items-center gap-2 px-4 py-2.5 bg-black-800 border border-cyan-500/40 rounded-lg text-sm text-cyan-400 shadow-lg shadow-cyan-500/30">
          <div className="w-2 h-2 bg-cyan-400 rounded-full animate-pulse"></div>
          Updating...
        </div>
      )}
    </Layout>
  );
};
