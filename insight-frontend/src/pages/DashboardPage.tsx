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
      <div className="flex items-end justify-between mb-12">
        <div className="space-y-1">
          <h1 className="text-sm font-medium text-matte-white uppercase tracking-[0.4em]">Internal Intelligence</h1>
          <p className="text-[10px] text-matte-silver-muted uppercase tracking-widest font-light">
            Anomalous behavior & threat monitoring system
          </p>
        </div>
        <button
          onClick={handleRefresh}
          disabled={statsLoading}
          className="flex items-center gap-3 px-6 py-2 bg-matte-dark text-matte-silver hover:text-matte-white border border-matte-silver-muted/20 hover:border-matte-silver/50 transition-all text-[10px] uppercase tracking-widest leading-none"
          title="Refresh dataset"
        >
          <RefreshCw className={`w-3 h-3 ${statsLoading ? "animate-spin" : ""}`} />
          Refresh Dataset
        </button>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-12">
        <StatCard
          title="Telemetry Units"
          value={stats?.totalLogs ? stats.totalLogs.toLocaleString() : "—"}
          icon={<Activity />}
          status="normal"
          trend={{
            percentage: 5,
            isPositive: true,
          }}
        />

        <StatCard
          title="Critical Anomalies"
          value={stats?.criticalAlerts || 0}
          icon={<AlertTriangle />}
          status={stats && stats.criticalAlerts > 0 ? "critical" : "normal"}
          trend={{
            percentage: 2,
            isPositive: stats ? stats.criticalAlerts > 0 : false,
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
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 mb-12">
        {/* Risk Distribution Pie Chart */}
        <div className="bg-matte-dark/30 border border-matte-silver-muted/10 p-8">
          <h2 className="text-[10px] font-medium text-matte-silver-muted mb-8 uppercase tracking-[0.4em]">
            Threat Distribution
          </h2>
          <RiskDistributionChart
            data={riskDistribution || []}
            isLoading={riskLoading}
          />
        </div>

        {/* Activity Timeline Line Chart */}
        <div className="bg-matte-dark/30 border border-matte-silver-muted/10 p-8">
          <h2 className="text-[10px] font-medium text-matte-silver-muted mb-8 uppercase tracking-[0.4em]">
            Temporal Intel (24H)
          </h2>
          <ActivityTimeline data={activityData || []} isLoading={activityLoading} />
        </div>
      </div>

      {/* High-Risk Users Table */}
      <div className="bg-matte-dark/30 border border-matte-silver-muted/10 p-8 mb-12">
        <h2 className="text-[10px] font-medium text-matte-silver-muted mb-10 flex items-center gap-3 uppercase tracking-[0.4em]">
          Target Surveillance
        </h2>
        <HighRiskUsers data={riskUsers || []} isLoading={usersLoading} />
      </div>

      {/* Loading Overlay Indicator */}
      {(statsLoading || riskLoading || activityLoading || usersLoading) && (
        <div className="fixed bottom-10 right-10 flex items-center gap-4 px-6 py-3 bg-matte-dark border border-matte-silver-muted/20 text-[9px] text-matte-silver-muted uppercase tracking-[0.3em]">
          <div className="w-1.5 h-1.5 bg-matte-silver rounded-full animate-pulse"></div>
          Synchronizing Dataset
        </div>
      )}
    </Layout>
  );
};
