import React, { useMemo } from "react";
import {
  PieChart,
  Pie,
  Cell,
  Legend,
  Tooltip,
  ResponsiveContainer,
  TooltipProps,
} from "recharts";
import { RiskDistribution } from "../types/index";

interface RiskDistributionChartProps {
  data: RiskDistribution[];
  isLoading?: boolean;
}

const COLORS = {
  CRITICAL: "#ff1744",
  HIGH: "#ff6b35",
  MEDIUM: "#ffff00",
  LOW: "#00ff41",
};

const CustomTooltip = (props: TooltipProps<number, string>) => {
  if (!props.active || !props.payload || props.payload.length === 0) {
    return null;
  }

  const data = props.payload[0].payload as RiskDistribution;

  return (
    <div className="bg-black-800 border border-cyan-500/50 rounded-lg p-3 shadow-lg shadow-cyan-500/30">
      <p className="text-sm font-semibold text-cyan-400">{data.level}</p>
      <p className="text-sm text-emerald-400">
        {data.count} logs ({data.percentage.toFixed(1)}%)
      </p>
    </div>
  );
};

export const RiskDistributionChart: React.FC<RiskDistributionChartProps> = ({
  data,
  isLoading,
}) => {
  const chartData = useMemo(() => {
    return data.map((item) => ({
      ...item,
      value: item.count,
      fill: COLORS[item.level as keyof typeof COLORS],
    }));
  }, [data]);

  if (isLoading) {
    return (
      <div className="h-80 flex items-center justify-center">
        <div className="animate-spin">
          <div className="w-8 h-8 border-4 border-slate-700 border-t-cyan-400 rounded-full"></div>
        </div>
      </div>
    );
  }

  if (!chartData.length) {
    return (
      <div className="h-80 flex items-center justify-center text-slate-500">
        No data available
      </div>
    );
  }

  return (
    <div className="w-full h-80">
      <ResponsiveContainer width="100%" height={"100%"}>
        <PieChart margin={{ top: 10, right: 10, bottom: 40, left: 10 }}>
          <Pie
            data={chartData}
            cx="50%"
            cy="45%"
            labelLine={false}
            outerRadius={90}
            fill="#8884d8"
            dataKey="value"
            paddingAngle={2}
          >
            {chartData.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.fill} />
            ))}
          </Pie>
          <Tooltip content={<CustomTooltip />} />
          <Legend
            verticalAlign="bottom"
            height={36}
            wrapperStyle={{
              color: "#94a3b8",
              paddingTop: "20px",
            }}
            formatter={(value, entry) => {
              const payload = entry.payload as any;
              const percentage = payload.percentage || 0;
              return (
                <span style={{ fontSize: "13px", fontWeight: 500 }}>
                  {value} - {percentage.toFixed(1)}%
                </span>
              );
            }}
          />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
};
