import React, { useMemo } from "react";
import {
  PieChart,
  Pie,
  Cell,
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
  CRITICAL: "#ef4444", 
  HIGH: "#f97316",     
  MEDIUM: "#f59e0b",   
  LOW: "#10b981",      
};

const CustomTooltip = (props: TooltipProps<number, string>) => {
  if (!props.active || !props.payload || props.payload.length === 0) {
    return null;
  }

  const data = props.payload[0].payload as RiskDistribution;

  return (
    <div className="bg-matte-dark border border-matte-silver-muted/30 p-4 shadow-2xl">
      <p className="text-[10px] text-matte-silver-muted uppercase tracking-[0.2em] mb-1">{data.level} SEGMENT</p>
      <p className="text-sm font-light text-matte-white tracking-tight">
        {data.count} <span className="text-[10px] text-matte-silver-muted uppercase ml-1">Observations</span>
      </p>
      <p className="text-[10px] text-matte-silver-muted uppercase tracking-tighter mt-1">
        {data.percentage.toFixed(1)}% OF TOTAL POPULATION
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
        <div className="w-10 h-[1px] bg-matte-silver/30 animate-pulse"></div>
      </div>
    );
  }

  if (!chartData.length) {
    return (
      <div className="h-80 flex items-center justify-center text-[10px] uppercase tracking-[0.3em] font-light text-matte-silver-muted">
        Zero Intelligence Data
      </div>
    );
  }

  return (
    <div className="w-full h-80 relative">
      <ResponsiveContainer width="100%" height={"100%"}>
        <PieChart>
          <Pie
            data={chartData}
            cx="50%"
            cy="50%"
            innerRadius={65}
            outerRadius={95}
            stroke="none"
            dataKey="value"
            paddingAngle={3}
          >
            {chartData.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.fill} className="opacity-80 hover:opacity-100 transition-opacity duration-300" />
            ))}
          </Pie>
          <Tooltip content={<CustomTooltip />} cursor={{ fill: 'transparent' }} />
        </PieChart>
      </ResponsiveContainer>
      
      <div className="absolute bottom-[-10px] left-0 right-0 flex justify-center gap-6">
        {chartData.map((item) => (
          <div key={item.level} className="flex items-center gap-2">
            <div className="w-1.5 h-1.5" style={{ backgroundColor: item.fill }} />
            <span className="text-[9px] uppercase tracking-[0.2em] font-medium text-matte-silver-muted">{item.level}</span>
          </div>
        ))}
      </div>
    </div>
  );
};