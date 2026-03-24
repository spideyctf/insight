import React, { useMemo } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  TooltipProps,
} from "recharts";
import { ActivityTimepoint } from "../types/index";

interface ActivityTimelineProps {
  data: ActivityTimepoint[];
  isLoading?: boolean;
}

const CustomTooltip = (props: TooltipProps<number, string>) => {
  if (!props.active || !props.payload || props.payload.length === 0) {
    return null;
  }

  const dataPoint = props.payload[0]?.payload as ActivityTimepoint;

  return (
    <div className="bg-black-800 border border-cyan-500/50 rounded-lg p-3 shadow-lg shadow-cyan-500/30">
      <p className="text-xs text-cyan-400 mb-2">
        {new Date(dataPoint.timestamp).toLocaleString()}
      </p>
      {props.payload.map((entry, index) => (
        <p key={index} style={{ color: entry.color }} className="text-sm font-medium">
          {entry.name}: {entry.value}
        </p>
      ))}
    </div>
  );
};

export const ActivityTimeline: React.FC<ActivityTimelineProps> = ({ data, isLoading }) => {
  const formattedData = useMemo(() => {
    return data.map((point) => ({
      ...point,
      time: new Date(point.timestamp).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
      }),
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

  if (!formattedData.length) {
    return (
      <div className="h-80 flex items-center justify-center text-slate-500">
        No data available
      </div>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={320}>
      <LineChart data={formattedData} margin={{ top: 5, right: 30, left: 0, bottom: 5 }}>
        <CartesianGrid strokeDasharray="3 3" stroke="#444c56" />
        <XAxis
          dataKey="time"
          stroke="#444c56"
          style={{ fontSize: "12px" }}
          tick={{ fill: "#00d9ff" }}
        />
        <YAxis
          stroke="#444c56"
          style={{ fontSize: "12px" }}
          tick={{ fill: "#00d9ff" }}
        />
        <Tooltip content={<CustomTooltip />} />
        <Legend
          wrapperStyle={{ paddingTop: "20px" }}
          iconType="line"
          formatter={(value) => (
            <span style={{ fontSize: "12px", fontWeight: 500, color: "#00d9ff" }}>
              {value}
            </span>
          )}
        />
        <Line
          type="monotone"
          dataKey="logs"
          stroke="#00d9ff"
          strokeWidth={2}
          dot={false}
          isAnimationActive={false}
          name="Total Logs"
        />
        <Line
          type="monotone"
          dataKey="alerts"
          stroke="#ff6b35"
          strokeWidth={2}
          dot={false}
          isAnimationActive={false}
          name="Alerts"
        />
        <Line
          type="monotone"
          dataKey="anomalies"
          stroke="#ff1744"
          strokeWidth={2}
          dot={false}
          isAnimationActive={false}
          name="Anomalies"
        />
      </LineChart>
    </ResponsiveContainer>
  );
};
