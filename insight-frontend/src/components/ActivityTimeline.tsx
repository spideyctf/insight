import React, { useMemo } from "react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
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
    <div className="bg-matte-dark border border-matte-silver-muted/30 p-4 shadow-2xl">
      <p className="text-[10px] text-matte-silver-muted uppercase tracking-[0.2em] mb-3">
        {new Date(dataPoint.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
      </p>
      {props.payload.map((entry, index) => (
        <div key={index} className="flex items-baseline gap-3">
          <span className="text-xl font-light text-matte-white tracking-tight">{entry.value}</span>
          <span className="text-[9px] uppercase tracking-widest text-matte-silver-muted">Events Detected</span>
        </div>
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
        <div className="w-12 h-[1px] bg-matte-silver/20 animate-pulse"></div>
      </div>
    );
  }

  if (!formattedData.length) {
    return (
      <div className="h-80 flex items-center justify-center text-[10px] uppercase tracking-[0.3em] font-light text-matte-silver-muted">
        No Temporal Data
      </div>
    );
  }

  return (
    <div className="w-full h-[320px] pt-4">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={formattedData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="colorLogs" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#b0b0b0" stopOpacity={0.1}/>
              <stop offset="95%" stopColor="#b0b0b0" stopOpacity={0}/>
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} stroke="#b0b0b0" strokeOpacity={0.05} />
          <XAxis
            dataKey="time"
            axisLine={false}
            tickLine={false}
            tick={{ fill: "#b0b0b0", opacity: 0.4, fontSize: 9 }}
            interval="preserveStartEnd"
          />
          <YAxis
            axisLine={false}
            tickLine={false}
            tick={{ fill: "#b0b0b0", opacity: 0.4, fontSize: 9 }}
          />
          <Tooltip content={<CustomTooltip />} cursor={{ stroke: '#b0b0b0', strokeWidth: 1, strokeOpacity: 0.2 }} />
          <Area
            type="monotone"
            dataKey="logs"
            stroke="#b0b0b0"
            strokeWidth={1.5}
            fillOpacity={1}
            fill="url(#colorLogs)"
            animationDuration={1500}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};