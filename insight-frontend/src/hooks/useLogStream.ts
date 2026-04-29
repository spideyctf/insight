import { useState, useEffect, useRef, useCallback } from "react";

interface Log {
  source: string;
  message: string;
  timestamp: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  logfile?: string;
  device_id: string;
  hostname?: string;
  event_id?: number;
  user?: string;
  extra?: Record<string, unknown>;
}

interface UseLogStreamOptions {
  deviceId?: string;
  source?: string;
  severity?: string;
  enabled?: boolean;
}

interface UseLogStreamState {
  logs: Log[];
  isConnected: boolean;
  error: string | null;
  totalReceived: number;
}

const API_URL = process.env.REACT_APP_API_URL || "http://localhost:8000";

/**
 * Custom hook for real-time log streaming via Server-Sent Events
 */
export function useLogStream(options: UseLogStreamOptions = {}): UseLogStreamState {
  const { deviceId, source, severity, enabled = true } = options;
  const [state, setState] = useState<UseLogStreamState>({
    logs: [],
    isConnected: false,
    error: null,
    totalReceived: 0,
  });

  const eventSourceRef = useRef<EventSource | null>(null);
  const seenLogsRef = useRef<Set<string>>(new Set());
  const maxLogsRef = useRef<number>(10000); // Keep max 10k logs in memory

  const getLogKey = useCallback((log: Log): string => {
    return `${log.device_id}-${log.timestamp}-${log.source}-${log.event_id || ""}-${log.severity}`;
  }, []);

  useEffect(() => {
    if (!enabled) return;

    const connectStream = () => {
      try {
        // Build URL with query parameters
        const params = new URLSearchParams();
        if (deviceId) params.append("device_id", deviceId);
        if (source) params.append("source", source);
        if (severity) params.append("severity", severity);

        const url = `${API_URL}/api/logs/stream?${params.toString()}`;
        const eventSource = new EventSource(url);

        eventSourceRef.current = eventSource;
        seenLogsRef.current.clear();

        eventSource.onopen = () => {
          setState((prev) => ({
            ...prev,
            isConnected: true,
            error: null,
          }));
        };

        eventSource.onmessage = (event: MessageEvent) => {
          try {
            const data = JSON.parse(event.data);

            // Handle special message types
            if (data.type === "connected") {
              console.log("Log stream connected:", data.message);
              return;
            }

            if (data.type === "error") {
              setState((prev) => ({
                ...prev,
                error: data.message,
              }));
              return;
            }

            // Handle actual log entries
            if (data.timestamp && data.device_id) {
              const logKey = getLogKey(data as Log);

              if (!seenLogsRef.current.has(logKey)) {
                seenLogsRef.current.add(logKey);

                setState((prev) => {
                  let newLogs = [data as Log, ...prev.logs];

                  // Keep only latest maxLogs entries
                  if (newLogs.length > maxLogsRef.current) {
                    newLogs = newLogs.slice(0, maxLogsRef.current);
                  }

                  return {
                    ...prev,
                    logs: newLogs,
                    totalReceived: prev.totalReceived + 1,
                  };
                });
              }
            }
          } catch (error) {
            console.error("Error parsing log event:", error);
          }
        };

        eventSource.onerror = (event: Event) => {
          console.error("EventSource error:", event);
          setState((prev) => ({
            ...prev,
            isConnected: false,
            error: "Connection lost - reconnecting...",
          }));

          // Attempt to reconnect after 3 seconds
          setTimeout(() => {
            if (enabled) {
              connectStream();
            }
          }, 3000);
        };
      } catch (error) {
        setState((prev) => ({
          ...prev,
          isConnected: false,
          error: error instanceof Error ? error.message : "Failed to connect",
        }));
      }
    };

    connectStream();

    // Cleanup on unmount
    return () => {
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
    };
  }, [enabled, deviceId, source, severity, getLogKey]);

  return state;
}
