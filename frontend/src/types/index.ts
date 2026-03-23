/**
 * Core TypeScript types for InSight Frontend
 */

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type LogSource = 'windows_event_viewer' | 'linux_syslog' | 'journalctl' | 'application_log';

export interface RemoteLogEntry {
  id?: string;
  source: LogSource;
  message: string;
  timestamp: string;
  severity: SeverityLevel;
  logfile?: string;
  device_id?: string;
  hostname?: string;
  event_id?: number;
  user?: string;
  extra?: Record<string, any>;
}

export interface LogsQueryResponse {
  total_logs: number;
  device_id: string;
  hostname: string;
  os: string;
  logs: RemoteLogEntry[];
  timestamp: string;
}

export interface AlertData {
  id: string;
  device_id: string;
  severity: SeverityLevel;
  timestamp: string;
  message: string;
  explanation: string[];
  affected_user?: string;
  risk_score?: number;
}

export interface RiskScoreResponse {
  user_id: string;
  risk_score: number;
  risk_level: RiskLevel;
  intent: string;
  confidence: number;
  explanation: Array<{
    factor: string;
    impact: 'increases_risk' | 'decreases_risk';
    value: number;
  }>;
  timestamp: string;
}

export interface Device {
  device_id: string;
  log_count: number;
  last_update: string;
  os: string;
  hostname: string;
}

export interface DashboardStats {
  total_logs: number;
  total_devices: number;
  critical_alerts: number;
  high_risk_users: number;
}

export interface LogFilters {
  severity?: SeverityLevel[];
  device_id?: string;
  search?: string;
  startDate?: string;
  endDate?: string;
  limit?: number;
  offset?: number;
}
