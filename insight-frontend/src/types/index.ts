/**
 * Type definitions for InSight XAI Dashboard
 */

export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface LogEntry {
  id: string;
  timestamp: string;
  user_id: string;
  device_id: string;
  source: string;
  action: string;
  resource: string;
  status: string;
  severity: SeverityLevel;
  risk_score: number;
  intent_classification: string;
  is_anomaly: boolean;
  details?: Record<string, unknown>;
}

export interface AlertData {
  id: string;
  timestamp: string;
  severity: SeverityLevel;
  message: string;
  affectedUsers: number;
  status: "ACTIVE" | "RESOLVED";
}

export interface RiskUser {
  user_id: string;
  risk_score: number;
  risk_level: SeverityLevel;
  intent_classification: string;
  anomalyCount: number;
  lastActivity: string;
}

export interface DashboardStats {
  totalLogs: number;
  criticalAlerts: number;
  highRiskUsers: number;
  activeAnomalies: number;
  avgRiskScore: number;
  detectionRate: number;
}

export interface RiskDistribution {
  level: SeverityLevel;
  count: number;
  percentage: number;
}

export interface ActivityTimepoint {
  timestamp: string;
  logs: number;
  alerts: number;
  anomalies: number;
}

export interface Device {
  device_id: string;
  ip: string;
  os: string;
  status: "online" | "offline";
  risk_score: number;
  log_count: number;
  last_seen: string;
  xai_details?: {
    intent_label: string;
    intent_confidence: number;
    anomaly_score: number;
    anomaly_label: string;
    explanations: string[];
  };
}

export interface LogFilters {
  severity?: SeverityLevel[];
  timeRange?: {
    start: string;
    end: string;
  };
  searchQuery?: string;
  isAnomaly?: boolean;
}

export interface PaginationMeta {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface ApiResponse<T> {
  data: T;
  success: boolean;
  message?: string;
  meta?: PaginationMeta;
}

export interface Device {
  device_id: string;
  device_type: string;
  status: "online" | "offline";
  lastSeen: string;
  riskLevel: SeverityLevel;
}
