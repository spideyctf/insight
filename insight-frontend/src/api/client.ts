import axios, { AxiosInstance, AxiosError } from "axios";
import { LogEntry, DashboardStats, RiskDistribution, RiskUser, ActivityTimepoint, ApiResponse } from "../types/index";

const API_URL = process.env.REACT_APP_API_URL || "http://localhost:8000";

class InSightAPI {
  private client: AxiosInstance;

  constructor() {
    this.client = axios.create({
      baseURL: API_URL,
      timeout: 10000,
      headers: {
        "Content-Type": "application/json",
      },
    });

    // Add response interceptor for error handling
    this.client.interceptors.response.use(
      (response) => response,
      (error: AxiosError) => {
        console.error("API Error:", error.message);
        return Promise.reject(error);
      }
    );
  }

  /**
   * Get logs with optional filters and pagination
   */
  async getLogs(page: number = 1, limit: number = 50, filters?: Record<string, unknown>) {
    try {
      const params = {
        page,
        limit,
        ...filters,
      };
      const response = await this.client.get<ApiResponse<LogEntry[]>>("/api/logs", { params });
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get filtered alerts (HIGH/CRITICAL logs)
   */
  async getAlerts(limit: number = 100, severity?: string, includeExplanation: boolean = true) {
    try {
      const params = { limit, severity, include_explanation: includeExplanation };
      const response = await this.client.get<ApiResponse<LogEntry[]>>("/api/alerts", { params });
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get comprehensive dashboard statistics
   */
  async getDashboardStats() {
    try {
      const response = await this.client.get<ApiResponse<DashboardStats>>("/api/dashboard/stats");
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Post logs to be explained by the AI Agent
   */
  async explainLogs(logs: string[]) {
    try {
      const response = await this.client.post("/api/explain-logs", { logs });
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get risk distribution by severity level
   */
  async getRiskDistribution() {
    try {
      const response = await this.client.get<ApiResponse<RiskDistribution[]>>("/api/dashboard/risk-distribution");
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get activity timeline data
   */
  async getActivityTimeline(hours: number = 24) {
    try {
      const response = await this.client.get<ApiResponse<ActivityTimepoint[]>>("/api/dashboard/activity-timeline", {
        params: { hours },
      });
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get high-risk users
   */
  async getHighRiskUsers(limit: number = 10) {
    try {
      const response = await this.client.get<ApiResponse<RiskUser[]>>("/api/dashboard/high-risk-users", {
        params: { limit },
      });
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get detailed log information
   */
  async getLogDetail(logId: string) {
    try {
      const response = await this.client.get<ApiResponse<LogEntry>>(`/api/logs/${logId}`);
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Search logs across all fields
   */
  async searchLogs(query: string, page: number = 1, limit: number = 50) {
    try {
      const response = await this.client.get<ApiResponse<LogEntry[]>>("/api/logs/search", {
        params: { q: query, page, limit },
      });
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  /**
   * Get device list
   */
  async getDevices() {
    try {
      const response = await this.client.get("/api/devices");
      return response.data;
    } catch (error) {
      throw this.handleError(error);
    }
  }

  private handleError(error: unknown): never {
    if (axios.isAxiosError(error)) {
      const message = error.response?.data?.message || error.message || "API request failed";
      throw new Error(message);
    }
    throw error;
  }
}

export default new InSightAPI();
