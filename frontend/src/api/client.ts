/**
 * API client for InSight backend
 */

import axios, { AxiosInstance } from 'axios';
import {
  LogsQueryResponse,
  AlertData,
  RiskScoreResponse,
  Device,
  LogFilters,
} from '../types';

class InSightAPI {
  private client: AxiosInstance;

  constructor(baseURL: string = 'http://localhost:8000') {
    this.client = axios.create({
      baseURL,
      timeout: 10000,
      headers: {
        'Content-Type': 'application/json',
      },
    });
  }

  /**
   * Get logs with optional filters
   */
  async getLogs(filters?: LogFilters): Promise<LogsQueryResponse> {
    const params = {
      ...(filters?.limit && { limit: filters.limit }),
      ...(filters?.offset && { offset: filters.offset }),
      ...(filters?.device_id && { device_id: filters.device_id }),
      ...(filters?.search && { search: filters.search }),
      ...(filters?.startDate && { start_date: filters.startDate }),
      ...(filters?.endDate && { end_date: filters.endDate }),
      ...(filters?.severity?.length && { severity: filters.severity.join(',') }),
    };

    const response = await this.client.get('/api/logs', { params });
    return response.data;
  }

  /**
   * Get list of connected devices
   */
  async getDevices(): Promise<{ total_devices: number; devices: Device[] }> {
    const response = await this.client.get('/api/logs/devices');
    return response.data;
  }

  /**
   * Get logs summary statistics
   */
  async getLogsSummary(): Promise<{
    total_logs: number;
    by_device: Record<string, number>;
    by_source: Record<string, number>;
    by_severity: Record<string, number>;
  }> {
    const response = await this.client.get('/api/logs/summary');
    return response.data;
  }

  /**
   * Get alerts (HIGH and CRITICAL severity)
   */
  async getAlerts(): Promise<{ alerts: AlertData[] }> {
    const response = await this.client.get('/api/logs', {
      params: { severity: 'CRITICAL,HIGH', limit: 100 },
    });
    return { alerts: response.data.logs };
  }

  /**
   * Score a user for risk
   */
  async scoreUser(userActivityData: Record<string, any>): Promise<RiskScoreResponse> {
    const response = await this.client.post('/score', userActivityData);
    return response.data;
  }

  /**
   * Get high-risk users
   */
  async getHighRiskUsers(threshold: number = 70): Promise<{
    users: Array<{ user_id: string; risk_score: number; risk_level: string }>;
  }> {
    const response = await this.client.get('/users/high-risk', {
      params: { threshold },
    });
    return response.data;
  }

  /**
   * Health check
   */
  async healthCheck(): Promise<{ status: string }> {
    const response = await this.client.get('/health');
    return response.data;
  }
}

// Export singleton instance
export const api = new InSightAPI(process.env.REACT_APP_API_URL || 'http://localhost:8000');
export default InSightAPI;
