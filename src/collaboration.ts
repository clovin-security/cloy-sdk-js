
import { sdkHeaders } from "./sdkInfo";
import { CloyApiError } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

export interface CollaborationConnector {
  id: string;
  name: string;
  category: string;
  description: string;
  configSchema: Record<string, unknown>;
  capabilities: string[];
  docsUrl?: string;
}

export interface ConnectorStatus {
  connectorId: string;
  connected: boolean;
  lastTestedAt?: string;
  lastScanAt?: string;
  error?: string;
}

export interface ScanResult {
  connectorId: string;
  scanId: string;
  status: "running" | "completed" | "failed";
  findings?: Record<string, unknown>[];
  startedAt: string;
  completedAt?: string;
}

export class CollaborationApiError extends CloyApiError {}

export class CollaborationClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;

  constructor(config: CloyAuthConfig) {
    if (!config.apiKey?.trim() && !config.bearerToken?.trim()) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  setToken(token: string): void {
    const next = token?.trim();
    if (!next) throw new Error("bearerToken is required");
    this.auth = { ...this.auth, bearerToken: next };
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/integrations/collaboration${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeout);
    try {
      const resp = await fetch(url, {
        method,
        headers: {
          ...resolveAuthHeaders(this.auth),
          "Content-Type": "application/json",
          ...sdkHeaders(),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      let json: Record<string, unknown>;
      try {
        json = (await resp.json()) as Record<string, unknown>;
      } catch (err: unknown) {
        const reason = err instanceof Error ? err.message : String(err);
        // eslint-disable-next-line no-console -- SDK has no logger dependency
        console.error(`[cloy-sdk] CollaborationClient: failed to parse response for ${method} ${path}:`, reason);
        throw new CollaborationApiError(
          `Invalid JSON response (${resp.status}): ${reason}`,
          resp.status,
        );
      }
      if (!resp.ok) {
        throw new CollaborationApiError(
          String(json?.detail ?? json?.message ?? resp.statusText),
          resp.status,
          json,
        );
      }
      return (json?.data ?? json) as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async listConnectors(): Promise<{
    connectors: CollaborationConnector[];
    total: number;
  }> {
    return this.request("GET", "/connectors");
  }

  async getConnector(connectorId: string): Promise<CollaborationConnector> {
    return this.request("GET", `/connectors/${connectorId}`);
  }

  async saveConnector(
    connectorId: string,
    credentials: Record<string, unknown>,
  ): Promise<ConnectorStatus> {
    return this.request("POST", `/connectors/${connectorId}`, { credentials });
  }

  async removeConnector(connectorId: string): Promise<void> {
    await this.request("DELETE", `/connectors/${connectorId}`);
  }

  async testConnector(connectorId: string): Promise<{
    success: boolean;
    latencyMs?: number;
    details?: Record<string, unknown>;
    error?: string;
  }> {
    return this.request("POST", `/connectors/${connectorId}/test`);
  }

  async triggerScan(
    connectorId: string,
    options?: Record<string, unknown>,
  ): Promise<ScanResult> {
    return this.request("POST", `/connectors/${connectorId}/scan`, options ?? {});
  }

  async getScanHistory(
    connectorId: string,
    limit = 20,
  ): Promise<{ scans: ScanResult[]; total: number }> {
    return this.request(
      "GET",
      `/connectors/${connectorId}/audit-history`,
      undefined,
      { limit: String(limit) },
    );
  }

  async getHealth(): Promise<{
    healthy: number;
    degraded: number;
    offline: number;
    connectors: ConnectorStatus[];
  }> {
    return this.request("GET", "/health");
  }
}
