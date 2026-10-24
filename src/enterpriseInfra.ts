
import { CloyApiError, SDK_VERSION } from "./client";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

export interface InfraConnector {
  id: string;
  name: string;
  category: string;
  description: string;
  configSchema: Record<string, unknown>;
  capabilities: string[];
  docsUrl?: string;
}

export interface InfraConnectorStatus {
  connectorId: string;
  connected: boolean;
  lastTestedAt?: string;
  lastScanAt?: string;
  scanCount: number;
  error?: string;
}

export interface InfraScanResult {
  scanId: string;
  connectorId: string;
  status: "running" | "completed" | "failed";
  findingsCount?: number;
  findings?: Record<string, unknown>[];
  startedAt: string;
  completedAt?: string;
  error?: string;
}

export class EnterpriseInfraApiError extends CloyApiError {}

export class EnterpriseInfraClient {
  private token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;

  constructor(config: {
    bearerToken: string;
    baseUrl?: string;
    timeout?: number;
  }) {
    const token = config.bearerToken?.trim();
    if (!token) throw new Error("Bearer token is required");
    this.token = token;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  setToken(token: string): void {
    const next = token?.trim();
    if (!next) throw new Error("Bearer token is required");
    this.token = next;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/integrations/enterprise-infra${path}`;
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
          ...resolveAuthHeaders({ bearerToken: this.token }),
          "Content-Type": "application/json",
          "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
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
        console.error(`[cloy-sdk] EnterpriseInfraClient: failed to parse response for ${method} ${path}:`, reason);
        throw new EnterpriseInfraApiError(
          `Invalid JSON response (${resp.status}): ${reason}`,
          resp.status,
        );
      }
      if (!resp.ok) {
        throw new EnterpriseInfraApiError(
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

  async listCategories(): Promise<{ categories: string[] }> {
    return this.request("GET", "/categories");
  }

  async listConnectors(options?: {
    category?: string;
  }): Promise<{ connectors: InfraConnector[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.category) q.category = options.category;
    return this.request("GET", "/connectors", undefined, q);
  }

  async getConnector(connectorId: string): Promise<InfraConnector> {
    return this.request("GET", `/connectors/${connectorId}`);
  }

  async saveConnector(
    connectorId: string,
    credentials: Record<string, unknown>,
  ): Promise<InfraConnectorStatus> {
    return this.request("POST", `/connectors/${connectorId}`, { credentials });
  }

  async removeConnector(connectorId: string): Promise<void> {
    await this.request("DELETE", `/connectors/${connectorId}`);
  }

  async testConnector(connectorId: string): Promise<{
    success: boolean;
    latencyMs?: number;
    permissions?: Record<string, boolean>;
    error?: string;
  }> {
    return this.request("POST", `/connectors/${connectorId}/test`);
  }

  async triggerScan(
    connectorId: string,
    options?: Record<string, unknown>,
  ): Promise<InfraScanResult> {
    return this.request("POST", `/connectors/${connectorId}/scan`, options ?? {});
  }

  async getScanHistory(
    connectorId: string,
    limit = 20,
  ): Promise<{ scans: InfraScanResult[]; total: number }> {
    return this.request(
      "GET",
      `/connectors/${connectorId}/history`,
      undefined,
      { limit: String(limit) },
    );
  }

  async getHealth(): Promise<{
    healthy: number;
    degraded: number;
    offline: number;
    connectors: InfraConnectorStatus[];
  }> {
    return this.request("GET", "/health");
  }
}
