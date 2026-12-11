
import { sdkHeaders } from "./sdkInfo";
import { CloyApiError } from "./client";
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

/** One route set per category: `/api/v1/integrations/{category}/…`. */
export const CONNECTOR_CATEGORIES = [
  "app-security",
  "backup-storage",
  "cicd",
  "collaboration",
  "config-mgmt",
  "container-registry",
  "container-security",
  "dlp",
  "email-security",
  "endpoint-security",
  "firewall-waf",
  "iam",
  "mdm",
  "sase",
  "secret-management",
  "servers",
  "servers-databases-compliance",
  "siem",
  "soar",
  "soar-cnapp-vm",
  "threat-intel",
  "ticketing",
  "virtualization",
  "vpn",
  "vulnerability-management",
] as const;
export type ConnectorCategory = (typeof CONNECTOR_CATEGORIES)[number];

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
    let url = `${this.baseUrl}/api/v1/integrations${path}`;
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
    return { categories: [...CONNECTOR_CATEGORIES] };
  }

  async listConnectors(category: ConnectorCategory): Promise<{ connectors: InfraConnector[]; total: number }> {
    return this.request("GET", `/${category}/connectors`);
  }

  async getConnector(category: ConnectorCategory, connectorId: string): Promise<InfraConnector> {
    return this.request("GET", `/${category}/connectors/${connectorId}`);
  }

  async saveConnector(
    category: ConnectorCategory,
    connectorId: string,
    credentials: Record<string, unknown>,
  ): Promise<InfraConnectorStatus> {
    return this.request("POST", `/${category}/connectors/${connectorId}`, { credentials });
  }

  async removeConnector(category: ConnectorCategory, connectorId: string): Promise<void> {
    await this.request("DELETE", `/${category}/connectors/${connectorId}`);
  }

  /** Most categories test the credentials you pass (the route requires a body); `collaboration` tests the stored ones. */
  async testConnector(
    category: ConnectorCategory,
    connectorId: string,
    credentials?: Record<string, unknown>,
  ): Promise<{
    success: boolean;
    message?: string;
    latencyMs?: number;
  }> {
    return this.request("POST", `/${category}/connectors/${connectorId}/test`, { credentials: credentials ?? {} });
  }

  /** Only categories with a scan route accept it (today: `collaboration`). */
  async triggerScan(
    category: ConnectorCategory,
    connectorId: string,
    options?: Record<string, unknown>,
  ): Promise<InfraScanResult> {
    return this.request("POST", `/${category}/connectors/${connectorId}/scan`, options ?? {});
  }

  async getScanHistory(
    category: ConnectorCategory,
    connectorId: string,
    options?: { limit?: number },
  ): Promise<{ scans: InfraScanResult[]; total: number }> {
    return this.request("GET", `/${category}/connectors/${connectorId}/audit-history`, undefined, {
      limit: String(options?.limit ?? 20),
    });
  }

  async getHealth(category: ConnectorCategory): Promise<{
    healthy: number;
    degraded: number;
    offline: number;
  }> {
    return this.request("GET", `/${category}/health`);
  }
}
