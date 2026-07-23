/**
 * @fileoverview Enterprise infrastructure connectors client
 * (`/api/v1/integrations/enterprise-infra`).
 *
 * Responsibilities: catalog, credential save/remove, connectivity test, scan
 * trigger/history, and aggregate health for cloud/identity/CI/CD connectors.
 * Boundaries: does not store secrets locally — credentials are POSTed to the
 * API (encrypted per tenant server-side). Auth is JWT bearer only (fail-closed).
 * System interactions: `fetch` → Cloy API; auth headers via `auth.resolveAuthHeaders`;
 * errors via {@link EnterpriseInfraApiError} / {@link CloyApiError}.
 *
 * @packageDocumentation
 * @module EnterpriseInfra
 */

import { CloyApiError, SDK_VERSION } from "./client";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

/** An infrastructure connector definition. */
export interface InfraConnector {
  /** Unique connector identifier */
  id: string;
  /** Human-readable name */
  name: string;
  /** Platform category (e.g., "cloud", "identity", "cicd") */
  category: string;
  /** Description of the connector's capabilities */
  description: string;
  /** JSON Schema for connector configuration */
  configSchema: Record<string, unknown>;
  /** List of supported capabilities */
  capabilities: string[];
  /** URL to documentation */
  docsUrl?: string;
}

/** Connection status for an infrastructure connector. */
export interface InfraConnectorStatus {
  /** The connector ID */
  connectorId: string;
  /** Whether the connector is currently connected */
  connected: boolean;
  /** ISO timestamp of last connectivity test */
  lastTestedAt?: string;
  /** ISO timestamp of last security scan */
  lastScanAt?: string;
  /** Number of scans performed */
  scanCount: number;
  /** Error message if the connector has an issue */
  error?: string;
}

/** Result of an infrastructure security scan. */
export interface InfraScanResult {
  /** Unique scan identifier */
  scanId: string;
  /** The connector ID that performed the scan */
  connectorId: string;
  /** Current scan status */
  status: "running" | "completed" | "failed";
  /** Number of findings discovered */
  findingsCount?: number;
  /** Scan findings (populated on completion) */
  findings?: Record<string, unknown>[];
  /** ISO timestamp when the scan started */
  startedAt: string;
  /** ISO timestamp when the scan completed */
  completedAt?: string;
  /** Error message if the scan failed */
  error?: string;
}

/**
 * Error returned by the Enterprise Infrastructure API.
 *
 * Extends CloyApiError for consistent error handling across the SDK.
 */
export class EnterpriseInfraApiError extends CloyApiError {}

/**
 * Client for enterprise infrastructure integration connectors.
 *
 * Manages connections to cloud providers, identity systems, CI/CD pipelines,
 * container registries, secret managers, and other enterprise infrastructure
 * for automated security scanning and compliance assessments.
 *
 * @remarks
 * Auth via bearer token. Connector credentials are stored encrypted per tenant.
 *
 * @example
 * ```typescript
 * const infra = new EnterpriseInfraClient({ bearerToken: "jwt..." });
 * const { categories } = await infra.listCategories();
 * ```
 */
export class EnterpriseInfraClient {
  private token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;

  /**
   * Create a new EnterpriseInfraClient.
   *
   * @param config - Configuration options
   * @param config.bearerToken - Bearer token for API auth
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @throws {Error} When bearerToken is not provided
   */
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

  /**
   * Update the bearer token used for API requests.
   *
   * @param token - The new bearer token
   * @throws {Error} When token is empty or whitespace-only
   */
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

  /**
   * List all infrastructure integration categories.
   *
   * @returns A list of available category names
   * @throws {EnterpriseInfraApiError} When the API returns an error
   *
   * @example
   * const { categories } = await infra.listCategories();
   */
  async listCategories(): Promise<{ categories: string[] }> {
    return this.request("GET", "/categories");
  }

  /**
   * List all available infrastructure connectors, optionally filtered by category.
   *
   * @param options - Optional filter parameters
   * @param options.category - Filter by category
   * @returns A list of connectors with total count
   * @throws {EnterpriseInfraApiError} When the API returns an error
   */
  async listConnectors(options?: {
    category?: string;
  }): Promise<{ connectors: InfraConnector[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.category) q.category = options.category;
    return this.request("GET", "/connectors", undefined, q);
  }

  /**
   * Get details for a specific infrastructure connector.
   *
   * @param connectorId - The connector ID
   * @returns The connector definition including config schema
   * @throws {EnterpriseInfraApiError} When the API returns an error
   */
  async getConnector(connectorId: string): Promise<InfraConnector> {
    return this.request("GET", `/connectors/${connectorId}`);
  }

  /**
   * Save or update credentials for an infrastructure connector.
   *
   * Credentials are encrypted per tenant.
   *
   * @param connectorId - The connector ID
   * @param credentials - Connector-specific credentials and configuration
   * @returns The connection status after saving
   * @throws {EnterpriseInfraApiError} When the API returns an error
   */
  async saveConnector(
    connectorId: string,
    credentials: Record<string, unknown>,
  ): Promise<InfraConnectorStatus> {
    return this.request("POST", `/connectors/${connectorId}`, { credentials });
  }

  /**
   * Remove stored credentials for a connector.
   *
   * @param connectorId - The connector ID to remove
   * @throws {EnterpriseInfraApiError} When the API returns an error
   */
  async removeConnector(connectorId: string): Promise<void> {
    await this.request("DELETE", `/connectors/${connectorId}`);
  }

  /**
   * Test connectivity and authentication for a configured connector.
   *
   * @param connectorId - The connector ID to test
   * @returns Test result with latency and permission checks
   * @throws {EnterpriseInfraApiError} When the API returns an error
   *
   * @example
   * const result = await infra.testConnector("aws_conn");
   * console.log(result.success, result.permissions);
   */
  async testConnector(connectorId: string): Promise<{
    success: boolean;
    latencyMs?: number;
    permissions?: Record<string, boolean>;
    error?: string;
  }> {
    return this.request("POST", `/connectors/${connectorId}/test`);
  }

  /**
   * Trigger a security scan for the connected infrastructure.
   *
   * Returns immediately with a scan ID; use getScanHistory to poll results.
   *
   * @param connectorId - The connector ID to scan
   * @param options - Optional scan parameters
   * @returns The scan result with scan ID and initial status
   * @throws {EnterpriseInfraApiError} When the API returns an error
   *
   * @example
   * const scan = await infra.triggerScan("aws_conn", { region: "us-east-1" });
   */
  async triggerScan(
    connectorId: string,
    options?: Record<string, unknown>,
  ): Promise<InfraScanResult> {
    return this.request("POST", `/connectors/${connectorId}/scan`, options ?? {});
  }

  /**
   * Get scan history for a connector.
   *
   * @param connectorId - The connector ID
   * @param limit - Maximum scans to return (default: 20)
   * @returns A list of scan results with total count
   * @throws {EnterpriseInfraApiError} When the API returns an error
   */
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

  /**
   * Get aggregate health status for all configured connectors.
   *
   * @returns Health summary with counts and per-connector status
   * @throws {EnterpriseInfraApiError} When the API returns an error
   */
  async getHealth(): Promise<{
    healthy: number;
    degraded: number;
    offline: number;
    connectors: InfraConnectorStatus[];
  }> {
    return this.request("GET", "/health");
  }
}
