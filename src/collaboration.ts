/**
 * @fileoverview Enterprise collaboration connectors client
 * (`/api/v1/integrations/collaboration`).
 *
 * Responsibilities: list/get connectors, save/remove credentials, connectivity
 * test, scan trigger/history, and aggregate health for messaging/ticketing
 * platforms (Slack, Teams, Jira, PagerDuty, ServiceNow, …).
 * Boundaries: does not own SIEM or enterprise-infra clients. Auth is fail-closed
 * via `auth.resolveAuthHeaders` (API key or JWT).
 * System interactions: `fetch` → Cloy API; typed errors via
 * {@link CollaborationApiError} / {@link CloyApiError}.
 *
 * @packageDocumentation
 * @module Collaboration
 */

import { CloyApiError, SDK_VERSION } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

/** A collaboration platform connector definition. */
export interface CollaborationConnector {
  /** Unique connector identifier */
  id: string;
  /** Human-readable name */
  name: string;
  /** Platform category (e.g., "messaging", "ticketing", "incident") */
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

/** Connection status for a collaboration connector. */
export interface ConnectorStatus {
  /** The connector ID */
  connectorId: string;
  /** Whether the connector is currently connected */
  connected: boolean;
  /** ISO timestamp of last connectivity test */
  lastTestedAt?: string;
  /** ISO timestamp of last security scan */
  lastScanAt?: string;
  /** Error message if the connector has an issue */
  error?: string;
}

/** Result of a security audit scan triggered via a connector. */
export interface ScanResult {
  /** The connector ID that performed the scan */
  connectorId: string;
  /** Unique scan identifier */
  scanId: string;
  /** Current scan status */
  status: "running" | "completed" | "failed";
  /** Scan findings (populated on completion) */
  findings?: Record<string, unknown>[];
  /** ISO timestamp when the scan started */
  startedAt: string;
  /** ISO timestamp when the scan completed */
  completedAt?: string;
}

/**
 * Error returned by the Collaboration API.
 *
 * Extends CloyApiError for consistent error handling across the SDK.
 */
export class CollaborationApiError extends CloyApiError {}

/**
 * Client for enterprise collaboration tool integrations.
 *
 * Manages connectors to Slack, Teams, Jira, PagerDuty, ServiceNow,
 * and other platforms for automated finding delivery and workflows.
 *
 * @remarks
 * Auth via pipeline API key or bearer token. Connector credentials
 * are stored encrypted per tenant.
 *
 * @example
 * ```typescript
 * const collab = new CollaborationClient({ bearerToken: "jwt..." });
 * const { connectors } = await collab.listConnectors();
 * ```
 */
export class CollaborationClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;

  /**
   * Create a new CollaborationClient.
   *
   * @param config - Authentication and configuration options
   * @param config.apiKey - Pipeline API key
   * @param config.bearerToken - Bearer token for JWT auth
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @throws {Error} When neither apiKey nor bearerToken is provided
   */
  constructor(config: CloyAuthConfig) {
    if (!config.apiKey?.trim() && !config.bearerToken?.trim()) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = config;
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

  /**
   * List all available collaboration connectors.
   *
   * @returns A list of available connectors with total count
   * @throws {CollaborationApiError} When the API returns an error
   *
   * @example
   * const { connectors } = await collab.listConnectors();
   */
  async listConnectors(): Promise<{
    connectors: CollaborationConnector[];
    total: number;
  }> {
    return this.request("GET", "/connectors");
  }

  /**
   * Get details for a specific collaboration connector.
   *
   * @param connectorId - The connector ID
   * @returns The connector definition including config schema
   * @throws {CollaborationApiError} When the API returns an error
   */
  async getConnector(connectorId: string): Promise<CollaborationConnector> {
    return this.request("GET", `/connectors/${connectorId}`);
  }

  /**
   * Save or update credentials/configuration for a connector.
   *
   * Credentials are stored encrypted per tenant.
   *
   * @param connectorId - The connector ID
   * @param credentials - Connector-specific credentials and configuration
   * @returns The connection status after saving
   * @throws {CollaborationApiError} When the API returns an error
   */
  async saveConnector(
    connectorId: string,
    credentials: Record<string, unknown>,
  ): Promise<ConnectorStatus> {
    return this.request("POST", `/connectors/${connectorId}`, { credentials });
  }

  /**
   * Remove stored credentials for a connector.
   *
   * @param connectorId - The connector ID to remove
   * @throws {CollaborationApiError} When the API returns an error
   */
  async removeConnector(connectorId: string): Promise<void> {
    await this.request("DELETE", `/connectors/${connectorId}`);
  }

  /**
   * Test connectivity for a configured connector.
   *
   * @param connectorId - The connector ID to test
   * @returns Test result with latency and any configuration errors
   * @throws {CollaborationApiError} When the API returns an error
   *
   * @example
   * const result = await collab.testConnector("conn_abc");
   * console.log(result.success, result.latencyMs);
   */
  async testConnector(connectorId: string): Promise<{
    success: boolean;
    latencyMs?: number;
    details?: Record<string, unknown>;
    error?: string;
  }> {
    return this.request("POST", `/connectors/${connectorId}/test`);
  }

  /**
   * Trigger a security audit scan via the connector.
   *
   * Applicable to connectors that support scanning (e.g., Jira, GitHub).
   *
   * @param connectorId - The connector ID
   * @param options - Optional scan parameters
   * @returns The scan result with scan ID and initial status
   * @throws {CollaborationApiError} When the API returns an error
   *
   * @example
   * const scan = await collab.triggerScan("jira_conn", { project: "SEC" });
   */
  async triggerScan(
    connectorId: string,
    options?: Record<string, unknown>,
  ): Promise<ScanResult> {
    return this.request("POST", `/connectors/${connectorId}/scan`, options ?? {});
  }

  /**
   * Get recent scan results for a connector.
   *
   * @param connectorId - The connector ID
   * @param limit - Maximum scans to return (default: 20)
   * @returns A list of scan results with total count
   * @throws {CollaborationApiError} When the API returns an error
   */
  async getScanHistory(
    connectorId: string,
    limit = 20,
  ): Promise<{ scans: ScanResult[]; total: number }> {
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
   * @throws {CollaborationApiError} When the API returns an error
   */
  async getHealth(): Promise<{
    healthy: number;
    degraded: number;
    offline: number;
    connectors: ConnectorStatus[];
  }> {
    return this.request("GET", "/health");
  }
}
