/**
 * @fileoverview SIEM integrations client (`/api/v1/integrations/siem`).
 *
 * Responsibilities: Elasticsearch/Wazuh status, search, rules, and active
 * response HTTP I/O. Boundaries: SIEM operations only — connectors live on
 * sibling connector routers; auth via `auth.ts`.
 * System interactions: `fetch` → SIEM operations router; errors as `SiemApiError`.
 *
 * @packageDocumentation
 * @module SIEM
 */

import { CloyApiError } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

/** Connection status and capabilities for a SIEM platform. */
export interface SiemStatus {
  /** Platform name (e.g., "elasticsearch", "wazuh") */
  platform: string;
  /** Whether the platform is connected */
  connected: boolean;
  /** Platform version string */
  version?: string;
  /** List of supported capabilities */
  capabilities: string[];
  /** Elasticsearch cluster health status */
  clusterHealth?: string;
  /** ISO timestamp of last activity */
  lastActivityAt?: string;
}

/** An Elasticsearch alert rule definition. */
export interface ElasticsearchRule {
  /** Unique rule identifier */
  ruleId: string;
  /** Human-readable rule name */
  name: string;
  /** Description of what the rule detects */
  description?: string;
  /** Elasticsearch query DSL */
  query: string;
  /** Target index pattern */
  index: string;
  /** Severity level assigned to matched alerts */
  severity: string;
  /** Whether the rule is active */
  active: boolean;
  /** ISO timestamp of creation */
  createdAt: string;
  /** ISO timestamp of last update */
  updatedAt: string;
}

/** A Wazuh security alert. */
export interface WazuhAlert {
  /** Unique alert identifier */
  id: string;
  /** Alert severity level (0-15) */
  level: number;
  /** Alert description */
  description: string;
  /** ID of the agent that generated the alert */
  agentId?: string;
  /** Name of the agent that generated the alert */
  agentName?: string;
  /** ID of the rule that matched */
  ruleId?: string;
  /** ISO timestamp of the alert */
  timestamp: string;
  /** Full log entry that triggered the alert */
  fullLog?: string;
}

/**
 * Error returned by the SIEM API.
 *
 * Extends CloyApiError for consistent error handling across the SDK.
 */
export class SiemApiError extends CloyApiError {}

/**
 * Client for SIEM platform operations.
 *
 * Provides unified access to Elasticsearch/Kibana and Wazuh for
 * querying security events, managing alert rules, and triggering
 * active responses.
 *
 * @remarks
 * Auth via pipeline API key or bearer token. Requires a configured
 * SIEM connector to be active for the tenant.
 *
 * @example
 * ```typescript
 * const siem = new SiemClient({ bearerToken: "jwt..." });
 * const { platforms } = await siem.getStatus();
 * ```
 */
export class SiemClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;

  /**
   * Create a new SiemClient.
   *
   * @param config - Authentication and configuration options
   * @param config.apiKey - Pipeline API key
   * @param config.bearerToken - Bearer token for JWT auth
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @throws {Error} When neither apiKey nor bearerToken is provided
   */
  constructor(config: CloyAuthConfig) {
    if (!config.apiKey && !config.bearerToken) {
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
   */
  setToken(token: string): void {
    this.auth = { ...this.auth, bearerToken: token };
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/integrations/siem${path}`;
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
          "X-Cloy-Request-Id": randomToken(16),
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      const raw = await resp.text();
      let json: Record<string, unknown> = {};
      if (raw.trim()) {
        try {
          json = JSON.parse(raw) as Record<string, unknown>;
        } catch (err: unknown) {
          const reason = err instanceof Error ? err.message : String(err);
          throw new SiemApiError(
            `SIEM response was not valid JSON (${resp.status}): ${reason}`,
            resp.status,
            raw.slice(0, 500),
          );
        }
      }
      if (!resp.ok) {
        const detail =
          (typeof json.detail === "string" && json.detail) ||
          (typeof json.message === "string" && json.message) ||
          resp.statusText ||
          `HTTP ${resp.status}`;
        throw new SiemApiError(detail, resp.status, json);
      }
      if (Object.prototype.hasOwnProperty.call(json, "data")) {
        return json.data as T;
      }
      return json as T;
    } finally {
      clearTimeout(timer);
    }
  }

  // ===========================================================================
  // STATUS + ACTIVITY
  // ===========================================================================

  /**
   * Get connection status and capabilities for all configured SIEM platforms.
   *
   * @returns Status information for each connected SIEM platform
   * @throws {SiemApiError} When the API returns an error
   *
   * @example
   * const { platforms } = await siem.getStatus();
   */
  async getStatus(): Promise<{ platforms: SiemStatus[] }> {
    return this.request("GET", "/status");
  }

  /**
   * Get recent SIEM activity log entries.
   *
   * @param options - Optional filter parameters
   * @param options.limit - Maximum entries to return
   * @param options.since - Only return events after this ISO date
   * @param options.platform - Filter by platform
   * @returns A list of activity events with total count
   * @throws {SiemApiError} When the API returns an error
   */
  async getActivity(options?: {
    limit?: number;
    since?: string;
    platform?: string;
  }): Promise<{ events: Record<string, unknown>[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.limit) q.limit = String(options.limit);
    if (options?.since) q.since = options.since;
    if (options?.platform) q.platform = options.platform;
    return this.request("GET", "/activity", undefined, q);
  }

  // ===========================================================================
  // ELASTICSEARCH
  // ===========================================================================

  /**
   * Execute a search query against Elasticsearch.
   *
   * @param req - Search parameters
   * @param req.index - Index or index pattern to search
   * @param req.query - Elasticsearch query DSL
   * @param req.size - Maximum results to return
   * @param req.from - Number of results to skip
   * @param req.sort - Sort criteria
   * @returns Search results with hit count and execution time
   * @throws {SiemApiError} When the API returns an error
   *
   * @example
   * const { hits } = await siem.elasticsearchSearch({
   *   index: "logs-*",
   *   query: { match: { "event.type": "alert" } }
   * });
   */
  async elasticsearchSearch(req: {
    index: string;
    query: Record<string, unknown>;
    size?: number;
    from?: number;
    sort?: Record<string, unknown>[];
  }): Promise<{ hits: Record<string, unknown>[]; total: number; took: number }> {
    return this.request("POST", "/elasticsearch/search", req);
  }

  /**
   * List all Elasticsearch indices.
   *
   * @returns A list of indices with health, doc count, and size
   * @throws {SiemApiError} When the API returns an error
   */
  async listIndices(): Promise<{
    indices: Array<{ name: string; health: string; docsCount: number; size: string }>;
  }> {
    return this.request("GET", "/elasticsearch/indices");
  }

  /**
   * Create a new Elasticsearch index with optional mapping.
   *
   * @param indexName - Name of the index to create
   * @param mapping - Optional index mapping definition
   * @returns Acknowledgement with the created index name
   * @throws {SiemApiError} When the API returns an error
   */
  async createIndex(
    indexName: string,
    mapping?: Record<string, unknown>,
  ): Promise<{ acknowledged: boolean; index: string }> {
    return this.request("POST", "/elasticsearch/create-index", {
      indexName,
      mapping,
    });
  }

  /**
   * Delete an Elasticsearch index.
   *
   * @param indexName - Name of the index to delete
   * @returns Acknowledgement of deletion
   * @throws {SiemApiError} When the API returns an error
   */
  async deleteIndex(indexName: string): Promise<{ acknowledged: boolean }> {
    return this.request("DELETE", `/elasticsearch/index/${indexName}`);
  }

  /**
   * Get Elasticsearch cluster health and statistics.
   *
   * @returns Cluster health and stats information
   * @throws {SiemApiError} When the API returns an error
   */
  async getClusterStats(): Promise<Record<string, unknown>> {
    return this.request("GET", "/elasticsearch/cluster-stats");
  }

  // ===========================================================================
  // ELASTICSEARCH ALERT RULES
  // ===========================================================================

  /**
   * List all Elasticsearch alert rules.
   *
   * @param options - Optional filter parameters
   * @param options.active - Filter by active/inactive status
   * @returns A list of alert rules with total count
   * @throws {SiemApiError} When the API returns an error
   */
  async listRules(options?: {
    active?: boolean;
  }): Promise<{ rules: ElasticsearchRule[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.active !== undefined) q.active = String(options.active);
    return this.request("GET", "/elasticsearch/rules", undefined, q);
  }

  /**
   * Get a specific Elasticsearch alert rule.
   *
   * @param ruleId - The rule ID
   * @returns The alert rule details
   * @throws {SiemApiError} When the API returns an error
   */
  async getRule(ruleId: string): Promise<ElasticsearchRule> {
    return this.request("GET", `/elasticsearch/rules/${ruleId}`);
  }

  /**
   * Create a new Elasticsearch alert rule.
   *
   * @param req - Rule creation parameters
   * @returns The created rule
   * @throws {SiemApiError} When the API returns an error
   */
  async createRule(req: {
    name: string;
    description?: string;
    query: string;
    index: string;
    severity: string;
    schedule?: string;
  }): Promise<ElasticsearchRule> {
    return this.request("POST", "/elasticsearch/rules", req);
  }

  /**
   * Update an existing Elasticsearch alert rule.
   *
   * @param ruleId - The rule ID to update
   * @param updates - Fields to update
   * @returns The updated rule
   * @throws {SiemApiError} When the API returns an error
   */
  async updateRule(
    ruleId: string,
    updates: Partial<{
      name: string;
      description: string;
      query: string;
      severity: string;
      schedule: string;
    }>,
  ): Promise<ElasticsearchRule> {
    return this.request("PUT", `/elasticsearch/rules/${ruleId}`, updates);
  }

  /**
   * Delete an Elasticsearch alert rule.
   *
   * @param ruleId - The rule ID to delete
   * @throws {SiemApiError} When the API returns an error
   */
  async deleteRule(ruleId: string): Promise<void> {
    await this.request("DELETE", `/elasticsearch/rules/${ruleId}`);
  }

  /**
   * Activate an Elasticsearch alert rule.
   *
   * @param ruleId - The rule ID to activate
   * @returns The activated rule
   * @throws {SiemApiError} When the API returns an error
   */
  async activateRule(ruleId: string): Promise<ElasticsearchRule> {
    return this.request("POST", `/elasticsearch/rules/${ruleId}/activate`);
  }

  /**
   * Deactivate an Elasticsearch alert rule without deleting it.
   *
   * @param ruleId - The rule ID to deactivate
   * @returns The deactivated rule
   * @throws {SiemApiError} When the API returns an error
   */
  async deactivateRule(ruleId: string): Promise<ElasticsearchRule> {
    return this.request("POST", `/elasticsearch/rules/${ruleId}/deactivate`);
  }

  // ===========================================================================
  // WAZUH
  // ===========================================================================

  /**
   * Get recent Wazuh alerts.
   *
   * @param options - Optional filter parameters
   * @param options.level - Minimum alert level (0-15)
   * @param options.agentId - Filter by agent ID
   * @param options.limit - Maximum alerts to return
   * @param options.offset - Number of alerts to skip
   * @returns A list of alerts with total count
   * @throws {SiemApiError} When the API returns an error
   */
  async getWazuhAlerts(options?: {
    level?: number;
    agentId?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ alerts: WazuhAlert[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.level !== undefined) q.level = String(options.level);
    if (options?.agentId) q.agentId = options.agentId;
    if (options?.limit) q.limit = String(options.limit);
    if (options?.offset) q.offset = String(options.offset);
    return this.request("GET", "/wazuh/alerts", undefined, q);
  }

  /**
   * List Wazuh agents.
   *
   * @param options - Optional filter parameters
   * @param options.status - Filter by agent status
   * @param options.limit - Maximum agents to return
   * @returns A list of agents with total count
   * @throws {SiemApiError} When the API returns an error
   */
  async listWazuhAgents(options?: {
    status?: string;
    limit?: number;
  }): Promise<{ agents: Record<string, unknown>[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.status) q.status = options.status;
    if (options?.limit) q.limit = String(options.limit);
    return this.request("GET", "/wazuh/agents", undefined, q);
  }

  /**
   * List Wazuh detection rules.
   *
   * @param options - Optional filter parameters
   * @param options.search - Search query for rule names/descriptions
   * @param options.level - Filter by rule level
   * @param options.limit - Maximum rules to return
   * @returns A list of rules with total count
   * @throws {SiemApiError} When the API returns an error
   */
  async listWazuhRules(options?: {
    search?: string;
    level?: number;
    limit?: number;
  }): Promise<{ rules: Record<string, unknown>[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.search) q.search = options.search;
    if (options?.level !== undefined) q.level = String(options.level);
    if (options?.limit) q.limit = String(options.limit);
    return this.request("GET", "/wazuh/rules", undefined, q);
  }

  /**
   * Trigger a Wazuh active response action on an agent.
   *
   * Active responses execute scripts on the agent (e.g., block IP, kill process).
   *
   * @param req - Active response parameters
   * @param req.agentId - The target agent ID
   * @param req.command - The active response command
   * @param req.arguments - Optional command arguments
   * @returns Whether the active response was triggered successfully
   * @throws {SiemApiError} When the API returns an error
   *
   * @example
   * await siem.triggerWazuhActiveResponse({
   *   agentId: "001",
   *   command: "block-ip",
   *   arguments: ["10.0.0.1"]
   * });
   */
  async triggerWazuhActiveResponse(req: {
    agentId: string;
    command: string;
    arguments?: string[];
  }): Promise<{ success: boolean; message?: string }> {
    return this.request("POST", "/wazuh/active-response", req);
  }
}

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  (globalThis.crypto || require("crypto").webcrypto).getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
