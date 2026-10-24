
import { CloyApiError } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

export interface SiemStatus {
  platform: string;
  connected: boolean;
  version?: string;
  capabilities: string[];
  clusterHealth?: string;
  lastActivityAt?: string;
}

export interface ElasticsearchRule {
  ruleId: string;
  name: string;
  description?: string;
  query: string;
  index: string;
  severity: string;
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface WazuhAlert {
  id: string;
  level: number;
  description: string;
  agentId?: string;
  agentName?: string;
  ruleId?: string;
  timestamp: string;
  fullLog?: string;
}

export class SiemApiError extends CloyApiError {}

export class SiemClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;

  constructor(config: CloyAuthConfig) {
    if (!config.apiKey && !config.bearerToken) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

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


  async getStatus(): Promise<{ platforms: SiemStatus[] }> {
    return this.request("GET", "/status");
  }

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


  async elasticsearchSearch(req: {
    index: string;
    query: Record<string, unknown>;
    size?: number;
    from?: number;
    sort?: Record<string, unknown>[];
  }): Promise<{ hits: Record<string, unknown>[]; total: number; took: number }> {
    return this.request("POST", "/elasticsearch/search", req);
  }

  async listIndices(): Promise<{
    indices: Array<{ name: string; health: string; docsCount: number; size: string }>;
  }> {
    return this.request("GET", "/elasticsearch/indices");
  }

  async createIndex(
    indexName: string,
    mapping?: Record<string, unknown>,
  ): Promise<{ acknowledged: boolean; index: string }> {
    return this.request("POST", "/elasticsearch/create-index", {
      indexName,
      mapping,
    });
  }

  async deleteIndex(indexName: string): Promise<{ acknowledged: boolean }> {
    return this.request("DELETE", `/elasticsearch/index/${indexName}`);
  }

  async getClusterStats(): Promise<Record<string, unknown>> {
    return this.request("GET", "/elasticsearch/cluster-stats");
  }


  async listRules(options?: {
    active?: boolean;
  }): Promise<{ rules: ElasticsearchRule[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.active !== undefined) q.active = String(options.active);
    return this.request("GET", "/elasticsearch/rules", undefined, q);
  }

  async getRule(ruleId: string): Promise<ElasticsearchRule> {
    return this.request("GET", `/elasticsearch/rules/${ruleId}`);
  }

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

  async deleteRule(ruleId: string): Promise<void> {
    await this.request("DELETE", `/elasticsearch/rules/${ruleId}`);
  }

  async activateRule(ruleId: string): Promise<ElasticsearchRule> {
    return this.request("POST", `/elasticsearch/rules/${ruleId}/activate`);
  }

  async deactivateRule(ruleId: string): Promise<ElasticsearchRule> {
    return this.request("POST", `/elasticsearch/rules/${ruleId}/deactivate`);
  }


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

  async listWazuhAgents(options?: {
    status?: string;
    limit?: number;
  }): Promise<{ agents: Record<string, unknown>[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.status) q.status = options.status;
    if (options?.limit) q.limit = String(options.limit);
    return this.request("GET", "/wazuh/agents", undefined, q);
  }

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
