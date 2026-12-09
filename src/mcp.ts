
import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "1.0.0";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random unavailable: Web Crypto API required");
  }
  cryptoApi.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface McpServerInfo {
  id: string;
  name: string;
  description: string;
  category: string;
  version: string;
  capabilities: string[];
  configSchema: Record<string, unknown>;
  docsUrl?: string;
  iconUrl?: string;
}

export interface McpConnection {
  connectionId: string;
  serverId: string;
  serverName: string;
  status: "connected" | "disconnected" | "error";
  config: Record<string, unknown>;
  connectedAt?: string;
  lastPingAt?: string;
  error?: string;
}

export interface McpServerConnectRequest {
  serverId: string;
  serverName: string;
  serverUrl: string;
  credentials?: Record<string, string>;
  config?: Record<string, unknown>;
}

export class McpClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  constructor(config: CloyAuthConfig) {
    if (!config.apiKey?.trim() && !config.bearerToken?.trim()) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = {
      ...config,
      apiKey: config.apiKey?.trim() || undefined,
      bearerToken: config.bearerToken?.trim() || undefined,
    };
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
  }

  setToken(token: string): void {
    if (!token?.trim()) throw new Error("Bearer token is required");
    this.auth = { ...this.auth, bearerToken: token.trim() };
  }

  getLastRequestId(): string {
    return this._lastRequestId;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
    idempotencyKey?: string,
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/integrations/mcp-servers${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      ...resolveAuthHeaders(this.auth),
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];
    if (IDEMPOTENT_METHODS.has(method)) {
      headers["Idempotency-Key"] = idempotencyKey ?? randomToken(24);
    }

    const hookStartTime = Date.now();
    this.onRequest?.(method, path, headers);

    let delayMs = RETRY_BASE_DELAY_MS;
    let lastErr: Error = new Error("No attempts made");
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), this.timeout);
      try {
        const resp = await fetch(url, {
          method,
          headers,
          body: body ? JSON.stringify(body) : undefined,
          signal: ctrl.signal,
        });

        if (!RETRY_STATUSES.has(resp.status)) {
          this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          const json = await resp.json();
          if (!resp.ok) {
            throw new CloyApiError(
              json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new CloyApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
          this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          break;
        }

        const retryAfter = resp.headers.get("Retry-After");
        if (retryAfter && /^\d+$/.test(retryAfter.trim())) {
          delayMs = parseInt(retryAfter, 10) * 1_000;
        } else {
          delayMs = Math.min(delayMs * 2, 60_000);
        }
        await sleep(delayMs);
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastErr;
  }

  async listCatalog(options?: {
    category?: string;
    search?: string;
  }): Promise<{ servers: McpServerInfo[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.category) q.category = options.category;
    if (options?.search) q.search = options.search;
    return this.request("GET", "/catalog", undefined, q);
  }

  async listCategories(): Promise<{ categories: string[] }> {
    return this.request("GET", "/categories");
  }

  async listConnections(): Promise<{
    connections: McpConnection[];
    total: number;
  }> {
    return this.request("GET", "");
  }

  async connect(request: McpServerConnectRequest): Promise<McpConnection> {
    return this.request("POST", "", request);
  }

  async disconnect(connectionId: string): Promise<void> {
    await this.request("DELETE", `/${connectionId}`);
  }

  async testConnection(connectionId: string): Promise<{
    success: boolean;
    latencyMs?: number;
    capabilities?: string[];
    error?: string;
  }> {
    return this.request("POST", `/${connectionId}/test`);
  }
}
