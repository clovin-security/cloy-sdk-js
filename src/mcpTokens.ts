
import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { assertSessionCredential, resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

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

export type McpEnvironment = "production" | "staging" | "development";

export type McpTokenStatus = "active" | "revoked" | "expired";

export interface McpScope {
  scope: string;
  description: string;
}

export interface McpToken {
  id: string;
  name: string;
  tokenPrefix: string;
  scopes: string[];
  environment: McpEnvironment;
  rateLimit: number;
  dailyLimit: number;
  status: McpTokenStatus;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
}

export interface CreateMcpTokenRequest {
  name: string;
  scopes: string[];
  environment?: McpEnvironment;
  rateLimit?: number;
  dailyLimit?: number;
  expiresInDays?: number | null;
}

export interface CreateMcpTokenResponse extends McpToken {
  rawToken: string;
  message: string;
}

export interface RotateMcpTokenResponse extends CreateMcpTokenResponse {}

export class McpTokensApiError extends CloyApiError {}

export class McpTokensClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken?.trim()) {
      throw new Error("McpTokensClient requires bearerToken (JWT)");
    }
    assertSessionCredential("McpTokensClient", config.bearerToken);
    this.auth = { ...config, bearerToken: config.bearerToken.trim() };
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  getLastRequestId(): string {
    return this._lastRequestId;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
  ): Promise<T> {
    let url = `${this.baseUrl}/api/v1/integrations/mcp-tokens${path}`;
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
      headers["Idempotency-Key"] = randomToken(24);
    }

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
          const json = await resp.json();
          if (!resp.ok) {
            throw new McpTokensApiError(
              json?.detail?.message ?? json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new McpTokensApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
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

  async getStatus(): Promise<{ enabled: boolean }> {
    return this.request("GET", "/enabled");
  }

  async setStatus(enabled: boolean): Promise<{ enabled: boolean; message?: string }> {
    return this.request("PUT", "/enabled", { enabled });
  }

  async listScopes(): Promise<{ scopes: McpScope[] }> {
    return this.request("GET", "/scopes");
  }

  async listTokens(): Promise<{ tokens: McpToken[]; total: number }> {
    return this.request("GET", "");
  }

  async getToken(tokenId: string): Promise<McpToken> {
    return this.request("GET", `/${tokenId}`);
  }

  async createToken(request: CreateMcpTokenRequest): Promise<CreateMcpTokenResponse> {
    const data = await this.request<Record<string, unknown>>("POST", "", request);
    const rawToken = typeof data.token === "string" ? data.token : "";
    const record = data.record;
    if (!rawToken.startsWith("cloy_mcp_") || !record || typeof record !== "object") {
      throw new McpTokensApiError(
        "MCP token create response missing raw token or record",
        502,
        data,
      );
    }
    return {
      ...(record as McpToken),
      rawToken,
      message: typeof data.message === "string" ? data.message : "",
    };
  }

  async revokeToken(tokenId: string): Promise<{ message?: string }> {
    return this.request("DELETE", `/${tokenId}`);
  }

  async rotateToken(tokenId: string): Promise<RotateMcpTokenResponse> {
    const data = await this.request<Record<string, unknown>>("POST", `/${tokenId}/rotate`, {});
    const rawToken = typeof data.token === "string" ? data.token : "";
    const record = data.record;
    if (!rawToken.startsWith("cloy_mcp_") || !record || typeof record !== "object") {
      throw new McpTokensApiError(
        "MCP token rotate response missing raw token or record",
        502,
        data,
      );
    }
    return {
      ...(record as McpToken),
      rawToken,
      message: typeof data.message === "string" ? data.message : "",
    };
  }

  async revokeAll(): Promise<{ revoked: number; message?: string }> {
    return this.request("POST", "/revoke-all", {});
  }
}
