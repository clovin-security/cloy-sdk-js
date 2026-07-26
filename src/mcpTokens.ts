/**
 * @fileoverview Client for MCP token management at `/api/v1/integrations/mcp-tokens`.
 *
 * @packageDocumentation
 * @module McpTokens
 */

import { CloyApiError } from "./errors";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/**
 * Generate a cryptographically random URL-safe token.
 *
 * @param bytes - Number of random bytes to encode
 * @returns URL-safe base64 string
 * @throws {Error} When Web Crypto API is unavailable
 */
function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random unavailable: Web Crypto API required");
  }
  cryptoApi.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/**
 * Sleep for the given duration.
 *
 * @param ms - Duration in milliseconds
 */
async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** MCP token deployment environment. */
export type McpEnvironment = "production" | "staging" | "development";

/** MCP token lifecycle status. */
export type McpTokenStatus = "active" | "revoked" | "expired";

/** A valid MCP scope returned from the scopes endpoint. */
export interface McpScope {
  /** Scope identifier */
  scope: string;
  /** Human-readable description */
  description: string;
}

/** MCP token metadata (secret value is never returned after creation). */
export interface McpToken {
  /** Token record ID */
  id: string;
  /** Display name */
  name: string;
  /** Visible token prefix */
  tokenPrefix: string;
  /** Granted scopes */
  scopes: string[];
  /** Deployment environment */
  environment: McpEnvironment;
  /** Per-minute rate limit */
  rateLimit: number;
  /** Daily request limit */
  dailyLimit: number;
  /** Token status */
  status: McpTokenStatus;
  /** ISO expiry timestamp */
  expiresAt: string | null;
  /** ISO last-used timestamp */
  lastUsedAt: string | null;
  /** ISO creation timestamp */
  createdAt: string;
  /** ISO update timestamp */
  updatedAt: string;
  /** Creator user ID */
  createdBy: string | null;
}

/** Request body for creating an MCP token. */
export interface CreateMcpTokenRequest {
  /** Display name */
  name: string;
  /** Granted scopes */
  scopes: string[];
  /** Deployment environment */
  environment?: McpEnvironment;
  /** Per-minute rate limit */
  rateLimit?: number;
  /** Daily request limit */
  dailyLimit?: number;
  /** Expiry in days */
  expiresInDays?: number | null;
}

/** Response when creating an MCP token (includes raw token once). */
export interface CreateMcpTokenResponse extends McpToken {
  /** Full `cloy_mcp_*` token — shown only once */
  rawToken: string;
  /** Human-readable status message */
  message: string;
}

/** Response when rotating an MCP token. */
export interface RotateMcpTokenResponse extends CreateMcpTokenResponse {}

/**
 * Error returned by the MCP Tokens API.
 */
export class McpTokensApiError extends CloyApiError {}

/**
 * Client for MCP token management.
 *
 * Requires JWT bearer auth from an organization admin session.
 *
 * @example
 * ```typescript
 * const tokens = new McpTokensClient({ bearerToken: "jwt..." });
 * const created = await tokens.createToken({
 *   name: "cursor",
 *   scopes: ["tools:execute"],
 * });
 * ```
 */
export class McpTokensClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  /**
   * @param config - Authentication and configuration options
   * @throws {Error} When bearerToken is not provided
   */
  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken?.trim()) {
      throw new Error("McpTokensClient requires bearerToken (JWT)");
    }
    this.auth = { ...config, bearerToken: config.bearerToken.trim() };
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  /**
   * @returns The last X-Cloy-Request-Id header value
   */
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

  /**
   * @returns Whether MCP is enabled for the tenant
   */
  async getStatus(): Promise<{ enabled: boolean }> {
    return this.request("GET", "/enabled");
  }

  /**
   * @param enabled - Whether MCP should be enabled
   * @returns Updated MCP status
   */
  async setStatus(enabled: boolean): Promise<{ enabled: boolean; message?: string }> {
    return this.request("PUT", "/enabled", { enabled });
  }

  /**
   * @returns Valid MCP scopes
   */
  async listScopes(): Promise<{ scopes: McpScope[] }> {
    return this.request("GET", "/scopes");
  }

  /**
   * @returns All MCP tokens for the tenant
   */
  async listTokens(): Promise<{ tokens: McpToken[]; total: number }> {
    return this.request("GET", "");
  }

  /**
   * @param tokenId - Token record ID
   * @returns Token metadata
   */
  async getToken(tokenId: string): Promise<McpToken> {
    return this.request("GET", `/${tokenId}`);
  }

  /**
   * @param request - Token creation parameters
   * @returns Created token including the raw secret once
   * @throws {McpTokensApiError} When the API omits the raw token
   */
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

  /**
   * @param tokenId - Token record ID
   */
  async revokeToken(tokenId: string): Promise<{ message?: string }> {
    return this.request("DELETE", `/${tokenId}`);
  }

  /**
   * @param tokenId - Token record ID
   * @returns New token including the raw secret once
   * @throws {McpTokensApiError} When the API omits the raw token
   */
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

  /**
   * Revoke all active MCP tokens for the tenant.
   */
  async revokeAll(): Promise<{ revoked: number; message?: string }> {
    return this.request("POST", "/revoke-all", {});
  }
}
