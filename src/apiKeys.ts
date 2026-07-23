/**
 * @fileoverview Client for tenant API key management at `/api/v1/keys`.
 *
 * Responsibilities: create/list/get/update/revoke/rotate/validate pipeline API
 * keys for the authenticated tenant session.
 * Boundaries: requires JWT `bearerToken` (fail-closed) — pipeline API keys
 * cannot manage other keys. Secret values appear only once on create/rotate.
 * System interactions: `fetch` → Cloy API; auth via `auth.resolveAuthHeaders`;
 * errors via {@link ApiKeysApiError} / {@link CloyApiError}.
 *
 * @packageDocumentation
 * @module ApiKeys
 */

import { CloyApiError, SDK_VERSION } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  (globalThis.crypto || require("crypto").webcrypto).getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** API key metadata (secret value is never returned after creation). */
export interface ApiKey {
  /** Key record ID */
  id: string;
  /** Display name */
  name: string;
  /** Optional description */
  description?: string;
  /** Key type */
  keyType: string;
  /** Deployment environment */
  environment: string;
  /** Key status */
  status: string;
  /** Visible key prefix */
  keyPrefix: string;
  /** Granted permissions */
  permissions: string[];
  /** Granted scopes */
  scopes?: string[];
  /** Allowed source IPs/CIDRs */
  allowedIps?: string[];
  /** Per-minute rate limit */
  rateLimit?: number;
  /** Daily request limit */
  dailyLimit?: number;
  /** ISO expiry timestamp */
  expiresAt?: string | null;
  /** ISO last-used timestamp */
  lastUsedAt?: string | null;
  /** ISO creation timestamp */
  createdAt: string;
}

/** Request body for creating an API key. */
export interface CreateApiKeyRequest {
  /** Display name */
  name: string;
  /** Optional description */
  description?: string;
  /** Key type */
  keyType?: string;
  /** Deployment environment */
  environment?: string;
  /** Granted permissions */
  permissions?: string[];
  /** Granted scopes */
  scopes?: string[];
  /** Allowed source IPs/CIDRs */
  allowedIps?: string[];
  /** Per-minute rate limit */
  rateLimit?: number;
  /** Daily request limit */
  dailyLimit?: number;
  /** Expiry in days */
  expiresInDays?: number;
}

/** Response when creating an API key (includes full key once). */
export interface CreateApiKeyResponse extends ApiKey {
  /** Full API key — shown only once */
  fullKey: string;
  /** Human-readable status message */
  message?: string;
}

/** Request body for updating an API key. */
export interface UpdateApiKeyRequest {
  /** Display name */
  name?: string;
  /** Optional description */
  description?: string;
  /** Granted permissions */
  permissions?: string[];
  /** Granted scopes */
  scopes?: string[];
  /** Allowed source IPs/CIDRs */
  allowedIps?: string[];
  /** Per-minute rate limit */
  rateLimit?: number;
  /** Daily request limit */
  dailyLimit?: number;
  /** ISO expiry timestamp */
  expiresAt?: string | null;
}

/**
 * Error returned by the API Keys API.
 */
export class ApiKeysApiError extends CloyApiError {}

/**
 * Client for tenant API key management.
 *
 * Requires JWT bearer auth from an authenticated session.
 *
 * @example
 * ```typescript
 * const keys = new ApiKeysClient({ bearerToken: "jwt..." });
 * const created = await keys.createKey({ name: "ci-deploy" });
 * ```
 */
export class ApiKeysClient {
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
      throw new Error("ApiKeysClient requires bearerToken (JWT)");
    }
    this.auth = config;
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
    let url = `${this.baseUrl}/api/v1/keys${path}`;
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
        let resp: Response;
        try {
          resp = await fetch(url, {
            method,
            headers,
            body: body ? JSON.stringify(body) : undefined,
            signal: ctrl.signal,
          });
        } catch (err: unknown) {
          const reason = err instanceof Error ? err.message : String(err);
          // eslint-disable-next-line no-console -- SDK has no logger dependency
          console.error(`[cloy-sdk] ApiKeysClient: network error on ${method} ${path}:`, reason);
          throw err instanceof Error ? err : new Error(reason);
        }

        if (!RETRY_STATUSES.has(resp.status)) {
          let json: Record<string, unknown>;
          try {
            json = (await resp.json()) as Record<string, unknown>;
          } catch (err: unknown) {
            const reason = err instanceof Error ? err.message : String(err);
            // eslint-disable-next-line no-console -- SDK has no logger dependency
            console.error(`[cloy-sdk] ApiKeysClient: failed to parse response for ${method} ${path}:`, reason);
            throw new ApiKeysApiError(
              `Invalid JSON response (${resp.status}): ${reason}`,
              resp.status,
            );
          }
          if (!resp.ok) {
            const detail = json?.detail;
            const detailMsg =
              detail && typeof detail === "object"
                ? String((detail as Record<string, unknown>).message ?? detail)
                : detail;
            throw new ApiKeysApiError(
              String(detailMsg ?? json?.message ?? resp.statusText),
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new ApiKeysApiError(
            `Server error (${resp.status}) after ${MAX_RETRIES} retries`,
            resp.status,
            {},
          );
          // eslint-disable-next-line no-console -- SDK has no logger dependency
          console.error(`[cloy-sdk] ApiKeysClient: ${lastErr.message}`);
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
   * @param request - Key creation parameters
   * @returns Created key including the full secret once
   */
  async createKey(request: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
    return this.request("POST", "", request);
  }

  /**
   * @param includeRevoked - Include revoked keys in the response
   * @returns All API keys for the current user
   */
  async listKeys(includeRevoked = false): Promise<{ keys: ApiKey[]; total?: number }> {
    const query = includeRevoked ? { includeRevoked: "true" } : undefined;
    return this.request("GET", "", undefined, query);
  }

  /**
   * @param keyId - Key record ID
   * @returns Key metadata
   */
  async getKey(keyId: string): Promise<ApiKey> {
    return this.request("GET", `/${keyId}`);
  }

  /**
   * @param keyId - Key record ID
   * @param request - Fields to update
   * @returns Updated key metadata
   */
  async updateKey(keyId: string, request: UpdateApiKeyRequest): Promise<ApiKey> {
    return this.request("PATCH", `/${keyId}`, request);
  }

  /**
   * @param keyId - Key record ID
   */
  async revokeKey(keyId: string): Promise<{ message?: string }> {
    return this.request("DELETE", `/${keyId}`);
  }

  /**
   * @param keyId - Key record ID
   * @returns New key including the full secret once
   */
  async rotateKey(keyId: string): Promise<CreateApiKeyResponse> {
    return this.request("POST", `/${keyId}/rotate`);
  }

  /**
   * Validate an API key via the backend contract (`apiKey` query param).
   *
   * Callers must not log the full request URL — the key is transmitted as a
   * query parameter per `POST /api/v1/keys/validate`.
   *
   * @param apiKey - API key value to validate
   * @returns Validation result
   * @throws {Error} When apiKey is empty
   */
  async validateKey(apiKey: string): Promise<{ valid: boolean; keyPrefix?: string }> {
    const key = apiKey?.trim();
    if (!key) throw new Error("apiKey is required for validateKey");
    return this.request("POST", "/validate", undefined, { apiKey: key });
  }
}
