
import { sdkHeaders } from "./sdkInfo";
import { CloyApiError } from "./client";
import type { CloyAuthConfig } from "./types";
import { assertSessionCredential, resolveAuthHeaders } from "./auth";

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

export interface ApiKey {
  id: string;
  name: string;
  description?: string;
  keyType: string;
  environment: string;
  status: string;
  keyPrefix: string;
  permissions: string[];
  scopes?: string[];
  allowedIps?: string[];
  rateLimit?: number;
  dailyLimit?: number;
  expiresAt?: string | null;
  lastUsedAt?: string | null;
  createdAt: string;
}

export interface CreateApiKeyRequest {
  name: string;
  description?: string;
  keyType?: string;
  environment?: string;
  permissions?: string[];
  scopes?: string[];
  allowedIps?: string[];
  rateLimit?: number;
  dailyLimit?: number;
  expiresInDays?: number;
}

export interface CreateApiKeyResponse extends ApiKey {
  fullKey: string;
  message?: string;
}

export interface UpdateApiKeyRequest {
  name?: string;
  description?: string;
  permissions?: string[];
  scopes?: string[];
  allowedIps?: string[];
  rateLimit?: number;
  dailyLimit?: number;
  expiresAt?: string | null;
}

export class ApiKeysApiError extends CloyApiError {}

export class ApiKeysClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken?.trim()) {
      throw new Error("ApiKeysClient requires bearerToken (JWT)");
    }
    assertSessionCredential("ApiKeysClient", config.bearerToken);
    this.auth = config;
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
    let url = `${this.baseUrl}/api/v1/keys${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      ...resolveAuthHeaders(this.auth),
      "Content-Type": "application/json",
      ...sdkHeaders(),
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

  async createKey(request: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
    return this.request("POST", "", request);
  }

  async listKeys(includeRevoked = false): Promise<{ keys: ApiKey[]; total?: number }> {
    const query = includeRevoked ? { includeRevoked: "true" } : undefined;
    return this.request("GET", "", undefined, query);
  }

  async getKey(keyId: string): Promise<ApiKey> {
    return this.request("GET", `/${keyId}`);
  }

  async updateKey(keyId: string, request: UpdateApiKeyRequest): Promise<ApiKey> {
    return this.request("PATCH", `/${keyId}`, request);
  }

  async revokeKey(keyId: string): Promise<{ message?: string }> {
    return this.request("DELETE", `/${keyId}`);
  }

  async rotateKey(keyId: string): Promise<CreateApiKeyResponse> {
    return this.request("POST", `/${keyId}/rotate`);
  }

  async validateKey(apiKey: string): Promise<{ valid: boolean; keyPrefix?: string }> {
    const key = apiKey?.trim();
    if (!key) throw new Error("apiKey is required for validateKey");
    return this.request("POST", "/validate", undefined, { apiKey: key });
  }
}
