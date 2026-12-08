
import { assertRestCredential } from "./auth";
import { CloyApiError } from "./errors";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";
const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

export type LlmProvider =
  | "openai"
  | "anthropic"
  | "gemini"
  | "groq"
  | "deepinfra"
  | "cerebras"
  | "openrouter"
  | "aws_bedrock"
  // Any other slug the server's provider catalogue lists (see listProviders).
  | (string & {});

export interface LlmProviderKey {
  provider: LlmProvider;
  maskedKey: string;
  enabled: boolean;
  addedAt: string;
  lastUsedAt?: string;
  model?: string;
  /** Returned by upsertKey when the server refused a tool request: tool agents will not run on it. */
  toolCallingWarning?: string;
}

export interface LlmUsageStats {
  provider: LlmProvider;
  totalTokens: number;
  totalCalls: number;
  estimatedCostUsd: number;
  avgLatencyMs: number;
  periodStart: string;
  periodEnd: string;
}

export interface LlmUsageLog {
  id: string;
  provider: LlmProvider;
  model: string;
  promptTokens: number;
  completionTokens: number;
  latencyMs: number;
  estimatedCostUsd: number;
  createdAt: string;
}

export class LlmProvidersApiError extends CloyApiError {}

export class LlmProvidersClient {
  private token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  constructor(config: {
    bearerToken: string;
    baseUrl?: string;
    timeout?: number;
  }) {
    if (!config.bearerToken?.trim()) throw new Error("Bearer token is required");
    assertRestCredential(config);
    this.token = config.bearerToken.trim();
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  setToken(token: string): void {
    if (!token?.trim()) throw new Error("Bearer token is required");
    assertRestCredential({ bearerToken: token });
    this.token = token.trim();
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
    let url = `${this.baseUrl}/api/v1/integrations/llm-providers${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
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
            throw new LlmProvidersApiError(
              json?.detail ?? json?.message ?? resp.statusText,
              resp.status,
              json,
            );
          }
          return (json?.data ?? json) as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new LlmProvidersApiError(
            `Server error (${resp.status}) after ${MAX_RETRIES} retries`,
            resp.status,
            {},
          );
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

  async listSupported(): Promise<{
    providers: Array<{
      id: LlmProvider;
      name: string;
      models: string[];
      requiredFields: string[];
      /** Set when the installation has the provider switched off. */
      disabledReason?: string;
    }>;
  }> {
    return this.request("GET", "/supported");
  }

  async listKeys(): Promise<{ providers: LlmProviderKey[] }> {
    return this.request("GET", "");
  }

  async upsertKey(
    provider: LlmProvider,
    apiKey: string,
    model?: string,
  ): Promise<LlmProviderKey> {
    return this.request("POST", `/${provider}`, { apiKey, model });
  }

  async deleteKey(provider: LlmProvider): Promise<void> {
    await this.request("DELETE", `/${provider}`);
  }

  async testKey(provider: LlmProvider): Promise<{
    success: boolean;
    latencyMs?: number;
    model?: string;
    error?: string;
  }> {
    return this.request("POST", `/${provider}/test`);
  }

  async toggleKey(
    provider: LlmProvider,
    enabled: boolean,
  ): Promise<LlmProviderKey> {
    return this.request("PATCH", `/${provider}/toggle`, { enabled });
  }

  async getUsageStats(): Promise<{ stats: LlmUsageStats[] }> {
    return this.request("GET", "/usage");
  }

  async getUsageLogs(
    provider: LlmProvider,
    options?: { limit?: number; since?: string },
  ): Promise<{ logs: LlmUsageLog[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.limit) q.limit = String(options.limit);
    if (options?.since) q.since = options.since;
    return this.request("GET", `/${provider}/usage-logs`, undefined, q);
  }
}

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random unavailable: Web Crypto API required");
  }
  cryptoApi.getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
