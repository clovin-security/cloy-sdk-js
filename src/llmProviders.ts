/**
 * @fileoverview BYOK LLM provider configuration client.
 *
 * @packageDocumentation
 * @module LlmProviders
 */

import { CloyApiError } from "./errors";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";
const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/** Supported LLM provider identifiers. */
export type LlmProvider =
  | "openai"
  | "anthropic"
  | "gemini"
  | "groq"
  | "deepinfra"
  | "cerebras"
  | "openrouter"
  | "aws_bedrock";

/** A stored LLM provider key (masked for security). */
export interface LlmProviderKey {
  /** The provider identifier */
  provider: LlmProvider;
  /** Masked key — only last 4 characters visible */
  maskedKey: string;
  /** Whether the key is currently enabled */
  enabled: boolean;
  /** ISO timestamp when the key was added */
  addedAt: string;
  /** ISO timestamp of last usage */
  lastUsedAt?: string;
  /** Optional default model override */
  model?: string;
}

/** Aggregate usage statistics for a BYOK provider. */
export interface LlmUsageStats {
  /** The provider identifier */
  provider: LlmProvider;
  /** Total tokens consumed in the period */
  totalTokens: number;
  /** Total API calls made in the period */
  totalCalls: number;
  /** Estimated cost in USD for the period */
  estimatedCostUsd: number;
  /** Average latency in milliseconds */
  avgLatencyMs: number;
  /** ISO timestamp of the period start */
  periodStart: string;
  /** ISO timestamp of the period end */
  periodEnd: string;
}

/** A single LLM usage log entry. */
export interface LlmUsageLog {
  /** Unique log entry identifier */
  id: string;
  /** The provider used */
  provider: LlmProvider;
  /** The model used */
  model: string;
  /** Number of prompt tokens */
  promptTokens: number;
  /** Number of completion tokens */
  completionTokens: number;
  /** Request latency in milliseconds */
  latencyMs: number;
  /** Estimated cost in USD */
  estimatedCostUsd: number;
  /** ISO timestamp of the request */
  createdAt: string;
}

/**
 * Error returned by the LLM Providers API.
 *
 * Extends CloyApiError for consistent error handling across the SDK.
 */
export class LlmProvidersApiError extends CloyApiError {}

/**
 * Client for managing Bring Your Own Key (BYOK) LLM providers.
 *
 * Allows tenants to supply their own API keys for supported LLM providers.
 * Keys are encrypted with AES-256-GCM and never returned in plaintext.
 * Requires PRO tier.
 *
 * @remarks
 * Auth via bearer token. Supported providers include OpenAI, Anthropic,
 * Google Gemini, Groq, DeepInfra, Cerebras, OpenRouter, and AWS Bedrock.
 *
 * @example
 * ```typescript
 * const llm = new LlmProvidersClient({ bearerToken: "jwt..." });
 * const key = await llm.upsertKey("openai", "sk-...");
 * ```
 */
export class LlmProvidersClient {
  private token: string;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private _lastRequestId = "";

  /**
   * Create a new LlmProvidersClient.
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
    if (!config.bearerToken?.trim()) throw new Error("Bearer token is required");
    this.token = config.bearerToken.trim();
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  /**
   * Update the bearer token used for API requests.
   *
   * @param token - The new bearer token
   * @throws {Error} When token is empty
   */
  setToken(token: string): void {
    if (!token?.trim()) throw new Error("Bearer token is required");
    this.token = token.trim();
  }

  /**
   * Return the request ID of the most recent API request.
   *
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

  /**
   * List all supported BYOK provider names and their capabilities.
   *
   * @returns A list of supported providers with available models and required fields
   * @throws {LlmProvidersApiError} When the API returns an error
   *
   * @example
   * const { providers } = await llm.listSupported();
   */
  async listSupported(): Promise<{
    providers: Array<{
      id: LlmProvider;
      name: string;
      models: string[];
      requiredFields: string[];
    }>;
  }> {
    return this.request("GET", "/supported");
  }

  /**
   * List all provider keys configured for the tenant (keys are masked).
   *
   * @returns A list of configured provider keys with masked values
   * @throws {LlmProvidersApiError} When the API returns an error
   *
   * @example
   * const { providers } = await llm.listKeys();
   */
  async listKeys(): Promise<{ providers: LlmProviderKey[] }> {
    return this.request("GET", "");
  }

  /**
   * Add or update an API key for a provider.
   *
   * The key is encrypted immediately and never stored in plaintext.
   *
   * @param provider - The provider to upsert the key for
   * @param apiKey - The provider API key (e.g., "sk-...")
   * @param model - Optional default model override
   * @returns The stored key metadata (masked)
   * @throws {LlmProvidersApiError} When the API returns an error
   *
   * @example
   * const key = await llm.upsertKey("openai", "sk-...", "gpt-4");
   */
  async upsertKey(
    provider: LlmProvider,
    apiKey: string,
    model?: string,
  ): Promise<LlmProviderKey> {
    return this.request("POST", `/${provider}`, { apiKey, model });
  }

  /**
   * Remove a provider key for the tenant.
   *
   * @param provider - The provider to remove the key for
   * @throws {LlmProvidersApiError} When the API returns an error
   */
  async deleteKey(provider: LlmProvider): Promise<void> {
    await this.request("DELETE", `/${provider}`);
  }

  /**
   * Test a provider key by making a minimal API call.
   *
   * @param provider - The provider to test
   * @returns Test result with latency and optional model info
   * @throws {LlmProvidersApiError} When the API returns an error
   *
   * @example
   * const result = await llm.testKey("openai");
   * console.log(result.success, result.latencyMs);
   */
  async testKey(provider: LlmProvider): Promise<{
    success: boolean;
    latencyMs?: number;
    model?: string;
    error?: string;
  }> {
    return this.request("POST", `/${provider}/test`);
  }

  /**
   * Enable or disable a provider key without deleting it.
   *
   * When disabled, the platform's default key is used instead.
   *
   * @param provider - The provider to toggle
   * @param enabled - Whether the key should be enabled
   * @returns The updated key metadata
   * @throws {LlmProvidersApiError} When the API returns an error
   */
  async toggleKey(
    provider: LlmProvider,
    enabled: boolean,
  ): Promise<LlmProviderKey> {
    return this.request("PATCH", `/${provider}/toggle`, { enabled });
  }

  /**
   * Get aggregated BYOK usage statistics for the current billing period.
   *
   * Includes token counts, call counts, and estimated cost per provider.
   *
   * @returns Usage statistics for each configured provider
   * @throws {LlmProvidersApiError} When the API returns an error
   *
   * @example
   * const { stats } = await llm.getUsageStats();
   */
  async getUsageStats(): Promise<{ stats: LlmUsageStats[] }> {
    return this.request("GET", "/usage");
  }

  /**
   * Get detailed usage logs for a specific provider.
   *
   * Useful for cost analysis and debugging.
   *
   * @param provider - The provider to get logs for
   * @param options - Optional filter parameters
   * @param options.limit - Maximum log entries to return
   * @param options.since - Only return logs after this ISO date
   * @returns A list of usage log entries with total count
   * @throws {LlmProvidersApiError} When the API returns an error
   */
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
