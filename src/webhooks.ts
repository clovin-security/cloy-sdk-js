/**
 * @fileoverview Platform webhook subscription client (`/api/v1/webhooks`).
 *
 * Responsibilities: tenant webhook CRUD, delivery event listing, and test ping.
 * Boundaries: platform webhooks only — pipeline-run webhooks use `CloyClient`.
 * System interactions: `fetch` → webhooks router; auth via `auth.ts`.
 *
 * @packageDocumentation
 * @module Webhooks
 */

import { CloyApiError } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/** A registered webhook subscription. */
export interface Webhook {
  /** Unique webhook identifier */
  id: string;
  /** Human-readable name */
  name: string;
  /** Target URL that receives webhook payloads */
  url: string;
  /** Event types this webhook subscribes to */
  events: string[];
  /** HMAC secret for payload verification */
  secret?: string;
  /** Whether the webhook is active */
  enabled: boolean;
  /** ISO timestamp of creation */
  createdAt: string;
  /** ISO timestamp of last update */
  updatedAt: string;
}

/** A webhook delivery event log entry. */
export interface WebhookEvent {
  /** Unique event identifier */
  id: string;
  /** The webhook ID this event belongs to */
  webhookId: string;
  /** The event type that triggered delivery */
  event: string;
  /** Delivery status */
  status: "delivered" | "failed" | "pending";
  /** HTTP status code returned by the target */
  statusCode?: number;
  /** Response body from the target */
  responseBody?: string;
  /** ISO timestamp of delivery */
  deliveredAt?: string;
  /** ISO timestamp of creation */
  createdAt: string;
}

/**
 * Error returned by the Webhooks API.
 *
 * Extends CloyApiError for consistent error handling across the SDK.
 */
export class WebhooksApiError extends CloyApiError {}

/**
 * Client for managing platform-level webhook subscriptions.
 *
 * Tenant-level webhooks fire on platform events like findings created,
 * scans started/completed, and alerts triggered.
 *
 * @remarks
 * Auth via pipeline API key (`cloy_sk_*`) or bearer token.
 * Pipeline-specific webhooks are managed via `CloyClient.createWebhook`.
 *
 * @example
 * ```typescript
 * const wh = new WebhooksClient({ bearerToken: "jwt..." });
 * const webhook = await wh.createWebhook({
 *   name: "slack-alerts",
 *   url: "https://hooks.slack.com/...",
 *   events: ["finding.created"]
 * });
 * ```
 */
export class WebhooksClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  /**
   * Create a new WebhooksClient.
   *
   * @param config - Authentication and configuration options
   * @param config.apiKey - Pipeline API key
   * @param config.bearerToken - Bearer token for JWT auth
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @param config.onRequest - Callback before each API request
   * @param config.onResponse - Callback after each API response
   * @throws {Error} When neither apiKey nor bearerToken is provided
   */
  constructor(config: CloyAuthConfig) {
    if (!config.apiKey && !config.bearerToken) {
      throw new Error("apiKey or bearerToken is required");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
  }

  /**
   * Update the bearer token used for API requests.
   *
   * @param token - The new bearer token
   */
  setToken(token: string): void {
    this.auth = { ...this.auth, bearerToken: token };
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
    let url = `${this.baseUrl}/api/v1/webhooks${path}`;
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
          const raw = await resp.text();
          let json: Record<string, unknown> = {};
          if (raw.trim()) {
            try {
              json = JSON.parse(raw) as Record<string, unknown>;
            } catch (err: unknown) {
              const reason = err instanceof Error ? err.message : String(err);
              throw new WebhooksApiError(
                `Webhooks response was not valid JSON (${resp.status}): ${reason}`,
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
            throw new WebhooksApiError(detail, resp.status, json);
          }
          if (Object.prototype.hasOwnProperty.call(json, "data")) {
            return json.data as T;
          }
          return json as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new WebhooksApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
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

  /**
   * List all webhooks registered for the tenant.
   *
   * @returns A list of registered webhooks with total count
   * @throws {WebhooksApiError} When the API returns an error
   *
   * @example
   * const { webhooks } = await wh.listWebhooks();
   */
  async listWebhooks(): Promise<{ webhooks: Webhook[]; total: number }> {
    return this.request("GET", "");
  }

  /**
   * Create a new webhook subscription.
   *
   * @param req - Webhook registration details
   * @param req.name - Human-readable name for the webhook
   * @param req.url - Target URL that receives webhook payloads
   * @param req.events - Event types to subscribe to (e.g. "finding.created", "scan.completed")
   * @param req.secret - Optional HMAC secret for payload verification
   * @param req.enabled - Whether the webhook is active (default: true)
   * @returns The created webhook with generated ID and secret
   * @throws {WebhooksApiError} When the API returns an error
   *
   * @example
   * const webhook = await wh.createWebhook({
   *   name: "slack-alerts",
   *   url: "https://hooks.slack.com/...",
   *   events: ["finding.created"]
   * });
   */
  async createWebhook(req: {
    name: string;
    url: string;
    events: string[];
    secret?: string;
    enabled?: boolean;
  }): Promise<Webhook> {
    return this.request("POST", "", req);
  }

  /**
   * Delete a webhook by ID.
   *
   * @param webhookId - The webhook ID to delete
   * @throws {WebhooksApiError} When the API returns an error
   */
  async deleteWebhook(webhookId: string): Promise<void> {
    await this.request("DELETE", `/${webhookId}`);
  }

  /**
   * List recent delivery events for all webhooks.
   *
   * Useful for debugging delivery failures.
   *
   * @param options - Optional filter parameters
   * @param options.webhookId - Filter by webhook ID
   * @param options.status - Filter by delivery status
   * @param options.limit - Maximum events to return
   * @returns A list of webhook delivery events with total count
   * @throws {WebhooksApiError} When the API returns an error
   *
   * @example
   * const { events } = await wh.listEvents({ status: "failed", limit: 10 });
   */
  async listEvents(options?: {
    webhookId?: string;
    status?: "delivered" | "failed" | "pending";
    limit?: number;
  }): Promise<{ events: WebhookEvent[]; total: number }> {
    const q: Record<string, string> = {};
    if (options?.webhookId) q.webhookId = options.webhookId;
    if (options?.status) q.status = options.status;
    if (options?.limit !== undefined) q.limit = String(options.limit);
    return this.request("GET", "/events", undefined, q);
  }

  /**
   * Send a test ping to a webhook endpoint.
   *
   * Verifies the URL is reachable and returns the HTTP response.
   *
   * @param webhookId - The webhook ID to test
   * @returns Test result with HTTP status and latency
   * @throws {WebhooksApiError} When the API returns an error
   *
   * @example
   * const result = await wh.testWebhook("wh_abc123");
   * console.log(result.success, result.statusCode);
   */
  async testWebhook(webhookId: string): Promise<{
    success: boolean;
    statusCode?: number;
    latencyMs?: number;
    error?: string;
  }> {
    return this.request("POST", `/test/${webhookId}`);
  }
}

// =============================================================================
// UTILS
// =============================================================================

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  (globalThis.crypto || require("crypto").webcrypto).getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
