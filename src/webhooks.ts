
import { sdkHeaders } from "./sdkInfo";
import { CloyApiError } from "./client";
import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

export interface Webhook {
  id: string;
  name: string;
  url: string;
  events: string[];
  secret?: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookEvent {
  id: string;
  webhookId: string;
  event: string;
  status: "delivered" | "failed" | "pending";
  statusCode?: number;
  responseBody?: string;
  deliveredAt?: string;
  createdAt: string;
}

export class WebhooksApiError extends CloyApiError {}

export class WebhooksClient {
  private auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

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

  setToken(token: string): void {
    this.auth = { ...this.auth, bearerToken: token };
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
    let url = `${this.baseUrl}/api/v1/webhooks${path}`;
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

  async listWebhooks(): Promise<{ webhooks: Webhook[]; total: number }> {
    return this.request("GET", "");
  }

  async createWebhook(req: {
    name: string;
    url: string;
    events: string[];
    secret?: string;
    enabled?: boolean;
  }): Promise<Webhook> {
    // Backend IntegrationsCreateWebhookRequest accepts only {url, events,
    // description}; the server generates the signing secret (returned once)
    // and always creates active webhooks. Fail closed on inputs it cannot honour.
    if (req.secret !== undefined) {
      throw new Error(
        "createWebhook: custom secrets are not supported — the API generates the signing secret and returns it once in the response",
      );
    }
    if (req.enabled === false) {
      throw new Error(
        "createWebhook: enabled=false is not supported — the API always creates active webhooks",
      );
    }
    return this.request("POST", "", {
      url: req.url,
      events: req.events,
      description: req.name,
    });
  }

  async deleteWebhook(webhookId: string): Promise<void> {
    await this.request("DELETE", `/${webhookId}`);
  }

  async listEvents(options?: {
    webhookId?: string;
    status?: "delivered" | "failed" | "retrying" | "pending";
    limit?: number;
  }): Promise<{ events: WebhookEvent[]; total: number }> {
    // GET /deliveries is the durable outbound delivery log; GET /events is the
    // static catalog of subscribable event types and ignores these filters.
    const q: Record<string, string> = {};
    if (options?.webhookId) q.webhookId = options.webhookId;
    if (options?.status) q.status = options.status;
    if (options?.limit !== undefined) q.limit = String(Math.min(options.limit, 200));
    const resp = await this.request<{ deliveries?: WebhookEvent[]; total?: number }>(
      "GET",
      "/deliveries",
      undefined,
      q,
    );
    const deliveries = Array.isArray(resp?.deliveries) ? resp.deliveries : [];
    return { events: deliveries, total: resp?.total ?? deliveries.length };
  }

  async testWebhook(webhookId: string): Promise<{
    success: boolean;
    statusCode?: number;
    latencyMs?: number;
    error?: string;
  }> {
    return this.request("POST", `/test/${webhookId}`);
  }
}


function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  (globalThis.crypto || require("crypto").webcrypto).getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
