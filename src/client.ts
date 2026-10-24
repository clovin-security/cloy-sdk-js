
import type {
  CloyAuthConfig,
  ApiResponse,
  PipelineRunRequest,
  PipelineRunResponse,
  PipelineRunStatus,
  PipelineRunResult,
  IngestRequest,
  IngestResponse,
  WebhookRegistration,
  WebhookResponse,
  PersonaType,
  ToolFormat,
  Finding,
  PipelineMetrics,
  PipelineTemplate,
} from "./types";
import { resolveAuthHeaders, isPipelineApiKey } from "./auth";
import { CloyApiError, resolveCloyError } from "./errors";
import { normalizePipelineRunRequest } from "./pipeline";

export { CloyApiError } from "./errors";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const POLL_INTERVAL = 5_000;
const POLL_INTERVAL_MIN = 1_000;
const POLL_INTERVAL_MAX = 5_000;
const MAX_POLL_DURATION = 1_800_000; 
export const SDK_VERSION = "2.0.1";

export type SdkEvent = "request" | "response" | "error" | "retry" | "rateLimited";
export type SdkEventHandler = (event: { type: SdkEvent; data: unknown }) => void;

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

export class CloyClient {
  private _apiKey!: string;
  private readonly bearerToken: string | undefined;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly pollIntervalMs: number;
  private readonly maxWaitMs: number;
  private readonly keepAlive: boolean;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private readonly cacheResults: boolean;
  private readonly cacheTtlMs: number;
  private _lastRequestId = "";
  private _resultCache = new Map<string, { data: PipelineRunResult; expiresAt: number }>();
  private readonly _eventHandlers = new Map<SdkEvent, Set<SdkEventHandler>>();

  constructor(config: CloyAuthConfig) {
    if (!config.apiKey && !config.bearerToken) throw new Error("Cloy API key or bearer token is required");
    if (config.apiKey) {
      if (!isPipelineApiKey(config.apiKey)) {
        throw new Error(
          "Invalid Cloy API key: must be a platform key (cloy_live_… / cloy_test_… / cloy_sk_…) and at least 12 characters",
        );
      }
    }
    Object.defineProperty(this, "_apiKey", {
      value: config.apiKey ?? "",
      enumerable: false,
      writable: false,
      configurable: false,
    });
    this.bearerToken = config.bearerToken;
    this.baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout || DEFAULT_TIMEOUT;
    this.pollIntervalMs = config.pollIntervalMs ?? POLL_INTERVAL;
    this.maxWaitMs = config.maxWaitMs ?? MAX_POLL_DURATION;
    this.keepAlive = config.keepAlive ?? true;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
    this.cacheResults = config.cacheResults ?? false;
    this.cacheTtlMs = config.cacheTtlMs ?? 30_000;
  }

  on(event: SdkEvent, handler: SdkEventHandler): void {
    if (!this._eventHandlers.has(event)) this._eventHandlers.set(event, new Set());
    this._eventHandlers.get(event)!.add(handler);
  }

  off(event: SdkEvent, handler: SdkEventHandler): void {
    this._eventHandlers.get(event)?.delete(handler);
  }

  private _emit(event: SdkEvent, data: unknown): void {
    const handlers = this._eventHandlers.get(event);
    if (!handlers) return;
    for (const h of handlers) {
      try {
        h({ type: event, data });
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        // eslint-disable-next-line no-console -- SDK has no logger dependency; surface handler faults
        console.error(`[cloy-sdk] SdkEventHandler for "${event}" threw:`, message);
      }
    }
  }


  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
    idempotencyKey?: string,
  ): Promise<ApiResponse<T>> {
    let url = `${this.baseUrl}/api/v1/pipeline${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      "X-Cloy-Request-Id": randomToken(16),
      ...resolveAuthHeaders({ apiKey: this._apiKey, bearerToken: this.bearerToken }),
    };
    this._lastRequestId = headers["X-Cloy-Request-Id"];
    if (IDEMPOTENT_METHODS.has(method)) {
      headers["Idempotency-Key"] = idempotencyKey ?? randomToken(24);
    }

    const hookStartTime = Date.now();
    this.onRequest?.(method, path, headers);
    this._emit("request", { method, path, headers, requestId: this._lastRequestId });

    let delayMs = RETRY_BASE_DELAY_MS;
    let lastErr: Error = new Error("No attempts made");
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeout);

      let resp: Response;
      try {
        resp = await fetch(url, {
          method,
          headers,
          body: body ? JSON.stringify(body) : undefined,
          signal: controller.signal,
        });
      } catch (err: unknown) {
        clearTimeout(timer);
        throw err instanceof Error ? err : new Error(String(err));
      } finally {
        clearTimeout(timer);
      }

      if (!RETRY_STATUSES.has(resp.status)) {
        this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
        this._emit("response", { method, path, statusCode: resp.status, durationMs: Date.now() - hookStartTime, requestId: this._lastRequestId });
        const json = await resp.json();
        if (!resp.ok) {
          const errMsg = json?.detail || json?.message || json?.error || resp.statusText;
          this._emit("error", { method, path, statusCode: resp.status, error: errMsg, requestId: this._lastRequestId });
          throw resolveCloyError(errMsg, resp.status, json);
        }
        return json as ApiResponse<T>;
      }

      if (attempt === MAX_RETRIES) {
        lastErr = new CloyApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
        this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
        this._emit("error", { method, path, statusCode: resp.status, error: lastErr.message, requestId: this._lastRequestId });
        break;
      }

      const retryAfter = resp.headers.get("Retry-After");
      if (retryAfter && /^\d+$/.test(retryAfter.trim())) {
        delayMs = parseInt(retryAfter, 10) * 1_000;
      } else {
        delayMs = Math.min(delayMs * 2, 60_000);
      }
      await sleep(delayMs);
      this._emit("retry", { method, path, attempt, statusCode: resp.status, delayMs });
      if (resp.status === 429) this._emit("rateLimited", { method, path, attempt, retryAfter });
    }
    throw lastErr;
  }


  async startRun(req: PipelineRunRequest): Promise<PipelineRunResponse> {
    if (req.target && typeof req.target === 'string') {
      try {
        new URL(req.target);
      } catch (urlErr: unknown) {
        if (!(urlErr instanceof TypeError)) throw urlErr;
        throw new Error(`Invalid target URL: ${req.target}`);
      }
      const hostname = new URL(req.target).hostname.toLowerCase();
      if (['localhost', '127.0.0.1', '0.0.0.0', '::1'].includes(hostname) ||
          /^10\./.test(hostname) || /^192\.168\./.test(hostname) ||
          /^172\.(1[6-9]|2\d|3[01])\./.test(hostname)) {
        throw new Error('Target URL resolves to a private IP range - rejected for security');
      }
    }
    const body = normalizePipelineRunRequest(req);
    const resp = await this.request<PipelineRunResponse>("POST", "/runs", body);
    const data = resp.data;
    if (!data.sessionId) {
      data.sessionId =
        (data as { unifiedSessionId?: string }).unifiedSessionId ?? data.runId;
    }
    return data;
  }

  async getRunStatus(runId: string): Promise<PipelineRunStatus> {
    const resp = await this.request<PipelineRunStatus>(
      "GET",
      `/runs/${runId}`,
    );
    return resp.data;
  }

  async getRunResults(runId: string): Promise<PipelineRunResult> {
    if (this.cacheResults) {
      const cached = this._resultCache.get(runId);
      if (cached && cached.expiresAt > Date.now()) {
        return cached.data;
      }
    }
    const resp = await this.request<PipelineRunResult>(
      "GET",
      `/runs/${runId}/results`,
    );
    if (this.cacheResults) {
      this._resultCache.set(runId, { data: resp.data, expiresAt: Date.now() + this.cacheTtlMs });
    }
    return resp.data;
  }

  async cancelRun(runId: string): Promise<void> {
    await this.request("POST", `/runs/${runId}/cancel`);
  }

  async listRuns(options?: {
    status?: string;
    persona?: PersonaType;
    limit?: number;
    offset?: number;
    since?: string;
    until?: string;
  }): Promise<{ runs: PipelineRunStatus[]; total: number; hasMore: boolean }> {
    const query: Record<string, string> = {};
    if (options?.status) query.status = options.status;
    if (options?.persona) query.persona = options.persona;
    if (options?.limit !== undefined) query.limit = String(options.limit);
    if (options?.offset !== undefined) query.offset = String(options.offset);
    if (options?.since) query.since = options.since;
    if (options?.until) query.until = options.until;
    const resp = await this.request<{ runs: PipelineRunStatus[]; total: number; hasMore: boolean }>(
      "GET",
      "/runs",
      undefined,
      query,
    );
    return resp.data;
  }


  async runAndWait(
    req: PipelineRunRequest,
    onProgress?: (status: PipelineRunStatus) => void,
  ): Promise<PipelineRunResult> {
    const run = await this.startRun(req);
    const runId = run.runId;

    try {
      return await this.waitRunViaEvents(runId, onProgress);
    } catch (err: unknown) {
      if (err instanceof CloyApiError && /ended with status:/i.test(err.message)) {
        throw err;
      }
      const reason = err instanceof Error ? err.message : String(err);
      this._emit("retry", {
        method: "GET",
        path: `/runs/${runId}/events`,
        reason: "sse_unavailable",
        error: reason,
      });
      // eslint-disable-next-line no-console -- SDK has no logger dependency
      console.warn(`[cloy-sdk] SSE wait failed for run ${runId}; continuing via polling:`, reason);
      return await this.waitRunViaPolling(runId, onProgress);
    }
  }

  async waitRunViaEvents(
    runId: string,
    onProgress?: (status: PipelineRunStatus) => void,
  ): Promise<PipelineRunResult> {
    const url = `${this.baseUrl}/api/v1/pipeline/runs/${encodeURIComponent(runId)}/events`;
    const headers: Record<string, string> = {
      Accept: "text/event-stream",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
      ...resolveAuthHeaders({ apiKey: this._apiKey, bearerToken: this.bearerToken }),
    };
    const resp = await fetch(url, { headers, signal: AbortSignal.timeout(this.maxWaitMs) });
    if (!resp.ok || !resp.body) {
      throw new CloyApiError(`SSE connect failed: ${resp.status}`, resp.status);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const chunks = buffer.split("\n\n");
      buffer = chunks.pop() ?? "";

      for (const chunk of chunks) {
        const line = chunk.split("\n").find((l) => l.startsWith("data: "));
        if (!line) continue;
        const payload = JSON.parse(line.slice(6)) as Record<string, unknown>;
        if (onProgress && payload.status) {
          onProgress({
            runId,
            status: String(payload.status) as PipelineRunStatus["status"],
            progress: Number(payload.progress ?? 0),
            findingsCount: Number(payload.findingsCount ?? 0),
            currentPhase: payload.currentPhase as string | undefined,
          });
        }
        const status = String(payload.status ?? "").toLowerCase();
        if (status === "completed") {
          return this.getRunResults(runId);
        }
        if (status === "failed" || status === "cancelled" || status === "timeout") {
          throw new CloyApiError(
            `Run ${runId} ended with status: ${status}`,
            0,
            payload,
          );
        }
      }
    }

    throw new CloyApiError(`SSE stream closed before run ${runId} completed`, 0);
  }

  async waitRunViaPolling(
    runId: string,
    onProgress?: (status: PipelineRunStatus) => void,
  ): Promise<PipelineRunResult> {
    const start = Date.now();
    let pollMs = Math.max(this.pollIntervalMs, POLL_INTERVAL_MIN);
    while (Date.now() - start < this.maxWaitMs) {
      await sleep(pollMs);
      const status = await this.getRunStatus(runId);
      if (onProgress) onProgress(status);

      if (status.status === "completed") {
        return this.getRunResults(runId);
      }
      if (
        status.status === "failed" ||
        status.status === "cancelled" ||
        status.status === "timeout"
      ) {
        throw new CloyApiError(
          `Run ${runId} ended with status: ${status.status}${status.error ? ` — ${status.error}` : ""}`,
          0,
          status,
        );
      }

      if (status.status === "running" || status.status === "pending") {
        pollMs = Math.min(pollMs + 500, POLL_INTERVAL_MAX);
      } else {
        pollMs = Math.max(this.pollIntervalMs, POLL_INTERVAL_MIN);
      }
    }
    throw new CloyApiError(`Run ${runId} timed out after ${this.maxWaitMs / 1000}s`, 0);
  }

  getLastRequestId(): string {
    return this._lastRequestId;
  }


  async getFindings(runId: string): Promise<Finding[]> {
    const result = await this.getRunResults(runId);
    return result.findings;
  }

  async updateRunStatus(
    runId: string,
    update: { status?: string; source?: string; metadata?: Record<string, unknown> },
  ): Promise<void> {
    await this.request('PATCH', `/runs/${runId}/status`, update);
  }


  async ingest(req: IngestRequest): Promise<IngestResponse> {
    const resp = await this.request<IngestResponse>("POST", "/ingest", req);
    return resp.data;
  }

  async getIngestResults(
    ingestId: string,
  ): Promise<{ findings: Finding[]; truePositives: number; falsePositives: number }> {
    const resp = await this.request<{
      findings: Finding[];
      truePositives: number;
      falsePositives: number;
    }>("GET", `/ingest/${ingestId}/results`);
    return resp.data;
  }


  async createWebhook(req: WebhookRegistration): Promise<WebhookResponse> {
    const resp = await this.request<WebhookResponse>(
      "POST",
      "/webhooks",
      req,
    );
    return resp.data;
  }

  async listWebhooks(): Promise<WebhookResponse[]> {
    const resp = await this.request<{ webhooks: WebhookResponse[] }>(
      "GET",
      "/webhooks",
    );
    return resp.data.webhooks;
  }

  async deleteWebhook(webhookId: string): Promise<void> {
    await this.request("DELETE", `/webhooks/${webhookId}`);
  }


  async listPersonas(): Promise<
    { persona: PersonaType; label: string; description: string }[]
  > {
    const resp = await this.request<
      { persona: PersonaType; label: string; description: string }[]
    >("GET", "/personas");
    return resp.data;
  }

  async listTools(): Promise<{ tool: ToolFormat; label: string }[]> {
    const resp = await this.request<{ tool: ToolFormat; label: string }[]>(
      "GET",
      "/tools",
    );
    return resp.data;
  }


  async health(): Promise<{ status: string; version: string }> {
    const resp = await this.request<{ status: string; version: string }>(
      "GET",
      "/health",
    );
    return resp.data;
  }


  async getMetrics(): Promise<PipelineMetrics> {
    const resp = await this.request<PipelineMetrics>("GET", "/metrics");
    return resp.data;
  }

  async getTemplate(platform: string): Promise<PipelineTemplate> {
    const resp = await this.request<PipelineTemplate>("GET", `/templates/${encodeURIComponent(platform)}`);
    return resp.data;
  }


  async compareRuns(runId1: string, runId2: string): Promise<{
    baseline: string;
    target: string;
    newFindings: Finding[];
    fixedFindings: Finding[];
    regressedFindings: Finding[];
    unchanged: number;
    summary: { newCount: number; fixedCount: number; regressedCount: number };
  }> {
    const resp = await this.request<{
      baseline: string;
      target: string;
      newFindings: Finding[];
      fixedFindings: Finding[];
      regressedFindings: Finding[];
      unchanged: number;
      summary: { newCount: number; fixedCount: number; regressedCount: number };
    }>("GET", `/runs/compare`, undefined, { runId1, runId2 });
    return resp.data;
  }

  async retryRun(runId: string, overrides?: Partial<PipelineRunRequest>): Promise<PipelineRunResponse> {
    const resp = await this.request<PipelineRunResponse>(
      "POST",
      `/runs/${runId}/retry`,
      overrides ?? {},
    );
    return resp.data;
  }

  async exportFindings(
    runId: string,
    format: "json" | "csv" | "sarif" | "markdown" = "json",
  ): Promise<string> {
    const resp = await this.request<{ content: string; format: string }>(
      "GET",
      `/runs/${runId}/export`,
      undefined,
      { format },
    );
    return resp.data.content;
  }

  async *iterRuns(options?: {
    status?: string;
    persona?: PersonaType;
    pageSize?: number;
    since?: string;
  }): AsyncGenerator<PipelineRunStatus[], void, unknown> {
    const pageSize = options?.pageSize ?? 50;
    let offset = 0;
    while (true) {
      const page = await this.listRuns({ ...options, limit: pageSize, offset });
      if (page.runs.length > 0) yield page.runs;
      if (!page.hasMore) break;
      offset += pageSize;
    }
  }

  async *iterFindings(runId: string, pageSize = 100): AsyncGenerator<Finding[], void, unknown> {
    let offset = 0;
    while (true) {
      const result = await this.getRunResults(runId);
      const page = result.findings.slice(offset, offset + pageSize);
      if (page.length === 0) break;
      yield page;
      offset += pageSize;
      if (offset >= result.findings.length) break;
    }
  }


  async triggerWebhook(
    webhookId: string,
    secret: string,
    payload: Record<string, unknown>,
  ): Promise<{ triggered: boolean; runId?: string }> {
    let url = `${this.baseUrl}/api/v1/pipeline/webhooks/${webhookId}/trigger`;
    const body = JSON.stringify(payload);
    const sig = await hmacSha256(secret, body);
    const headers: Record<string, string> = {
      "X-Cloy-Webhook-Secret": secret,
      "X-Cloy-Signature": `sha256=${sig}`,
      "Content-Type": "application/json",
      "User-Agent": `@cloy/sdk/${SDK_VERSION}`,
    };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers,
        body,
        signal: controller.signal,
      });
      const json = await resp.json();
      if (!resp.ok) throw resolveCloyError(json?.detail || resp.statusText, resp.status, json);
      return json.data ?? json;
    } finally {
      clearTimeout(timer);
    }
  }
}


async function hmacSha256(secret: string, data: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(data));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
