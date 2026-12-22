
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
import { resolveAuthHeaders } from "./auth";
import { CloyApiError, CloyNotSupportedError, describeApiError, resolveCloyError } from "./errors";
import { CloyKeyError, classifyCredential, redactHeaders, validateCredential } from "./keys";
import { maskSecretText } from "./logger";
import { SDK_VERSION, sdkHeaders } from "./sdkInfo";
import { readVersionSignals } from "./sdkWarnings";
import type { SdkWarning } from "./sdkWarnings";
import { normalizePipelineRunRequest } from "./pipeline";
import { validateTarget } from "./targetValidation";

export { CloyApiError } from "./errors";
export { SDK_VERSION };

/** Per-call options for the pipeline client. */
export interface RequestOptions {
  /** Caller-supplied idempotency key. Supplying one marks a POST as safe to retry on 429/503. */
  idempotencyKey?: string;
  /** Timeout for this call in ms (each attempt), overriding the client default. */
  timeoutMs?: number;
}

/** A request attempt exceeded its timeout. */
export class CloyTimeoutError extends CloyApiError {
  constructor(timeoutMs: number) {
    super(`Request timed out after ${timeoutMs}ms`, 0);
    this.name = "CloyTimeoutError";
  }
}

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const POLL_INTERVAL = 5_000;
const POLL_INTERVAL_MIN = 1_000;
const POLL_INTERVAL_MAX = 5_000;
const MAX_POLL_DURATION = 1_800_000; 

export type SdkEvent = "request" | "response" | "error" | "retry" | "rateLimited" | "warning";
export type SdkEventHandler = (event: { type: SdkEvent; data: unknown }) => void;

/** HTTP methods that are idempotent by definition and so safe to retry. POST is retried only with a caller-supplied idempotency key. */
const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);
const RETRY_STATUSES = new Set([429, 503]);
const DEFAULT_MAX_RETRIES = 3;
const DEFAULT_RETRY_BASE_DELAY_MS = 500;
const DEFAULT_MAX_RETRY_DELAY_MS = 60_000;

/** Seconds or HTTP-date Retry-After to milliseconds; undefined when absent or invalid. */
function parseRetryAfterMs(value: string | null | undefined): number | undefined {
  if (!value) return undefined;
  const v = value.trim();
  if (/^\d+$/.test(v)) return parseInt(v, 10) * 1_000;
  const t = Date.parse(v);
  return Number.isNaN(t) ? undefined : Math.max(0, t - Date.now());
}

/** Exponential backoff with full jitter: random in [step/2, step]. */
function jitteredBackoffMs(attempt: number, baseMs: number, capMs: number): number {
  const step = Math.min(baseMs * 2 ** attempt, capMs);
  return Math.round(step / 2 + Math.random() * (step / 2));
}

function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  (globalThis.crypto || require("crypto").webcrypto).getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/** Parses a JSON body; an empty or non-JSON body (for example an HTML gateway error page) yields {} instead of a SyntaxError. */
async function readJson(resp: Response): Promise<unknown> {
  if (typeof resp.text !== "function") return resp.json();
  const text = await resp.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return {};
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Merges string-valued headers an onRequest hook chose to contribute into the real request. */
function mergeRequestHeaders(
  target: Record<string, string>,
  extra: Record<string, string> | void | undefined,
): void {
  if (!extra || typeof extra !== "object") return;
  for (const [name, value] of Object.entries(extra)) {
    if (typeof value === "string" && value) target[name] = value;
  }
}

export class CloyClient {
  private readonly _resolveAuth!: () => Promise<Record<string, string>>;
  private readonly _provider?: () => string | Promise<string>;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly pollIntervalMs: number;
  private readonly maxWaitMs: number;
  private readonly keepAlive: boolean;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => Record<string, string> | void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private readonly cacheResults: boolean;
  private readonly cacheTtlMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly maxRetryDelayMs: number;
  private readonly onWarning?: (warning: SdkWarning) => void;
  private readonly logger?: CloyAuthConfig["logger"];
  private readonly _seenWarnings = new Set<string>();
  private _lastRequestId = "";
  private _resultCache = new Map<string, { data: PipelineRunResult; expiresAt: number }>();
  private readonly _eventHandlers = new Map<SdkEvent, Set<SdkEventHandler>>();

  constructor(config: CloyAuthConfig) {
    if (!config.apiKey && !config.bearerToken && !config.keyProvider) {
      throw new Error("Cloy API key or bearer token is required");
    }
    // Credentials live in closures, never in enumerable properties, so JSON.stringify(client) and console.log(client) cannot leak them.
    let resolveAuth: () => Promise<Record<string, string>>;
    if (config.keyProvider) {
      const provider = config.keyProvider;
      this._provider = provider;
      resolveAuth = async () => {
        let value: string;
        try {
          value = await provider();
        } catch (err: unknown) {
          throw new CloyKeyError("PROVIDER_FAILED", `Cloy key provider failed: ${maskSecretText(err instanceof Error ? err.message : String(err))}`);
        }
        const key = validateCredential(value, "any");
        return resolveAuthHeaders(classifyCredential(key) === "apiKey" ? { apiKey: key } : { bearerToken: key });
      };
    } else {
      const apiKey = config.apiKey ? validateCredential(config.apiKey, "apiKey") : undefined;
      const bearer = config.bearerToken ? validateCredential(config.bearerToken, "any") : undefined;
      const headers = resolveAuthHeaders({ apiKey, bearerToken: bearer });
      resolveAuth = async () => ({ ...headers });
    }
    Object.defineProperty(this, "_resolveAuth", { value: resolveAuth, enumerable: false, writable: false, configurable: false });
    this.baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout || DEFAULT_TIMEOUT;
    this.pollIntervalMs = config.pollIntervalMs ?? POLL_INTERVAL;
    this.maxWaitMs = config.maxWaitMs ?? MAX_POLL_DURATION;
    this.keepAlive = config.keepAlive ?? true;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
    this.cacheResults = config.cacheResults ?? false;
    this.cacheTtlMs = config.cacheTtlMs ?? 30_000;
    this.maxRetries = Math.max(0, config.maxRetries ?? DEFAULT_MAX_RETRIES);
    this.retryBaseDelayMs = config.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
    this.maxRetryDelayMs = config.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS;
    this.onWarning = config.onWarning;
    this.logger = config.logger;
  }

  /** Reports each distinct deprecation / sunset / upgrade signal once; never throws. */
  private _inspectResponse(resp: Response, path: string): void {
    for (const w of readVersionSignals(resp.headers, path)) {
      const key = `${w.kind}:${w.value}:${w.path}`;
      if (this._seenWarnings.has(key)) continue;
      this._seenWarnings.add(key);
      this.logger?.warn(w.message, { kind: w.kind });
      this._emit("warning", w);
      try {
        this.onWarning?.(w);
      } catch {
        /* a faulty warning callback must not break the request */
      }
    }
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
    options: RequestOptions = {},
  ): Promise<ApiResponse<T>> {
    let url = `${this.baseUrl}/api/v1/pipeline${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }
    const timeoutMs = options.timeoutMs ?? this.timeout;
    const canRetry = IDEMPOTENT_METHODS.has(method) || options.idempotencyKey !== undefined;

    const buildHeaders = async (): Promise<Record<string, string>> => {
      const h: Record<string, string> = {
        "Content-Type": "application/json",
        ...sdkHeaders(),
        "X-Cloy-Request-Id": randomToken(16),
        ...(await this._resolveAuth()),
      };
      if (method === "POST" || method === "PUT" || method === "PATCH") {
        h["Idempotency-Key"] = options.idempotencyKey ?? randomToken(24);
      }
      return h;
    };
    let headers = await buildHeaders();
    this._lastRequestId = headers["X-Cloy-Request-Id"];

    const hookStartTime = Date.now();
    const safeHeaders = redactHeaders(headers);
    // The hook observes redacted headers; a returned record is merged into the real
    // request so integrations can add identification headers without seeing secrets.
    const hookHeaders = this.onRequest?.(method, path, safeHeaders);
    mergeRequestHeaders(headers, hookHeaders);
    this._emit("request", { method, path, headers: safeHeaders, requestId: this._lastRequestId });
    this.logger?.debug("cloy request", { method, path, requestId: this._lastRequestId });

    let reauthed = false;
    let attempt = 0;
    for (;;) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let resp: Response;
      let json: unknown;
      try {
        resp = await fetch(url, {
          method,
          headers,
          body: body ? JSON.stringify(body) : undefined,
          signal: controller.signal,
        });
        this._inspectResponse(resp, path);
        // The timer stays armed while the body is read, so a stalled body cannot hang the call.
        json = await readJson(resp);
      } catch (err: unknown) {
        if (controller.signal.aborted) throw new CloyTimeoutError(timeoutMs);
        const e = err instanceof Error ? err : new Error(String(err));
        const masked = new Error(maskSecretText(e.message));
        masked.name = e.name;
        throw masked;
      } finally {
        clearTimeout(timer);
      }

      // A rotated key: retry once with the provider's current credential.
      if (resp.status === 401 && this._provider && !reauthed) {
        reauthed = true;
        const fresh = await buildHeaders();
        const oldAuth = headers["X-Cloy-Api-Key"] ?? headers["Authorization"];
        const newAuth = fresh["X-Cloy-Api-Key"] ?? fresh["Authorization"];
        if (newAuth !== oldAuth) {
          headers = fresh;
          mergeRequestHeaders(headers, hookHeaders);
          this._lastRequestId = headers["X-Cloy-Request-Id"];
          continue;
        }
      }

      if (RETRY_STATUSES.has(resp.status) && canRetry && attempt < this.maxRetries) {
        const retryAfter = resp.headers?.get?.("Retry-After") ?? null;
        const fromHeader = parseRetryAfterMs(retryAfter);
        const delayMs = Math.min(
          fromHeader ?? jitteredBackoffMs(attempt, this.retryBaseDelayMs, this.maxRetryDelayMs),
          this.maxRetryDelayMs,
        );
        this._emit("retry", { method, path, attempt, statusCode: resp.status, delayMs });
        if (resp.status === 429) this._emit("rateLimited", { method, path, attempt, retryAfter });
        this.logger?.debug("cloy retry", { method, path, attempt, statusCode: resp.status, delayMs });
        await sleep(delayMs);
        attempt++;
        continue;
      }

      const durationMs = Date.now() - hookStartTime;
      this.onResponse?.(method, path, resp.status, durationMs, this._lastRequestId);
      this._emit("response", { method, path, statusCode: resp.status, durationMs, requestId: this._lastRequestId });
      if (!resp.ok) {
        const errMsg = maskSecretText(describeApiError(json, resp.statusText));
        this._emit("error", { method, path, statusCode: resp.status, error: errMsg, requestId: this._lastRequestId });
        throw resolveCloyError(errMsg, resp.status, json);
      }
      return json as ApiResponse<T>;
    }
  }


  async startRun(req: PipelineRunRequest, options?: RequestOptions): Promise<PipelineRunResponse> {
    if (req.target !== undefined && req.target !== null && !validateTarget(req.target)) {
      throw new Error(`Invalid or unsafe target (malformed, private IP range or metadata endpoint):${String(req.target).slice(0, 200)}`);
    }
    const body = normalizePipelineRunRequest(req);
    const resp = await this.request<PipelineRunResponse>("POST", "/runs", body, undefined, options);
    const data = resp.data;
    if (!data.sessionId) {
      data.sessionId =
        (data as { unifiedSessionId?: string }).unifiedSessionId ?? data.runId;
    }
    return data;
  }

  async getRunStatus(runId: string, options?: RequestOptions): Promise<PipelineRunStatus> {
    const resp = await this.request<PipelineRunStatus>(
      "GET",
      `/runs/${encodeURIComponent(runId)}`,
      undefined,
      undefined,
      options,
    );
    return resp.data;
  }

  async getRunResults(runId: string, options?: RequestOptions): Promise<PipelineRunResult> {
    if (this.cacheResults) {
      const cached = this._resultCache.get(runId);
      if (cached && cached.expiresAt > Date.now()) {
        return cached.data;
      }
    }
    const resp = await this.request<PipelineRunResult>(
      "GET",
      `/runs/${encodeURIComponent(runId)}/results`,
      undefined,
      undefined,
      options,
    );
    if (this.cacheResults) {
      this._resultCache.set(runId, { data: resp.data, expiresAt: Date.now() + this.cacheTtlMs });
    }
    return resp.data;
  }

  async cancelRun(runId: string, options?: RequestOptions): Promise<void> {
    await this.request("POST", `/runs/${encodeURIComponent(runId)}/cancel`, undefined, undefined, options);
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
      ...sdkHeaders(),
      ...(await this._resolveAuth()),
    };
    const ssePath = `/runs/${encodeURIComponent(runId)}/events`;
    const hookHeaders = this.onRequest?.("GET", ssePath, redactHeaders(headers));
    mergeRequestHeaders(headers, hookHeaders);
    const resp = await fetch(url, { headers, signal: AbortSignal.timeout(this.maxWaitMs) });
    this._inspectResponse(resp, `/runs/${runId}/events`);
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

  /**
   * Record the remediation status an incident tool reports for a run (open, in_remediation, on_hold,
   * findings_resolved, resolved, closed). The run lifecycle (pending, running, completed) stays with the pipeline
   * service; setting the status a run already has is a no-op. Needs the pipeline:execute scope.
   */
  async updateRunStatus(
    runId: string,
    update: { status: string; source?: string; metadata?: Record<string, string | number | boolean> },
    options?: RequestOptions,
  ): Promise<void> {
    await this.request("PATCH", `/runs/${encodeURIComponent(runId)}/remediation-status`, update, undefined, options);
  }

  /**
   * Set the status of a finding (open, acknowledged, in_progress, resolved, accepted_risk, false_positive).
   * A move the lifecycle does not allow (for example acknowledged after resolved) is refused with HTTP 409;
   * setting the status a finding already has is a no-op. Needs the pipeline:execute scope.
   */
  async updateFindingStatus(
    findingId: string,
    update: { status: string; source?: string; runId?: string; issueKey?: string; note?: string },
    options?: RequestOptions,
  ): Promise<void> {
    await this.request("PATCH", `/findings/${encodeURIComponent(findingId)}/status`, update, undefined, options);
  }


  async ingest(req: IngestRequest): Promise<IngestResponse> {
    const body: Record<string, unknown> = {
      toolFormat: req.tool,
      target: req.target || "unspecified",
      content: typeof req.data === "string" ? req.data : JSON.stringify(req.data),
    };
    if (req.metadata) body.metadata = req.metadata;
    if (req.toolName) body.toolName = req.toolName;
    if (req.analysisPersona) body.analysisPersona = req.analysisPersona;
    if (req.callbackUrl) body.callbackUrl = req.callbackUrl;
    const resp = await this.request<IngestResponse & { rawFindingsCount?: number }>("POST", "/ingest", body);
    const data = resp.data;
    return { ...data, findingsIngested: data.findingsIngested ?? data.rawFindingsCount ?? 0 };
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
    type PersonaEntry = { persona: PersonaType; label: string; description: string };
    const resp = await this.request<
      | PersonaEntry[]
      | { personas?: Record<string, { name?: string; description?: string }> }
      | null
    >("GET", "/personas");
    const data = resp.data;
    if (Array.isArray(data)) return data;
    const catalog = data?.personas;
    if (!catalog || typeof catalog !== "object" || Array.isArray(catalog)) return [];
    return Object.entries(catalog).map(([key, info]) => ({
      persona: key as PersonaType,
      label: info?.name ?? key,
      description: info?.description ?? "",
    }));
  }

  async listTools(): Promise<{ tool: ToolFormat; label: string }[]> {
    type ToolEntry = { tool: ToolFormat; label: string };
    const resp = await this.request<
      | ToolEntry[]
      | { tools?: Record<string, { name?: string }> }
      | null
    >("GET", "/tools");
    const data = resp.data;
    if (Array.isArray(data)) return data;
    const catalog = data?.tools;
    if (!catalog || typeof catalog !== "object" || Array.isArray(catalog)) return [];
    return Object.entries(catalog).map(([key, info]) => ({
      tool: key as ToolFormat,
      label: info?.name ?? key,
    }));
  }


  async health(): Promise<{ status: string; version: string }> {
    const resp = await this.request<{ status: string; version: string }>(
      "GET",
      "/health",
    );
    // Pipeline health is a public liveness endpoint and intentionally returns
    // the health document directly rather than the standard success/data envelope.
    return resp.data ?? (resp as unknown as { status: string; version: string });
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
    // No API-key route (/pipeline/runs/compare is read as a run id): see CloyNotSupportedError.
    void runId1;
    void runId2;
    throw new CloyNotSupportedError("compareRuns");
  }

  async retryRun(runId: string, overrides?: Partial<PipelineRunRequest>): Promise<PipelineRunResponse> {
    void runId;
    void overrides;
    throw new CloyNotSupportedError("retryRun");
  }

  async exportFindings(
    runId: string,
    format: "json" | "csv" | "sarif" | "markdown" = "json",
  ): Promise<string> {
    void runId;
    void format;
    throw new CloyNotSupportedError("exportFindings");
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
    const result = await this.getRunResults(runId);
    for (let offset = 0; offset < result.findings.length; offset += pageSize) {
      yield result.findings.slice(offset, offset + pageSize);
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
      ...sdkHeaders(),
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
      this._inspectResponse(resp, `/webhooks/${webhookId}/trigger`);
      const json = (await readJson(resp)) as { data?: { triggered: boolean; runId?: string } } & { triggered: boolean; runId?: string };
      if (!resp.ok) throw resolveCloyError(maskSecretText(describeApiError(json, resp.statusText)), resp.status, json);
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
