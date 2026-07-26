/**
 * @fileoverview Core HTTP client for the Cloy Pipeline API (`/api/v1/pipeline/*`).
 *
 * Responsibilities: authenticated pipeline HTTP I/O, retry/idempotency, SSE and
 * polling wait helpers, run/findings/webhook/persona/metrics surface.
 * Boundaries: does not own MCP, extensions, SIEM, or key-management clients —
 * those live in sibling modules and share {@link resolveAuthHeaders}.
 * System interactions: `fetch` → Cloy API; auth via `auth.ts`; typed errors via
 * `errors.ts`; request normalization via `pipeline.ts`.
 *
 * @packageDocumentation
 * @module Client
 */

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
const MAX_POLL_DURATION = 1_800_000; // 30 min
export const SDK_VERSION = "2.0.1";

export type SdkEvent = "request" | "response" | "error" | "retry" | "rateLimited";
export type SdkEventHandler = (event: { type: SdkEvent; data: unknown }) => void;

// Methods that get an auto-injected Idempotency-Key to prevent duplicate execution on network retry
const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
// Transient status codes the SDK will transparently retry
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/** Cryptographically random URL-safe base64 string (no Node crypto dep — works in browser & edge runtimes too) */
function randomToken(bytes = 16): string {
  const buf = new Uint8Array(bytes);
  (globalThis.crypto || require("crypto").webcrypto).getRandomValues(buf);
  return btoa(String.fromCharCode(...buf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Main client for the Cloy Pipeline API.
 *
 * Provides methods to start and manage security scans, poll for results,
 * ingest findings from third-party tools, manage webhooks, list personas
 * and tools, and retrieve pipeline metrics.
 *
 * @remarks
 * Authentication can be provided via API key (`cloy_sk_*`) or bearer token.
 * The client includes automatic retry with exponential backoff for transient
 * errors (429, 502, 503, 504) and supports SSE-based event streaming for
 * real-time run status updates.
 *
 * @example
 * ```typescript
 * const client = new CloyClient({ apiKey: "cloy_sk_live_..." });
 * const result = await client.runAndWait({
 *   persona: "pentester",
 *   target: "https://example.com"
 * });
 * ```
 */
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

  /**
   * Create a new CloyClient instance.
   *
   * @param config - Authentication and configuration options
   * @param config.apiKey - A `cloy_sk_*` API key (required unless bearerToken is provided)
   * @param config.bearerToken - A JWT bearer token for session-based auth
   * @param config.baseUrl - Base URL for the Cloy API (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in milliseconds (default: 30000)
   * @param config.pollIntervalMs - Polling interval in milliseconds (default: 5000)
   * @param config.maxWaitMs - Maximum polling duration in milliseconds (default: 1800000)
   * @param config.keepAlive - Enable HTTP keep-alive (default: true)
   * @param config.cacheResults - Cache getRunResults in memory (default: false)
   * @param config.cacheTtlMs - Cache TTL in milliseconds (default: 30000)
   * @param config.onRequest - Callback invoked before each API request
   * @param config.onResponse - Callback invoked after each API response
   * @throws {Error} When neither apiKey nor bearerToken is provided
   * @throws {Error} When the API key format is invalid
   */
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

  /**
   * Register an event handler for SDK lifecycle events.
   *
   * @param event - The event type to listen for
   * @param handler - Callback invoked when the event fires
   *
   * @example
   * client.on("rateLimited", ({ data }) => console.log("Rate limited:", data));
   */
  on(event: SdkEvent, handler: SdkEventHandler): void {
    if (!this._eventHandlers.has(event)) this._eventHandlers.set(event, new Set());
    this._eventHandlers.get(event)!.add(handler);
  }

  /**
   * Remove a previously registered event handler.
   *
   * @param event - The event type
   * @param handler - The handler to remove
   */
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

  // ===========================================================================
  // HTTP HELPERS
  // ===========================================================================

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
      // Caller-supplied key wins; otherwise auto-generate so network retries are safe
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
        // Not a transient error — handle normally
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

      // Transient error — maybe retry
      if (attempt === MAX_RETRIES) {
        lastErr = new CloyApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
        this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
        this._emit("error", { method, path, statusCode: resp.status, error: lastErr.message, requestId: this._lastRequestId });
        break;
      }

      // Honour Retry-After header (seconds)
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

  // ===========================================================================
  // PIPELINE RUNS
  // ===========================================================================

  /**
   * Start a new security scan.
   *
   * Validates the target URL against private IP ranges for security,
   * normalizes the request, and submits it to the pipeline API.
   *
   * @param req - The pipeline run parameters
   * @param req.persona - The security agent persona to use
   * @param req.target - The target URL or identifier to scan
   * @param req.scanType - Scan depth profile
   * @param req.metadata - Additional metadata for the run
   * @returns The created run details including runId
   * @throws {Error} When the target URL is invalid or resolves to a private IP
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const run = await client.startRun({
   *   persona: "pentester",
   *   target: "https://example.com"
   * });
   */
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
    // Backend defaults sessionId to runId when omitted — surface for cross-client linking.
    if (!data.sessionId) {
      data.sessionId =
        (data as { unifiedSessionId?: string }).unifiedSessionId ?? data.runId;
    }
    return data;
  }

  /**
   * Get the current status of a pipeline run.
   *
   * @param runId - The ID of the pipeline run
   * @returns The current run status including progress and findings count
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const status = await client.getRunStatus("run_abc123");
   * console.log(status.status, status.progress);
   */
  async getRunStatus(runId: string): Promise<PipelineRunStatus> {
    const resp = await this.request<PipelineRunStatus>(
      "GET",
      `/runs/${runId}`,
    );
    return resp.data;
  }

  /**
   * Get the full results of a completed pipeline run.
   *
   * Results include all findings, severity summary, and scan metadata.
   * Optionally cached in memory when `cacheResults` is enabled on the client.
   *
   * @param runId - The ID of the pipeline run
   * @returns The complete run results including findings
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const results = await client.getRunResults("run_abc123");
   * console.log(results.findings.length, results.summary);
   */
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

  /**
   * Cancel a running or pending pipeline run.
   *
   * @param runId - The ID of the pipeline run to cancel
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * await client.cancelRun("run_abc123");
   */
  async cancelRun(runId: string): Promise<void> {
    await this.request("POST", `/runs/${runId}/cancel`);
  }

  /**
   * List pipeline runs with optional filters and pagination.
   *
   * @param options - Optional filter and pagination parameters
   * @param options.status - Filter by run status
   * @param options.persona - Filter by persona type
   * @param options.limit - Maximum number of runs to return
   * @param options.offset - Number of runs to skip
   * @param options.since - Only return runs after this ISO date
   * @param options.until - Only return runs before this ISO date
   * @returns A paginated list of runs with total count and hasMore flag
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const { runs, hasMore } = await client.listRuns({ status: "completed", limit: 10 });
   */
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

  // ===========================================================================
  // POLL UNTIL COMPLETE
  // ===========================================================================

  /**
   * Start a pipeline run and wait until completion.
   *
   * Prefers SSE event streaming; if the stream is unavailable (connect/read
   * failure), emits a `retry` event and continues via adaptive polling.
   * Terminal run failures from SSE (`failed` / `cancelled` / `timeout`) are
   * re-thrown — they are never converted into a polling "success" path.
   *
   * @param req - The pipeline run parameters
   * @param onProgress - Optional callback invoked with status updates during the run
   * @returns The complete run results
   * @throws {CloyApiError} When the run fails, is cancelled, times out, or the API errors
   *
   * @example
   * const result = await client.runAndWait(
   *   { persona: "pentester", target: "https://example.com" },
   *   (status) => console.log(`Progress: ${status.progress}%`)
   * );
   */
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

  /**
   * Wait for a run to complete using SSE event streaming.
   *
   * Connects to the `/runs/{id}/events` SSE endpoint for real-time
   * status updates. Callers that want polling on transport failure should
   * use {@link runAndWait}, which logs and continues via polling only for
   * non-terminal stream errors.
   *
   * @param runId - The ID of the pipeline run
   * @param onProgress - Optional callback invoked with each status event
   * @returns The complete run results
   * @throws {CloyApiError} When the run fails, is cancelled, or the stream closes prematurely
   */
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

  /**
   * Wait for a run to complete using adaptive polling.
   *
   * Polls the run status endpoint with an adaptive interval that
   * increases while the run is in progress. Also used by {@link runAndWait}
   * when SSE is unavailable (after emitting a `retry` event).
   *
   * @param runId - The ID of the pipeline run
   * @param onProgress - Optional callback invoked with each poll result
   * @returns The complete run results
   * @throws {CloyApiError} When the run fails, is cancelled, times out, or the API errors
   */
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

  /**
   * Get the request ID of the most recent API request.
   *
   * Useful for correlating SDK requests with backend logs.
   *
   * @returns The last request ID (X-Cloy-Request-Id header value)
   */
  getLastRequestId(): string {
    return this._lastRequestId;
  }

  // ===========================================================================
  // FINDINGS
  // ===========================================================================

  /**
   * Convenience method to get findings from a completed run's results.
   *
   * @param runId - The ID of the pipeline run
   * @returns The array of findings from the run
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const findings = await client.getFindings("run_abc123");
   */
  async getFindings(runId: string): Promise<Finding[]> {
    const result = await this.getRunResults(runId);
    return result.findings;
  }

  /**
   * Update the status or metadata of a pipeline run.
   *
   * Useful for marking runs as remediated from an external tool
   * or attaching additional metadata after completion.
   *
   * @param runId - The ID of the pipeline run
   * @param update - Partial status update payload
   * @param update.status - New status value
   * @param update.source - Source identifier for the update
   * @param update.metadata - Arbitrary metadata to attach
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * await client.updateRunStatus("run_abc123", { status: "remediated", source: "jira" });
   */
  async updateRunStatus(
    runId: string,
    update: { status?: string; source?: string; metadata?: Record<string, unknown> },
  ): Promise<void> {
    await this.request('PATCH', `/runs/${runId}/status`, update);
  }

  // ===========================================================================
  // INGESTION (import results from other security tools)
  // ===========================================================================

  /**
   * Ingest security tool results for AI-powered false positive filtering.
   *
   * Accepts results from supported third-party security tools and returns
   * an analysis with true/false positive classifications.
   *
   * @param req - The ingestion request with tool format and data
   * @param req.tool - The source tool format (e.g., "sarif", "semgrep", "trivy")
   * @param req.data - The raw tool output data
   * @param req.target - Optional target identifier
   * @returns The ingestion response with an ingestId for polling results
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const ingest = await client.ingest({ tool: "sarif", data: sarifOutput });
   */
  async ingest(req: IngestRequest): Promise<IngestResponse> {
    const resp = await this.request<IngestResponse>("POST", "/ingest", req);
    return resp.data;
  }

  /**
   * Get the analysis results from a previous ingestion.
   *
   * @param ingestId - The ID returned from the ingest call
   * @returns The analysis results including findings and true/false positive counts
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const results = await client.getIngestResults("ingest_abc123");
   * console.log(results.truePositives, results.falsePositives);
   */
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

  // ===========================================================================
  // WEBHOOKS
  // ===========================================================================

  /**
   * Register a new pipeline webhook to auto-trigger scans.
   *
   * @param req - The webhook registration parameters
   * @returns The created webhook details including secret and endpoint URL
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const webhook = await client.createWebhook({
   *   name: "pr-scan",
   *   triggerType: "on_pr",
   *   persona: "pentester",
   *   target: "https://example.com"
   * });
   */
  async createWebhook(req: WebhookRegistration): Promise<WebhookResponse> {
    const resp = await this.request<WebhookResponse>(
      "POST",
      "/webhooks",
      req,
    );
    return resp.data;
  }

  /**
   * List all registered pipeline webhooks.
   *
   * @returns An array of registered webhook configurations
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const webhooks = await client.listWebhooks();
   */
  async listWebhooks(): Promise<WebhookResponse[]> {
    const resp = await this.request<{ webhooks: WebhookResponse[] }>(
      "GET",
      "/webhooks",
    );
    return resp.data.webhooks;
  }

  /**
   * Delete a pipeline webhook.
   *
   * @param webhookId - The ID of the webhook to delete
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * await client.deleteWebhook("wh_abc123");
   */
  async deleteWebhook(webhookId: string): Promise<void> {
    await this.request("DELETE", `/webhooks/${webhookId}`);
  }

  // ===========================================================================
  // PERSONAS & TOOLS
  // ===========================================================================

  /**
   * List available security agent personas.
   *
   * @returns An array of persona definitions with labels and descriptions
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const personas = await client.listPersonas();
   * console.log(personas.map(p => p.label));
   */
  async listPersonas(): Promise<
    { persona: PersonaType; label: string; description: string }[]
  > {
    const resp = await this.request<
      { persona: PersonaType; label: string; description: string }[]
    >("GET", "/personas");
    return resp.data;
  }

  /**
   * List supported third-party security tool formats for ingestion.
   *
   * @returns An array of supported tool formats with display labels
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const tools = await client.listTools();
   */
  async listTools(): Promise<{ tool: ToolFormat; label: string }[]> {
    const resp = await this.request<{ tool: ToolFormat; label: string }[]>(
      "GET",
      "/tools",
    );
    return resp.data;
  }

  // ===========================================================================
  // HEALTH
  // ===========================================================================

  /**
   * Check the pipeline API health status.
   *
   * @returns The API health status and version
   * @throws {CloyApiError} When the API is unhealthy
   *
   * @example
   * const health = await client.health();
   * console.log(health.status, health.version);
   */
  async health(): Promise<{ status: string; version: string }> {
    const resp = await this.request<{ status: string; version: string }>(
      "GET",
      "/health",
    );
    return resp.data;
  }

  // ===========================================================================
  // METRICS + TEMPLATES
  // ===========================================================================

  /**
   * Get pipeline usage metrics for the tenant.
   *
   * @returns Pipeline metrics including total runs, success rate, and finding statistics
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const metrics = await client.getMetrics();
   * console.log(metrics.totalRuns, metrics.successRate);
   */
  async getMetrics(): Promise<PipelineMetrics> {
    const resp = await this.request<PipelineMetrics>("GET", "/metrics");
    return resp.data;
  }

  /**
   * Get a CI/CD integration template for a specific platform.
   *
   * Supports GitHub Actions, GitLab CI, Jenkins, CircleCI, and others.
   *
   * @param platform - The CI/CD platform name (e.g., "github", "gitlab", "jenkins")
   * @returns The template content, filename, and description
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const template = await client.getTemplate("github");
   */
  async getTemplate(platform: string): Promise<PipelineTemplate> {
    const resp = await this.request<PipelineTemplate>("GET", `/templates/${encodeURIComponent(platform)}`);
    return resp.data;
  }

  // ===========================================================================
  // RUN MANAGEMENT (extended)
  // ===========================================================================

  /**
   * Compare findings between two pipeline runs.
   *
   * Useful for regression testing and tracking finding lifecycle
   * across repeated scans of the same target.
   *
   * @param runId1 - The baseline run ID
   * @param runId2 - The target run ID to compare against
   * @returns A diff of new, fixed, and regressed findings with summary counts
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const diff = await client.compareRuns("run_abc", "run_def");
   * console.log(`New: ${diff.summary.newCount}, Fixed: ${diff.summary.fixedCount}`);
   */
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

  /**
   * Retry a failed or cancelled pipeline run.
   *
   * Creates a new run with the same parameters as the original,
   * optionally overriding specific fields.
   *
   * @param runId - The ID of the failed or cancelled run to retry
   * @param overrides - Optional parameter overrides for the retried run
   * @returns The new run details
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const retry = await client.retryRun("run_failed_abc", { maxIterations: 10 });
   */
  async retryRun(runId: string, overrides?: Partial<PipelineRunRequest>): Promise<PipelineRunResponse> {
    const resp = await this.request<PipelineRunResponse>(
      "POST",
      `/runs/${runId}/retry`,
      overrides ?? {},
    );
    return resp.data;
  }

  /**
   * Export findings from a completed run in the specified format.
   *
   * @param runId - The ID of the pipeline run
   * @param format - The export format: "json", "csv", "sarif", or "markdown"
   * @returns The exported content as a string
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const sarif = await client.exportFindings("run_abc123", "sarif");
   */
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

  /**
   * Paginate through all pipeline runs using an async generator.
   *
   * Automatically fetches subsequent pages as the generator is consumed.
   *
   * @param options - Optional filter and pagination parameters
   * @param options.status - Filter by run status
   * @param options.persona - Filter by persona type
   * @param options.pageSize - Number of runs per page (default: 50)
   * @param options.since - Only return runs after this ISO date
   * @returns An async generator yielding batches of runs
   *
   * @example
   * for await (const batch of client.iterRuns({ status: "completed" })) {
   *   for (const run of batch) processRun(run);
   * }
   */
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

  /**
   * Paginate through findings of a completed run using an async generator.
   *
   * @param runId - The ID of the pipeline run
   * @param pageSize - Number of findings per yielded batch (default: 100)
   * @returns An async generator yielding batches of findings
   *
   * @example
   * for await (const batch of client.iterFindings("run_abc123")) {
   *   processFindings(batch);
   * }
   */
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

  // ===========================================================================
  // WEBHOOK TRIGGER (external)
  // ===========================================================================

  /**
   * Trigger a registered pipeline webhook externally.
   *
   * Used by CI/CD tools to trigger scans. Sends `X-Cloy-Webhook-Secret`
   * for authentication and an optional `X-Cloy-Signature: sha256=<hex>`
   * header for payload integrity verification.
   *
   * @param webhookId - The ID of the webhook to trigger
   * @param secret - The webhook secret for HMAC signing
   * @param payload - The trigger payload data
   * @returns Whether the webhook was triggered successfully and the resulting run ID
   * @throws {CloyApiError} When the API returns an error
   *
   * @example
   * const result = await client.triggerWebhook("wh_abc123", "secret", { ref: "main" });
   */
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

// =============================================================================
// UTILS
// =============================================================================

async function hmacSha256(secret: string, data: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, enc.encode(data));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
