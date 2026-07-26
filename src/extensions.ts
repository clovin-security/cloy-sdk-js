/**
 * @fileoverview Extension Platform API client.
 *
 * @packageDocumentation
 * @module Extensions
 */

import type {
  CloyAuthConfig,
  ApiResponse,
  CreateSessionRequest,
  ExtensionSession,
  ActivityEvent,
  HeartbeatRequest,
  ExtensionAgentRunRequest,
  ExtensionAgentRunStatus,
  SecurityIncidentReport,
} from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

const BASE_PATH = "/api/v1/integrations/extensions";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/**
 * Client for the Cloy Extension Platform API.
 *
 * Manages cloud IDE extension sessions, activity logging, heartbeat
 * monitoring, agent runs, browser automation commands, and the CLI
 * bridge for agent-to-IDE communication.
 *
 * @remarks
 * Requires a Bearer token (JWT) for authentication. Sessions provide
 * short-lived tokens that must be refreshed before expiry.
 * Browser automation commands are routed via WebSocket to the extension.
 *
 * @example
 * ```typescript
 * const ext = new ExtensionsClient({ bearerToken: "jwt..." });
 * const session = await ext.createSession({
 *   platform: "vscode",
 *   platformVersion: "1.85.0",
 *   extensionVersion: "2.0.1",
 *   machineId: "m1-abc123"
 * });
 * ```
 */
export class ExtensionsClient {
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly auth: Pick<CloyAuthConfig, "apiKey" | "bearerToken">;
  private _lastRequestId = "";

  /**
   * Create a new ExtensionsClient.
   *
   * @param config - Authentication and configuration options
   * @param config.bearerToken - Bearer token (JWT) for the Extension Platform API
   * @param config.apiKey - Fallback API key if bearerToken is not provided
   * @param config.baseUrl - Base URL for the Cloy API (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in milliseconds (default: 30000)
   * @throws {Error} When neither bearerToken nor apiKey is provided
   */
  constructor(config: CloyAuthConfig) {
    const bearer = config.bearerToken?.trim();
    const apiKey = config.apiKey?.trim();
    if (!bearer && !apiKey) {
      throw new Error("ExtensionsClient requires bearerToken or apiKey");
    }
    this.auth = {
      bearerToken: bearer || undefined,
      apiKey: apiKey || undefined,
    };
    this.baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout || DEFAULT_TIMEOUT;
  }

  /**
   * Update the bearer token used for API requests.
   *
   * Call this after a session token refresh to keep the client authenticated.
   *
   * @param token - The new bearer token
   * @throws {Error} When token is empty
   */
  setToken(token: string): void {
    if (!token?.trim()) throw new Error("ExtensionsClient requires a non-empty token");
    this.auth = { bearerToken: token.trim(), apiKey: undefined };
  }

  /**
   * Get the request ID of the most recent API request.
   *
   * @returns The last X-Cloy-Request-Id header value
   */
  getLastRequestId(): string {
    return this._lastRequestId;
  }

  // ===========================================================================
  // HTTP HELPER
  // ===========================================================================

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    query?: Record<string, string>,
  ): Promise<ApiResponse<T>> {
    let url = `${this.baseUrl}${BASE_PATH}${path}`;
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
        const json = await resp.json();
        if (!resp.ok) {
          const errMsg = json?.detail || json?.message || json?.error || resp.statusText;
          throw new ExtensionsApiError(errMsg, resp.status, json);
        }
        return json as ApiResponse<T>;
      }

      if (attempt === MAX_RETRIES) {
        lastErr = new ExtensionsApiError(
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
    }
    throw lastErr;
  }

  // ===========================================================================
  // SESSIONS
  // ===========================================================================

  /**
   * Create a new extension session.
   *
   * Returns a session with a short-lived token that must be refreshed
   * before `tokenExpiresAt`. The session also provides heartbeat and
   * WebSocket endpoint details.
   *
   * @param req - Session creation parameters including platform and machine info
   * @param req.platform - The IDE platform (vscode, cursor, windsurf, etc.)
   * @param req.platformVersion - Version of the IDE platform
   * @param req.extensionVersion - Version of the Cloy extension
   * @param req.machineId - Unique machine identifier
   * @returns The created session with token, endpoints, and capabilities
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const session = await ext.createSession({
   *   platform: "vscode",
   *   platformVersion: "1.85.0",
   *   extensionVersion: "2.0.1",
   *   machineId: "m1-abc123"
   * });
   */
  async createSession(req: CreateSessionRequest): Promise<ExtensionSession> {
    const resp = await this.request<ExtensionSession>("POST", "/sessions", req);
    return resp.data;
  }

  /**
   * Rotate the session token before it expires.
   *
   * Call this when `(tokenExpiresAt - now) < refreshBeforeSeconds`
   * to maintain an active session without interruption.
   *
   * @param sessionId - The ID of the session to refresh
   * @param currentToken - The current (still valid) session token
   * @returns The updated session with a new token and expiry
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const refreshed = await ext.refreshSession(session.sessionId, session.token);
   * ext.setToken(refreshed.token);
   */
  async refreshSession(sessionId: string, currentToken: string): Promise<{
    sessionId: string;
    token: string;
    tokenExpiresAt: string;
  }> {
    const resp = await this.request<{ sessionId: string; token: string; tokenExpiresAt: string }>(
      "POST",
      `/sessions/${sessionId}/refresh`,
      { currentToken },
    );
    return resp.data;
  }

  /**
   * Terminate a session explicitly.
   *
   * Called when the IDE closes or the user disconnects to clean up
   * server-side session resources.
   *
   * @param sessionId - The ID of the session to terminate
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * await ext.terminateSession(session.sessionId);
   */
  async terminateSession(sessionId: string): Promise<void> {
    await this.request("POST", `/sessions/${sessionId}/end`);
  }

  /**
   * List all active extension sessions for the tenant.
   *
   * @param tenantId - The tenant ID to list sessions for
   * @returns A list of active sessions with total count
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const { sessions } = await ext.listSessions("tenant_abc");
   */
  async listSessions(tenantId: string): Promise<{ sessions: Record<string, unknown>[]; total: number }> {
    const query: Record<string, string> = {};
    if (tenantId) query.tenantId = tenantId;
    const resp = await this.request<{ sessions: Record<string, unknown>[]; total: number }>(
      "GET",
      "/sessions",
      undefined,
      query,
    );
    return resp.data;
  }

  // ===========================================================================
  // ACTIVITY LOGGING
  // ===========================================================================

  /**
   * Log a batch of activity events for a session.
   *
   * Maximum 100 events per call. Strip any source code or secrets
   * before calling — the backend enforces this but stripping client-side
   * reduces bandwidth.
   *
   * @param sessionId - The session ID these events belong to
   * @param events - Array of activity events (max 100)
   * @returns The number of events successfully logged
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * await ext.logActivity(session.sessionId, [
   *   { type: "file.scanned", timestamp: new Date().toISOString(), sessionId: session.sessionId }
   * ]);
   */
  async logActivity(sessionId: string, events: ActivityEvent[]): Promise<{ logged: number }> {
    const resp = await this.request<{ logged: number }>(
      "POST",
      `/sessions/${sessionId}/activity`,
      { events },
    );
    return resp.data;
  }

  /**
   * Log a single activity event.
   *
   * Convenience wrapper around `logActivity`.
   *
   * @param sessionId - The session ID
   * @param event - The activity event to log
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * await ext.logEvent(session.sessionId, {
   *   type: "finding.viewed", timestamp: new Date().toISOString(), sessionId: session.sessionId
   * });
   */
  async logEvent(sessionId: string, event: ActivityEvent): Promise<void> {
    await this.logActivity(sessionId, [event]);
  }

  /**
   * Query the activity log for the tenant with optional filters.
   *
   * @param options - Optional filter parameters
   * @param options.sessionId - Filter by session ID
   * @param options.eventType - Filter by event type
   * @param options.limit - Maximum number of events to return
   * @param options.offset - Number of events to skip
   * @returns A list of matching activity events with total count
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const { events } = await ext.queryActivity({ eventType: "scan.completed", limit: 10 });
   */
  async queryActivity(options?: {
    sessionId?: string;
    eventType?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ events: Record<string, unknown>[]; total: number }> {
    const query: Record<string, string> = {};
    if (options?.sessionId) query.sessionId = options.sessionId;
    if (options?.eventType) query.type = options.eventType;
    if (options?.limit) query.limit = String(options.limit);
    if (options?.offset) query.offset = String(options.offset);
    const resp = await this.request<{ events: Record<string, unknown>[]; total: number }>(
      "GET",
      "/activity",
      undefined,
      query,
    );
    return resp.data;
  }

  // ===========================================================================
  // HEARTBEAT
  // ===========================================================================

  /**
   * Send a keep-alive heartbeat for a session.
   *
   * Must be sent every `heartbeatIntervalSeconds` (returned in createSession).
   * Failure to heartbeat causes the session to become IDLE after `maxIdleMinutes`.
   *
   * @param req - Heartbeat request with session ID and optional metrics
   * @param req.sessionId - The session to heartbeat for
   * @param req.timestamp - ISO timestamp of the heartbeat
   * @returns Acknowledgement with server time and next heartbeat interval
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const ack = await ext.heartbeat({
   *   sessionId: session.sessionId,
   *   timestamp: new Date().toISOString()
   * });
   */
  async heartbeat(req: HeartbeatRequest): Promise<{
    ack: boolean;
    serverTime: string;
    nextHeartbeatSeconds: number;
  }> {
    const resp = await this.request<{
      ack: boolean;
      serverTime: string;
      nextHeartbeatSeconds: number;
    }>("POST", "/heartbeat", req);
    return resp.data;
  }

  // ===========================================================================
  // AGENT RUNS
  // ===========================================================================

  /**
   * Trigger a server-side agent scan from the extension.
   *
   * @param sessionId - The session ID
   * @param req - Agent run request parameters
   * @returns The initial agent run status with poll/result endpoint URLs
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const run = await ext.triggerAgentRun(session.sessionId, {
   *   persona: "pentester", target: "https://example.com", sessionId: session.sessionId
   * });
   */
  async triggerAgentRun(sessionId: string, req: ExtensionAgentRunRequest): Promise<ExtensionAgentRunStatus> {
    const resp = await this.request<ExtensionAgentRunStatus>(
      "POST",
      `/sessions/${sessionId}/agent-run`,
      req,
    );
    return resp.data;
  }

  /**
   * Poll the status of an agent run.
   *
   * @param sessionId - The session ID
   * @param runId - The agent run ID
   * @returns The current status of the agent run
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async getAgentRunStatus(sessionId: string, runId: string): Promise<ExtensionAgentRunStatus> {
    const resp = await this.request<ExtensionAgentRunStatus>(
      "GET",
      `/sessions/${sessionId}/agent-runs/${runId}`,
    );
    return resp.data;
  }

  /**
   * Get the full results of a completed agent run.
   *
   * @param sessionId - The session ID
   * @param runId - The agent run ID
   * @returns The run results including all findings
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async getAgentRunResults(sessionId: string, runId: string): Promise<{
    runId: string;
    status: string;
    persona: string;
    target: string;
    findings: Record<string, unknown>[];
    findingsCount: number;
    completedAt?: string;
  }> {
    const resp = await this.request<{
      runId: string;
      status: string;
      persona: string;
      target: string;
      findings: Record<string, unknown>[];
      findingsCount: number;
      completedAt?: string;
    }>("GET", `/sessions/${sessionId}/agent-runs/${runId}`);
    return resp.data;
  }

  /**
   * Cancel a running or queued agent run.
   *
   * @param sessionId - The session ID
   * @param runId - The agent run ID to cancel
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async cancelAgentRun(sessionId: string, runId: string): Promise<void> {
    await this.request("POST", `/sessions/${sessionId}/agent-runs/${runId}/cancel`);
  }

  /**
   * Trigger an agent run and poll until completion.
   *
   * Polls the agent run status at the specified interval and returns
   * the full results once the run completes.
   *
   * @param sessionId - The session ID
   * @param req - Agent run request parameters
   * @param onStatus - Optional callback invoked with each status update
   * @param pollIntervalMs - Polling interval in milliseconds (default: 5000)
   * @param maxWaitMs - Maximum wait time in milliseconds (default: 1800000)
   * @returns The completed run results including all findings
   * @throws {ExtensionsApiError} When the run fails, is cancelled, or times out
   *
   * @example
   * const results = await ext.runAndWait(session.sessionId, { ... }, (s) => console.log(s.status));
   */
  async runAndWait(
    sessionId: string,
    req: ExtensionAgentRunRequest,
    onStatus?: (status: ExtensionAgentRunStatus) => void,
    pollIntervalMs = 5_000,
    maxWaitMs = 1_800_000,
  ): Promise<{
    runId: string;
    findings: Record<string, unknown>[];
    findingsCount: number;
    completedAt?: string;
  }> {
    const run = await this.triggerAgentRun(sessionId, req);
    const start = Date.now();

    while (Date.now() - start < maxWaitMs) {
      await sleep(pollIntervalMs);
      const status = await this.getAgentRunStatus(sessionId, run.runId);
      if (onStatus) onStatus(status);

      if (status.status === "completed") {
        return this.getAgentRunResults(sessionId, run.runId);
      }
      if (status.status === "failed" || status.status === "cancelled") {
        throw new ExtensionsApiError(
          `Agent run ${run.runId} ended with status: ${status.status}`,
          0,
          status,
        );
      }
    }
    throw new ExtensionsApiError(`Agent run ${run.runId} timed out`, 0);
  }

  // ===========================================================================
  // SECURITY AUDIT
  // ===========================================================================

  /**
   * Query the extension security audit log.
   *
   * @param options - Optional filter parameters
   * @param options.sessionId - Filter by session ID
   * @param options.limit - Maximum number of events to return
   * @returns A list of security audit events with total count
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async getSecurityAudit(options?: {
    sessionId?: string;
    limit?: number;
  }): Promise<{ events: Record<string, unknown>[]; total: number }> {
    const query: Record<string, string> = {};
    if (options?.sessionId) query.sessionId = options.sessionId;
    if (options?.limit) query.limit = String(options.limit);
    const resp = await this.request<{ events: Record<string, unknown>[]; total: number }>(
      "GET",
      "/security/audit",
      undefined,
      query,
    );
    return resp.data;
  }

  /**
   * Report a security incident from the extension.
   *
   * Incidents are logged and may trigger automatic session revocation
   * depending on severity.
   *
   * @param sessionId - The session ID
   * @param report - The incident report details
   * @returns The created event ID and whether the session was revoked
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const result = await ext.reportIncident(session.sessionId, {
   *   sessionId: session.sessionId,
   *   incidentType: "suspicious_activity",
   *   severity: "high",
   *   description: "Unexpected network request detected"
   * });
   */
  async reportIncident(sessionId: string, report: SecurityIncidentReport): Promise<{
    eventId: string;
    status: string;
    sessionRevoked: boolean;
  }> {
    const resp = await this.request<{
      eventId: string;
      status: string;
      sessionRevoked: boolean;
    }>("POST", `/sessions/${sessionId}/security-report`, report);
    return resp.data;
  }

  // ===========================================================================
  // SESSION DETAILS
  // ===========================================================================

  /**
   * Get details for a specific extension session.
   *
   * @param sessionId - The session ID
   * @returns The session details including capabilities and token expiry
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async getSession(sessionId: string): Promise<ExtensionSession> {
    const resp = await this.request<ExtensionSession>("GET", `/sessions/${sessionId}`);
    return resp.data;
  }

  // ===========================================================================
  // REMOTE BROWSER COMMANDS
  // ===========================================================================

  /**
   * Send a raw browser command to the active extension session.
   *
   * The command is routed to the browser extension via the Cloy backend WebSocket.
   *
   * @param sessionId - The session ID
   * @param action - The command action name (e.g., "navigate", "click", "fill")
   * @param params - Command parameters
   * @returns The command result with status and optional result data
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const cmd = await ext.sendCommand(sessionId, "navigate", { url: "https://example.com" });
   */
  async sendCommand(
    sessionId: string,
    action: string,
    params: Record<string, unknown> = {},
  ): Promise<{ commandId: string; status: string; result?: unknown }> {
    const resp = await this.request<{ commandId: string; status: string; result?: unknown }>(
      "POST",
      `/sessions/${sessionId}/command`,
      { action, params },
    );
    return resp.data;
  }

  /**
   * Send a command and wait for the result.
   *
   * Polls the command status until completion or timeout.
   *
   * @param sessionId - The session ID
   * @param action - The command action name
   * @param params - Command parameters
   * @param timeoutMs - Maximum time to wait in milliseconds (default: 30000)
   * @returns The command result
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async sendCommandAndWait(
    sessionId: string,
    action: string,
    params: Record<string, unknown> = {},
    timeoutMs = 30_000,
  ): Promise<unknown> {
    const cmd = await this.sendCommand(sessionId, action, params);
    if (cmd.result !== undefined) return cmd.result;

    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      await sleep(1_000);
      const poll = await this.request<{ commandId: string; status: string; result?: unknown }>(
        "GET",
        `/sessions/${sessionId}/command/${cmd.commandId}`,
      );
      if (poll.data.status === "completed") return poll.data.result;
      if (poll.data.status === "failed") {
        throw new ExtensionsApiError(`Command ${action} failed`, 0, poll.data);
      }
    }
    throw new ExtensionsApiError(`Command ${action} timed out after ${timeoutMs}ms`, 0);
  }

  /**
   * Navigate the browser to a URL.
   *
   * @param sessionId - The session ID
   * @param url - The URL to navigate to
   * @param options - Navigation options
   * @param options.waitUntil - When to consider navigation complete
   * @param options.timeoutMs - Navigation timeout in milliseconds
   * @returns The resulting page URL, title, and HTTP status
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async navigate(
    sessionId: string,
    url: string,
    options?: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeoutMs?: number },
  ): Promise<{ url: string; title: string; status: number }> {
    return this.sendCommandAndWait(sessionId, "navigate", { url, ...options }) as Promise<{
      url: string; title: string; status: number;
    }>;
  }

  /**
   * Click an element by CSS selector or XPath.
   *
   * @param sessionId - The session ID
   * @param selector - CSS selector or XPath expression
   * @param options - Click options
   * @param options.button - Mouse button to use
   * @param options.doubleClick - Whether to double-click
   * @returns Whether the click was successful and the selector used
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async click(
    sessionId: string,
    selector: string,
    options?: { button?: "left" | "right" | "middle"; doubleClick?: boolean },
  ): Promise<{ clicked: boolean; selector: string }> {
    return this.sendCommandAndWait(sessionId, "click", { selector, ...options }) as Promise<{
      clicked: boolean; selector: string;
    }>;
  }

  /**
   * Fill an input field with text.
   *
   * @param sessionId - The session ID
   * @param selector - CSS selector or XPath for the input element
   * @param value - The text to enter
   * @returns Whether the field was filled successfully
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async fill(sessionId: string, selector: string, value: string): Promise<{ filled: boolean }> {
    return this.sendCommandAndWait(sessionId, "fill", { selector, value }) as Promise<{
      filled: boolean;
    }>;
  }

  /**
   * Select an option from a `<select>` element.
   *
   * @param sessionId - The session ID
   * @param selector - CSS selector for the select element
   * @param value - The option value to select
   * @returns The selected option value
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async selectOption(sessionId: string, selector: string, value: string): Promise<{ selected: string }> {
    return this.sendCommandAndWait(sessionId, "select", { selector, value }) as Promise<{
      selected: string;
    }>;
  }

  /**
   * Hover over an element.
   *
   * @param sessionId - The session ID
   * @param selector - CSS selector for the element to hover over
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async hover(sessionId: string, selector: string): Promise<void> {
    await this.sendCommandAndWait(sessionId, "hover", { selector });
  }

  /**
   * Scroll the page or a specific element.
   *
   * @param sessionId - The session ID
   * @param options - Scroll coordinates or element selector
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async scroll(
    sessionId: string,
    options: { x?: number; y?: number; selector?: string },
  ): Promise<void> {
    await this.sendCommandAndWait(sessionId, "scroll", options);
  }

  /**
   * Wait for an element to appear in the DOM.
   *
   * @param sessionId - The session ID
   * @param selector - CSS selector for the element to wait for
   * @param timeoutMs - Maximum time to wait in milliseconds (default: 10000)
   * @returns Whether the element was found within the timeout
   * @throws {ExtensionsApiError} When the command times out
   */
  async waitForElement(
    sessionId: string,
    selector: string,
    timeoutMs = 10_000,
  ): Promise<{ found: boolean; selector: string }> {
    return this.sendCommandAndWait(sessionId, "wait_for_element", { selector }, timeoutMs) as Promise<{
      found: boolean; selector: string;
    }>;
  }

  /**
   * Take a screenshot of the current browser tab.
   *
   * @param sessionId - The session ID
   * @param options - Screenshot options
   * @param options.fullPage - Capture full page (not just viewport)
   * @param options.format - Image format (png or jpeg)
   * @returns The screenshot as a data URL with dimensions
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async takeScreenshot(
    sessionId: string,
    options?: { tabId?: number; fullPage?: boolean; format?: "png" | "jpeg" },
  ): Promise<{ dataUrl: string; width: number; height: number; format: string }> {
    return this.sendCommandAndWait(sessionId, "screenshot", options ?? {}) as Promise<{
      dataUrl: string; width: number; height: number; format: string;
    }>;
  }

  /**
   * Evaluate a JavaScript expression in the browser page context.
   *
   * @param sessionId - The session ID
   * @param script - JavaScript code to evaluate
   * @param options - Evaluation options
   * @param options.awaitPromise - Whether to await promise results
   * @returns The evaluation result and its type
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async evaluateJs(
    sessionId: string,
    script: string,
    options?: { tabId?: number; awaitPromise?: boolean },
  ): Promise<{ result: unknown; type: string }> {
    return this.sendCommandAndWait(sessionId, "evaluate", { script, ...options }) as Promise<{
      result: unknown; type: string;
    }>;
  }

  /**
   * Get a full DOM snapshot of the current page.
   *
   * Includes HTML, forms, links, scripts, accessibility tree, and
   * detected security issues.
   *
   * @param sessionId - The session ID
   * @param options - Snapshot options
   * @param options.maxHtmlBytes - Maximum HTML content to capture
   * @returns A complete DOM snapshot with security analysis
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async getDomSnapshot(
    sessionId: string,
    options?: { tabId?: number; maxHtmlBytes?: number },
  ): Promise<{
    url: string;
    title: string;
    html: string;
    forms: unknown[];
    links: unknown[];
    scripts: unknown[];
    securityIssues: string[];
    capturedAt: string;
  }> {
    return this.sendCommandAndWait(sessionId, "dom_snapshot", options ?? {}) as Promise<{
      url: string; title: string; html: string; forms: unknown[]; links: unknown[];
      scripts: unknown[]; securityIssues: string[]; capturedAt: string;
    }>;
  }

  /**
   * Get the network request log for a tab.
   *
   * @param sessionId - The session ID
   * @param options - Filter options
   * @param options.limit - Maximum entries to return
   * @param options.resourceType - Filter by resource type
   * @returns Network log entries with total count
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async getNetworkLog(
    sessionId: string,
    options?: { tabId?: number; limit?: number; resourceType?: string },
  ): Promise<{ entries: Record<string, unknown>[]; total: number }> {
    return this.sendCommandAndWait(sessionId, "get_network_log", options ?? {}) as Promise<{
      entries: Record<string, unknown>[]; total: number;
    }>;
  }

  /**
   * Get the console output log for a tab.
   *
   * @param sessionId - The session ID
   * @param options - Filter options
   * @param options.limit - Maximum entries to return
   * @param options.level - Filter by log level
   * @returns Console log entries with total count
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async getConsoleLog(
    sessionId: string,
    options?: { tabId?: number; limit?: number; level?: "log" | "warn" | "error" },
  ): Promise<{ entries: Record<string, unknown>[]; total: number }> {
    return this.sendCommandAndWait(sessionId, "get_console_log", options ?? {}) as Promise<{
      entries: Record<string, unknown>[]; total: number;
    }>;
  }

  /**
   * Get cookies for the current session or a specific URL.
   *
   * Returns both cookie values and security flag issues detected.
   *
   * @param sessionId - The session ID
   * @param url - Optional URL to filter cookies for
   * @returns Cookies and any security flag issues found
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async getCookies(
    sessionId: string,
    url?: string,
  ): Promise<{ cookies: Record<string, unknown>[]; flagIssues: Record<string, unknown>[] }> {
    return this.sendCommandAndWait(sessionId, "get_cookies", url ? { url } : {}) as Promise<{
      cookies: Record<string, unknown>[]; flagIssues: Record<string, unknown>[];
    }>;
  }

  /**
   * Get localStorage and sessionStorage contents for a tab.
   *
   * @param sessionId - The session ID
   * @param options - Options
   * @param options.tabId - The tab to inspect
   * @returns The localStorage and sessionStorage contents
   * @throws {ExtensionsApiError} When the command fails or times out
   */
  async getStorage(
    sessionId: string,
    options?: { tabId?: number },
  ): Promise<{ localStorage: Record<string, string>; sessionStorage: Record<string, string> }> {
    return this.sendCommandAndWait(sessionId, "get_storage", options ?? {}) as Promise<{
      localStorage: Record<string, string>; sessionStorage: Record<string, string>;
    }>;
  }

  // ===========================================================================
  // ACTIVITY SUMMARY
  // ===========================================================================

  /**
   * Get aggregate activity statistics for a session.
   *
   * @param sessionId - The session ID
   * @returns Activity summary with event counts by type and time range
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async getActivitySummary(sessionId: string): Promise<{
    sessionId: string;
    totalEvents: number;
    byType: Record<string, number>;
    firstEventAt: string;
    lastEventAt: string;
  }> {
    const resp = await this.request<{
      sessionId: string;
      totalEvents: number;
      byType: Record<string, number>;
      firstEventAt: string;
      lastEventAt: string;
    }>("GET", `/sessions/${sessionId}/activity-summary`);
    return resp.data;
  }

  // ===========================================================================
  // AGENT RUN HISTORY
  // ===========================================================================

  /**
   * List all agent runs for the tenant with optional filters.
   *
   * @param options - Optional filter parameters
   * @param options.status - Filter by run status
   * @param options.sessionId - Filter by session ID
   * @param options.limit - Maximum runs to return
   * @param options.offset - Number of runs to skip
   * @returns A list of agent runs with total count
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async listAgentRuns(options?: {
    status?: string;
    sessionId?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ runs: ExtensionAgentRunStatus[]; total: number }> {
    const query: Record<string, string> = {};
    if (options?.status) query.status = options.status;
    if (options?.sessionId) query.sessionId = options.sessionId;
    if (options?.limit !== undefined) query.limit = String(options.limit);
    if (options?.offset !== undefined) query.offset = String(options.offset);
    const resp = await this.request<{ runs: ExtensionAgentRunStatus[]; total: number }>(
      "GET",
      "/agents/runs",
      undefined,
      query,
    );
    return resp.data;
  }

  // ===========================================================================
  // CLI ↔ EXTENSION BRIDGE
  // ===========================================================================

  /**
   * Register a CLI agent instance for IDE extension discovery.
   *
   * Called by the CLI agent on startup and periodically to maintain
   * its presence in the extension bridge.
   *
   * @param req - CLI agent registration details
   * @param req.machineId - Unique machine identifier
   * @param req.cliVersion - Version of the CLI agent
   * @param req.hostname - Optional hostname for display
   * @param req.capabilities - Optional list of capabilities
   * @param req.activePersonas - Currently active security personas
   * @param req.metadata - Optional arbitrary metadata
   * @returns The assigned agent ID and registration status
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const { agentId } = await ext.registerCliAgent({
   *   machineId: "m1-abc",
   *   cliVersion: "1.0.0"
   * });
   */
  async registerCliAgent(req: {
    machineId: string;
    cliVersion: string;
    hostname?: string;
    capabilities?: string[];
    activePersonas?: string[];
    metadata?: Record<string, unknown>;
  }): Promise<{ agentId: string; status: string }> {
    const resp = await this.request<{ agentId: string; status: string }>(
      "POST",
      "/cli/register",
      req,
    );
    return resp.data;
  }

  /**
   * List all registered CLI agents for the tenant.
   *
   * @returns A list of registered CLI agents with total count
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async listCliAgents(): Promise<{
    agents: Record<string, unknown>[];
    total: number;
  }> {
    const resp = await this.request<{
      agents: Record<string, unknown>[];
      total: number;
    }>("GET", "/cli/agents");
    return resp.data;
  }

  /**
   * Send a CLI agent heartbeat to maintain online status.
   *
   * Returns any pending messages queued for this agent by the IDE extension.
   *
   * @param req - Heartbeat parameters
   * @param req.machineId - Unique machine identifier
   * @param req.agentId - Optional registered agent ID
   * @param req.activePersonas - Currently active personas
   * @returns Acknowledgement with server time and any pending messages
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const { pendingMessages } = await ext.cliHeartbeat({ machineId: "m1-abc" });
   */
  async cliHeartbeat(req: {
    machineId: string;
    agentId?: string;
    activePersonas?: string[];
  }): Promise<{
    ack: boolean;
    serverTime: string;
    pendingMessages: Record<string, unknown>[];
  }> {
    const resp = await this.request<{
      ack: boolean;
      serverTime: string;
      pendingMessages: Record<string, unknown>[];
    }>("POST", "/cli/heartbeat", req);
    return resp.data;
  }

  /**
   * Send a message or command from the IDE extension to a CLI agent.
   *
   * The CLI agent picks it up via heartbeat polling.
   *
   * @param req - Message parameters
   * @param req.targetAgentId - The target CLI agent ID
   * @param req.action - The action or command to execute
   * @param req.payload - Optional action payload
   * @returns The created message ID and initial status
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async sendCliMessage(req: {
    targetAgentId: string;
    action: string;
    payload?: Record<string, unknown>;
  }): Promise<{ messageId: string; status: string }> {
    const resp = await this.request<{ messageId: string; status: string }>(
      "POST",
      "/cli/message",
      req,
    );
    return resp.data;
  }

  /**
   * CLI agent responds to a bridge message from the IDE extension.
   *
   * @param messageId - The message ID to respond to
   * @param response - The response payload
   * @returns The updated message ID and status
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async respondToCliMessage(
    messageId: string,
    response: Record<string, unknown>,
  ): Promise<{ messageId: string; status: string }> {
    const resp = await this.request<{ messageId: string; status: string }>(
      "POST",
      "/cli/respond",
      { messageId, response },
    );
    return resp.data;
  }

  /**
   * Get the current status of a CLI bridge message.
   *
   * @param messageId - The message ID to check
   * @returns The message details including current status and any response
   * @throws {ExtensionsApiError} When the API returns an error
   */
  async getCliMessageStatus(messageId: string): Promise<Record<string, unknown>> {
    const resp = await this.request<Record<string, unknown>>(
      "GET",
      `/cli/messages/${messageId}`,
    );
    return resp.data;
  }

  /**
   * Send a message to a CLI agent and poll until a response is received.
   *
   * Returns the full message including the response payload.
   *
   * @param req - The message request parameters
   * @param req.targetAgentId - The target CLI agent ID
   * @param req.action - The action or command to execute
   * @param req.payload - Optional action payload
   * @param pollIntervalMs - Polling interval in milliseconds (default: 2000)
   * @param maxWaitMs - Maximum wait time in milliseconds (default: 60000)
   * @returns The completed message including the agent's response
   * @throws {ExtensionsApiError} When the message fails or times out
   */
  async sendAndWaitCliMessage(
    req: { targetAgentId: string; action: string; payload?: Record<string, unknown> },
    pollIntervalMs = 2_000,
    maxWaitMs = 60_000,
  ): Promise<Record<string, unknown>> {
    const sent = await this.sendCliMessage(req);
    const start = Date.now();

    while (Date.now() - start < maxWaitMs) {
      await sleep(pollIntervalMs);
      const msg = await this.getCliMessageStatus(sent.messageId);
      if (msg.status === "completed") return msg;
      if (msg.status !== "pending" && msg.status !== "delivered") {
        throw new ExtensionsApiError(
          `CLI message ${sent.messageId} has unexpected status: ${msg.status}`,
          0,
          msg,
        );
      }
    }
    throw new ExtensionsApiError(`CLI message ${sent.messageId} timed out`, 0);
  }

  // ===========================================================================
  // PLATFORM INFO
  // ===========================================================================

  /**
   * List all supported cloud IDE platforms and extension types.
   *
   * @returns Available and planned platform support information
   * @throws {ExtensionsApiError} When the API returns an error
   *
   * @example
   * const { available } = await ext.listPlatforms();
   */
  async listPlatforms(): Promise<{
    platforms?: Record<string, unknown>[];
    extensions?: Record<string, unknown>[];
    builderPlatforms?: Record<string, unknown>[];
    codingIdes?: Record<string, unknown>[];
    available: Record<string, unknown>[];
    planned: Record<string, unknown>[];
    totalPlatforms?: number;
    totalAvailable: number;
    totalPlanned: number;
  }> {
    const resp = await this.request<{
      platforms?: Record<string, unknown>[];
      extensions?: Record<string, unknown>[];
      builderPlatforms?: Record<string, unknown>[];
      codingIdes?: Record<string, unknown>[];
      available: Record<string, unknown>[];
      planned: Record<string, unknown>[];
      totalPlatforms?: number;
      totalAvailable: number;
      totalPlanned: number;
    }>("GET", "/platforms");
    return resp.data;
  }
}

// =============================================================================
// ERROR
// =============================================================================

/**
 * Error returned by the Extension Platform API.
 *
 * Includes the HTTP status code and full response body for debugging.
 */
export class ExtensionsApiError extends Error {
  /** HTTP status code from the API response */
  public readonly statusCode: number;
  /** Full response body returned by the API */
  public readonly response?: unknown;

  /**
   * @param message - Human-readable error description
   * @param statusCode - HTTP status code from the API response
   * @param response - Optional full response body for debugging
   */
  constructor(message: string, statusCode: number, response?: unknown) {
    super(message);
    this.name = "ExtensionsApiError";
    this.statusCode = statusCode;
    this.response = response;
  }
}

// =============================================================================
// UTILS
// =============================================================================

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
