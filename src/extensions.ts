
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

export class ExtensionsClient {
  private readonly baseUrl: string;
  private readonly timeout: number;
  private auth: Pick<CloyAuthConfig, "apiKey" | "bearerToken">;
  private _lastRequestId = "";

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

  setToken(token: string): void {
    if (!token?.trim()) throw new Error("ExtensionsClient requires a non-empty token");
    this.auth = { bearerToken: token.trim(), apiKey: undefined };
  }

  getLastRequestId(): string {
    return this._lastRequestId;
  }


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


  async createSession(req: CreateSessionRequest): Promise<ExtensionSession> {
    const resp = await this.request<ExtensionSession>("POST", "/sessions", req);
    return resp.data;
  }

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

  async terminateSession(sessionId: string): Promise<void> {
    await this.request("POST", `/sessions/${sessionId}/end`);
  }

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


  async logActivity(sessionId: string, events: ActivityEvent[]): Promise<{ logged: number }> {
    const resp = await this.request<{ logged: number }>(
      "POST",
      `/sessions/${sessionId}/activity`,
      { events },
    );
    return resp.data;
  }

  async logEvent(sessionId: string, event: ActivityEvent): Promise<void> {
    await this.logActivity(sessionId, [event]);
  }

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


  async triggerAgentRun(sessionId: string, req: ExtensionAgentRunRequest): Promise<ExtensionAgentRunStatus> {
    const resp = await this.request<ExtensionAgentRunStatus>(
      "POST",
      `/sessions/${sessionId}/agent-run`,
      req,
    );
    return resp.data;
  }

  async getAgentRunStatus(sessionId: string, runId: string): Promise<ExtensionAgentRunStatus> {
    const resp = await this.request<ExtensionAgentRunStatus>(
      "GET",
      `/sessions/${sessionId}/agent-runs/${runId}`,
    );
    return resp.data;
  }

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

  async cancelAgentRun(sessionId: string, runId: string): Promise<void> {
    await this.request("POST", `/sessions/${sessionId}/agent-runs/${runId}/cancel`);
  }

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


  async getSession(sessionId: string): Promise<ExtensionSession> {
    const resp = await this.request<ExtensionSession>("GET", `/sessions/${sessionId}`);
    return resp.data;
  }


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

  async navigate(
    sessionId: string,
    url: string,
    options?: { waitUntil?: "load" | "domcontentloaded" | "networkidle"; timeoutMs?: number },
  ): Promise<{ url: string; title: string; status: number }> {
    return this.sendCommandAndWait(sessionId, "navigate", { url, ...options }) as Promise<{
      url: string; title: string; status: number;
    }>;
  }

  async click(
    sessionId: string,
    selector: string,
    options?: { button?: "left" | "right" | "middle"; doubleClick?: boolean },
  ): Promise<{ clicked: boolean; selector: string }> {
    return this.sendCommandAndWait(sessionId, "click", { selector, ...options }) as Promise<{
      clicked: boolean; selector: string;
    }>;
  }

  async fill(sessionId: string, selector: string, value: string): Promise<{ filled: boolean }> {
    return this.sendCommandAndWait(sessionId, "fill", { selector, value }) as Promise<{
      filled: boolean;
    }>;
  }

  async selectOption(sessionId: string, selector: string, value: string): Promise<{ selected: string }> {
    return this.sendCommandAndWait(sessionId, "select", { selector, value }) as Promise<{
      selected: string;
    }>;
  }

  async hover(sessionId: string, selector: string): Promise<void> {
    await this.sendCommandAndWait(sessionId, "hover", { selector });
  }

  async scroll(
    sessionId: string,
    options: { x?: number; y?: number; selector?: string },
  ): Promise<void> {
    await this.sendCommandAndWait(sessionId, "scroll", options);
  }

  async waitForElement(
    sessionId: string,
    selector: string,
    timeoutMs = 10_000,
  ): Promise<{ found: boolean; selector: string }> {
    return this.sendCommandAndWait(sessionId, "wait_for_element", { selector }, timeoutMs) as Promise<{
      found: boolean; selector: string;
    }>;
  }

  async takeScreenshot(
    sessionId: string,
    options?: { tabId?: number; fullPage?: boolean; format?: "png" | "jpeg" },
  ): Promise<{ dataUrl: string; width: number; height: number; format: string }> {
    return this.sendCommandAndWait(sessionId, "screenshot", options ?? {}) as Promise<{
      dataUrl: string; width: number; height: number; format: string;
    }>;
  }

  async evaluateJs(
    sessionId: string,
    script: string,
    options?: { tabId?: number; awaitPromise?: boolean },
  ): Promise<{ result: unknown; type: string }> {
    return this.sendCommandAndWait(sessionId, "evaluate", { script, ...options }) as Promise<{
      result: unknown; type: string;
    }>;
  }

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

  async getNetworkLog(
    sessionId: string,
    options?: { tabId?: number; limit?: number; resourceType?: string },
  ): Promise<{ entries: Record<string, unknown>[]; total: number }> {
    return this.sendCommandAndWait(sessionId, "get_network_log", options ?? {}) as Promise<{
      entries: Record<string, unknown>[]; total: number;
    }>;
  }

  async getConsoleLog(
    sessionId: string,
    options?: { tabId?: number; limit?: number; level?: "log" | "warn" | "error" },
  ): Promise<{ entries: Record<string, unknown>[]; total: number }> {
    return this.sendCommandAndWait(sessionId, "get_console_log", options ?? {}) as Promise<{
      entries: Record<string, unknown>[]; total: number;
    }>;
  }

  async getCookies(
    sessionId: string,
    url?: string,
  ): Promise<{ cookies: Record<string, unknown>[]; flagIssues: Record<string, unknown>[] }> {
    return this.sendCommandAndWait(sessionId, "get_cookies", url ? { url } : {}) as Promise<{
      cookies: Record<string, unknown>[]; flagIssues: Record<string, unknown>[];
    }>;
  }

  async getStorage(
    sessionId: string,
    options?: { tabId?: number },
  ): Promise<{ localStorage: Record<string, string>; sessionStorage: Record<string, string> }> {
    return this.sendCommandAndWait(sessionId, "get_storage", options ?? {}) as Promise<{
      localStorage: Record<string, string>; sessionStorage: Record<string, string>;
    }>;
  }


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

  async getCliMessageStatus(messageId: string): Promise<Record<string, unknown>> {
    const resp = await this.request<Record<string, unknown>>(
      "GET",
      `/cli/messages/${messageId}`,
    );
    return resp.data;
  }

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


export class ExtensionsApiError extends Error {
  public readonly statusCode: number;
  public readonly response?: unknown;

  constructor(message: string, statusCode: number, response?: unknown) {
    super(message);
    this.name = "ExtensionsApiError";
    this.statusCode = statusCode;
    this.response = response;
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
