
import { isMcpToken, isPipelineApiKey } from "./auth";
import type {
  ProxyConfig,
  ProxiedRequest,
  ProxiedResponse,
  ProxyFinding,
  ProxyStats,
  ProxyMode,
  ProxyProtocol,
} from "./types";


const DEFAULT_WS_ENDPOINT = "wss://api.clovinsec.com/ws/browser-extension";
const DEFAULT_API_BASE = "https://api.clovinsec.com";
const DEFAULT_FLUSH_INTERVAL_MS = 3_000;
const DEFAULT_BATCH_SIZE = 50;
const DEFAULT_MAX_BODY_BYTES = 4_096;
const RING_BUFFER_MAX = 500;
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_MAX_MS = 30_000;
const RECONNECT_MAX_ATTEMPTS = 10;

const STRIP_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-cloy-api-key",
  "proxy-authorization",
]);

const DEFAULT_EXCLUDE_PATTERNS = [
  "*/favicon.ico",
  "*/health",
  "*/healthz",
  "*/ping",
  "chrome-extension://*",
  "moz-extension://*",
];


/**
 * @experimental Local interceptor; only `block` mode applies rules (declarativeNetRequest
 * in the browser extension). `inspect` and `replay` modes are accepted but do not decode bodies or replay.
 */
export class ProxyClient {
  private config: Required<ProxyConfig>;
  private ws: WebSocket | null = null;
  private wsReady = false;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private flushTimer: ReturnType<typeof setInterval> | null = null;

  private queue: Array<ProxyEvent> = [];

  private stats: ProxyStats = {
    totalRequests: 0,
    totalResponses: 0,
    errors: 0,
    findings: 0,
    byProtocol: { http: 0, https: 0, websocket: 0, grpc: 0 },
    byMethod: {},
    avgDurationMs: 0,
    queueDepth: 0,
  };

  private findingHandlers: Array<(finding: ProxyFinding) => void> = [];
  private errorHandlers: Array<(err: Error) => void> = [];
  private _findings: ProxyFinding[] = [];

  constructor(config: ProxyConfig) {
    if (!config.mode) {
      throw new Error("ProxyClient requires mode");
    }
    this.config = {
      mode: config.mode,
      wsEndpoint: config.wsEndpoint ?? DEFAULT_WS_ENDPOINT,
      apiBaseUrl: config.apiBaseUrl ?? apiBaseFromWsEndpoint(config.wsEndpoint ?? DEFAULT_WS_ENDPOINT),
      sessionToken: config.sessionToken ?? "",
      protocols: config.protocols ?? ["http", "https", "websocket", "grpc"],
      includePatterns: config.includePatterns ?? ["*"],
      excludePatterns: config.excludePatterns ?? DEFAULT_EXCLUDE_PATTERNS,
      captureBody: config.captureBody ?? false,
      maxBodyBytes: config.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
      stripAuthHeaders: config.stripAuthHeaders ?? true,
      batchSize: config.batchSize ?? DEFAULT_BATCH_SIZE,
      flushIntervalMs: config.flushIntervalMs ?? DEFAULT_FLUSH_INTERVAL_MS,
    };
  }


  start(): void {
    if (!this.config.sessionToken?.trim()) {
      throw new Error("ProxyClient.start requires sessionToken (extension auth)");
    }
    const token = this.config.sessionToken.trim();
    if (isMcpToken(token) || isPipelineApiKey(token)) {
      throw new Error("ProxyClient takes an extension token (cloy_ext_*) or a user JWT, not an MCP token or API key");
    }
    void this._connectWs();
    this.flushTimer = setInterval(() => this._flush(), this.config.flushIntervalMs);
  }

  async stop(): Promise<void> {
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    await this._flush();
    if (this.ws) {
      this.ws.close(1000, "ProxyClient stopped");
      this.ws = null;
      this.wsReady = false;
    }
  }


  interceptRequest(req: Omit<ProxiedRequest, "id" | "timestamp">): string {
    if (!this._shouldIntercept(req.url, req.protocol)) return "";

    const id = generateId();
    const event: RequestEvent = {
      kind: "request",
      id,
      method: req.method,
      url: sanitizeUrl(req.url),
      protocol: req.protocol,
      headers: this.config.stripAuthHeaders
        ? stripHeaders(req.requestHeaders)
        : req.requestHeaders,
      bodySize: req.requestBodySize,
      bodyPreview: this.config.captureBody ? req.requestBodyPreview?.slice(0, this.config.maxBodyBytes) : undefined,
      timestamp: new Date().toISOString(),
      contextId: req.contextId,
    };

    this._enqueue(event);
    this._updateRequestStats(req.protocol, req.method);
    return id;
  }

  interceptResponse(resp: ProxiedResponse): void {
    if (!resp.requestId) return;

    const event: ResponseEvent = {
      kind: "response",
      requestId: resp.requestId,
      statusCode: resp.statusCode,
      headers: this.config.stripAuthHeaders
        ? stripHeaders(resp.responseHeaders)
        : resp.responseHeaders,
      bodySize: resp.responseBodySize,
      bodyPreview: this.config.captureBody
        ? resp.responseBodyPreview?.slice(0, this.config.maxBodyBytes)
        : undefined,
      durationMs: resp.durationMs,
      errorMessage: resp.errorMessage,
      timestamp: new Date().toISOString(),
    };

    this._enqueue(event);
    this.stats.totalResponses++;
    this._updateAvgDuration(resp.durationMs);
  }

  interceptWsFrame(info: {
    requestId: string;
    direction: "send" | "receive";
    payloadSize: number;
    payloadPreview?: string;
  }): void {
    const event: WsFrameEvent = {
      kind: "ws_frame",
      requestId: info.requestId,
      direction: info.direction,
      payloadSize: info.payloadSize,
      payloadPreview: this.config.captureBody
        ? info.payloadPreview?.slice(0, this.config.maxBodyBytes)
        : undefined,
      timestamp: new Date().toISOString(),
    };
    this._enqueue(event);
  }

  interceptError(requestId: string, errorMessage: string, url?: string): void {
    const event: ErrorEvent = {
      kind: "error",
      requestId,
      errorMessage,
      url: url ? sanitizeUrl(url) : undefined,
      timestamp: new Date().toISOString(),
    };
    this._enqueue(event);
    this.stats.errors++;
  }


  onFinding(handler: (finding: ProxyFinding) => void): void {
    this.findingHandlers.push(handler);
  }

  onError(handler: (err: Error) => void): void {
    this.errorHandlers.push(handler);
  }


  getStats(): Readonly<ProxyStats> {
    return { ...this.stats, queueDepth: this.queue.length, lastFlushAt: this.stats.lastFlushAt };
  }

  resetStats(): void {
    this.stats = {
      totalRequests: 0,
      totalResponses: 0,
      errors: 0,
      findings: 0,
      byProtocol: { http: 0, https: 0, websocket: 0, grpc: 0 },
      byMethod: {},
      avgDurationMs: 0,
      queueDepth: 0,
    };
  }


  exportHar(): Record<string, unknown> {
    const entries = this.queue.map((evt) => {
      if (evt.kind === "request") {
        return {
          startedDateTime: evt.timestamp,
          request: {
            method: evt.method,
            url: evt.url,
            httpVersion: "HTTP/1.1",
            headers: Object.entries(evt.headers).map(([name, value]) => ({ name, value })),
            queryString: [],
            postData: evt.bodyPreview ? { mimeType: "text/plain", text: evt.bodyPreview } : undefined,
            headersSize: -1,
            bodySize: evt.bodySize ?? -1,
          },
          response: { status: 0, statusText: "", headers: [], content: {}, redirectURL: "", headersSize: -1, bodySize: -1 },
          cache: {},
          timings: { send: 0, wait: 0, receive: 0 },
        };
      }
      if (evt.kind === "response") {
        return {
          startedDateTime: evt.timestamp,
          request: { method: "UNKNOWN", url: `prx:${evt.requestId}`, httpVersion: "HTTP/1.1", headers: [], queryString: [], headersSize: -1, bodySize: -1 },
          response: {
            status: evt.statusCode,
            statusText: String(evt.statusCode),
            headers: Object.entries(evt.headers).map(([name, value]) => ({ name, value })),
            content: evt.bodyPreview ? { size: evt.bodySize ?? 0, mimeType: "text/plain", text: evt.bodyPreview } : { size: 0, mimeType: "text/plain" },
            redirectURL: "",
            headersSize: -1,
            bodySize: evt.bodySize ?? -1,
          },
          cache: {},
          timings: { send: 0, wait: 0, receive: evt.durationMs ?? 0 },
        };
      }
      return null;
    }).filter(Boolean);

    return {
      log: {
        version: "1.2",
        creator: { name: "@cloy/sdk ProxyClient", version: "1.0.0" },
        entries,
      },
    };
  }

  getFindings(): ProxyFinding[] {
    return [...this._findings];
  }

  clearQueue(): void {
    this.queue = [];
  }

  setMode(mode: ProxyMode): void {
    this.config.mode = mode;
    if (this.wsReady && this.ws) {
      try {
        this.ws.send(JSON.stringify({ type: "mode_change", mode }));
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : String(err);
        // eslint-disable-next-line no-console -- SDK has no logger dependency
        console.error("[cloy-sdk] ProxyClient mode_change send failed:", message);
        this._emitError(err instanceof Error ? err : new Error(message));
      }
    }
  }

  updateConfig(partial: Partial<Pick<ProxyConfig,
    "captureBody" | "maxBodyBytes" | "stripAuthHeaders" | "batchSize" | "flushIntervalMs" | "includePatterns" | "excludePatterns"
  >>): void {
    Object.assign(this.config, partial);
    if (partial.flushIntervalMs !== undefined && this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = setInterval(() => this._flush(), this.config.flushIntervalMs);
    }
  }

  async flush(): Promise<void> {
    await this._flush();
  }


  private async _connectWs(): Promise<void> {
    if (this.ws && (this.ws.readyState === WebSocket.CONNECTING || this.ws.readyState === WebSocket.OPEN)) {
      return;
    }

    try {
      const ticket = await this._mintWsTicket();
      const url = new URL(this.config.wsEndpoint);
      url.searchParams.set("ticket", ticket);
      url.searchParams.set("mode", this.config.mode);
      url.searchParams.set("client", "sdk");

      // The WS origin guard admits Origin-less handshakes only with a Bearer
      // header (non-browser clients); browsers/extensions send their own
      // Origin instead. Node's WebSocket (undici) accepts a headers option.
      const token = this.config.sessionToken.trim();
      this.ws =
        typeof window === "undefined"
          ? new WebSocket(url.toString(), {
              headers: { Authorization: `Bearer ${token}` },
            } as unknown as string[])
          : new WebSocket(url.toString());

      this.ws.addEventListener("open", () => {
        this.wsReady = true;
        this.reconnectAttempts = 0;
        this._flush();
      });

      this.ws.addEventListener("message", (evt) => {
        this._handleServerMessage(evt.data as string);
      });

      this.ws.addEventListener("close", (evt) => {
        this.wsReady = false;
        this.ws = null;
        if (evt.code !== 1000) {
          this._scheduleReconnect();
        }
      });

      this.ws.addEventListener("error", () => {
        this.wsReady = false;
        this._emitError(new Error("Proxy WebSocket error"));
      });
    } catch (err: unknown) {
      this._emitError(err instanceof Error ? err : new Error(String(err)));
      this._scheduleReconnect();
    }
  }

  private _scheduleReconnect(): void {
    if (this.reconnectAttempts >= RECONNECT_MAX_ATTEMPTS) return;
    if (this.reconnectTimer) return;

    const delay = Math.min(
      RECONNECT_BASE_MS * Math.pow(2, this.reconnectAttempts),
      RECONNECT_MAX_MS,
    );
    this.reconnectAttempts++;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this._connectWs();
    }, delay);
  }

  private async _mintWsTicket(): Promise<string> {
    /**
     * Mint a one-time ``cloy_wst_*`` ticket for ``/ws/browser-extension``.
     * The socket rejects raw session tokens (close 4001); tickets come from
     * ``POST /api/v1/integrations/extension/ws-ticket`` with the extension
     * token or user JWT as bearer.
     */
    const token = this.config.sessionToken.trim();
    if (!token) {
      throw new Error("ProxyClient requires sessionToken to mint a WebSocket ticket");
    }
    const resp = await fetch(`${this.config.apiBaseUrl}/api/v1/integrations/extension/ws-ticket`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    const json = (await resp.json().catch(() => ({}))) as {
      data?: { ticket?: string };
      detail?: string;
      message?: string;
    };
    const ticket = json?.data?.ticket;
    if (!resp.ok || !ticket) {
      throw new Error(
        `WS ticket mint failed (${resp.status}): ${json?.detail ?? json?.message ?? "no ticket returned"}`,
      );
    }
    return ticket;
  }

  private _handleServerMessage(raw: string): void {
    try {
      const msg = JSON.parse(raw) as ServerMessage;
      if (msg.type === "finding") {
        this.stats.findings++;
        const finding = msg.payload as ProxyFinding;
        this._findings.push(finding);
        for (const h of this.findingHandlers) {
          try {
            h(finding);
          } catch (err: unknown) {
            const message = err instanceof Error ? err.message : String(err);
            // eslint-disable-next-line no-console -- SDK has no logger dependency
            console.error("[cloy-sdk] ProxyClient finding handler threw:", message);
          }
        }
      } else if (msg.type === "error") {
        const detail =
          typeof msg.payload === "string"
            ? msg.payload
            : msg.payload != null
              ? JSON.stringify(msg.payload)
              : "server error";
        this._emitError(new Error(`Proxy server error: ${detail}`));
      }
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      // eslint-disable-next-line no-console -- SDK has no logger dependency
      console.warn("[cloy-sdk] ProxyClient ignored non-JSON WS message:", message);
    }
  }


  private _enqueue(event: ProxyEvent): void {
    if (this.queue.length >= RING_BUFFER_MAX) {
      this.queue.shift(); 
    }
    this.queue.push(event);
  }

  private async _flush(): Promise<void> {
    if (this.queue.length === 0) return;
    if (!this.wsReady || !this.ws) {
      this._connectWs();
      return;
    }

    const batch = this.queue.splice(0, this.config.batchSize);
    const payload = JSON.stringify({
      type: "proxy_events",
      events: batch,
      mode: this.config.mode,
      timestamp: new Date().toISOString(),
    });

    try {
      this.ws.send(payload);
      this.stats.lastFlushAt = new Date().toISOString();
    } catch (err: unknown) {
      this.queue.unshift(...batch);
      this.wsReady = false;
      const message = err instanceof Error ? err.message : String(err);
      // eslint-disable-next-line no-console -- SDK has no logger dependency
      console.error("[cloy-sdk] ProxyClient flush send failed; re-queued batch:", message);
      this._emitError(err instanceof Error ? err : new Error(message));
      this._scheduleReconnect();
    }
  }


  private _shouldIntercept(url: string, protocol: ProxyProtocol): boolean {
    if (!this.config.protocols.includes(protocol)) return false;

    for (const pat of this.config.excludePatterns) {
      if (matchGlob(url, pat)) return false;
    }

    for (const pat of this.config.includePatterns) {
      if (matchGlob(url, pat)) return true;
    }

    return false;
  }

  private _updateRequestStats(protocol: ProxyProtocol, method: string): void {
    this.stats.totalRequests++;
    this.stats.byProtocol[protocol] = (this.stats.byProtocol[protocol] ?? 0) + 1;
    const m = method.toUpperCase();
    this.stats.byMethod[m] = (this.stats.byMethod[m] ?? 0) + 1;
  }

  private _updateAvgDuration(durationMs: number): void {
    const count = this.stats.totalResponses;
    this.stats.avgDurationMs = count > 1
      ? (this.stats.avgDurationMs * (count - 1) + durationMs) / count
      : durationMs;
  }

  private _emitError(err: Error): void {
    this.stats.errors++;
    for (const h of this.errorHandlers) {
      try {
        h(err);
      } catch (handlerErr: unknown) {
        const message = handlerErr instanceof Error ? handlerErr.message : String(handlerErr);
        // eslint-disable-next-line no-console -- SDK has no logger dependency
        console.error("[cloy-sdk] ProxyClient error handler threw:", message);
      }
    }
  }
}


interface RequestEvent {
  kind: "request";
  id: string;
  method: string;
  url: string;
  protocol: ProxyProtocol;
  headers: Record<string, string>;
  bodySize?: number;
  bodyPreview?: string;
  timestamp: string;
  contextId?: string;
}

interface ResponseEvent {
  kind: "response";
  requestId: string;
  statusCode: number;
  headers: Record<string, string>;
  bodySize?: number;
  bodyPreview?: string;
  durationMs: number;
  errorMessage?: string;
  timestamp: string;
}

interface WsFrameEvent {
  kind: "ws_frame";
  requestId: string;
  direction: "send" | "receive";
  payloadSize: number;
  payloadPreview?: string;
  timestamp: string;
}

interface ErrorEvent {
  kind: "error";
  requestId: string;
  errorMessage: string;
  url?: string;
  timestamp: string;
}

type ProxyEvent = RequestEvent | ResponseEvent | WsFrameEvent | ErrorEvent;

interface ServerMessage {
  type: "finding" | "ack" | "block" | "error";
  payload?: unknown;
  requestId?: string;
}


function generateId(): string {
  return `prx_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`;
}

function sanitizeUrl(url: string): string {
  try {
    const u = new URL(url);
    for (const key of Array.from(u.searchParams.keys())) {
      const lower = key.toLowerCase();
      if (
        lower.includes("token") ||
        lower.includes("key") ||
        lower.includes("secret") ||
        lower.includes("auth") ||
        lower.includes("password") ||
        lower.includes("credential")
      ) {
        u.searchParams.set(key, "[REDACTED]");
      }
    }
    return u.toString();
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    // eslint-disable-next-line no-console -- SDK has no logger dependency
    console.warn("[cloy-sdk] ProxyClient sanitizeUrl truncated malformed URL:", message);
    return url.slice(0, 2000);
  }
}

function stripHeaders(headers: Record<string, string>): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!STRIP_HEADERS.has(key.toLowerCase())) {
      result[key] = value;
    }
  }
  return result;
}

function apiBaseFromWsEndpoint(wsEndpoint: string): string {
  try {
    const u = new URL(wsEndpoint);
    const scheme = u.protocol === "wss:" ? "https:" : u.protocol === "ws:" ? "http:" : u.protocol;
    return `${scheme}//${u.host}`;
  } catch {
    return DEFAULT_API_BASE;
  }
}

function matchGlob(str: string, pattern: string): boolean {
  // `*` must cross `/` — the shipped defaults ("*", "*/favicon.ico") only
  // match real URLs when the wildcard spans the whole string.
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, ".+")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`).test(str);
}
