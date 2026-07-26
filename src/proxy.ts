/**
 * @fileoverview Traffic proxy and intercept client for browser extensions.
 *
 * Responsibilities: ring-buffer capture of HTTP/WS traffic, privacy stripping,
 * WebSocket flush to `/ws/browser-extension`, finding fan-out.
 * Boundaries: client-side only — blocking rules are applied by the extension;
 * does not call REST VPN/SIEM APIs.
 * System interactions: `WebSocket` → Cloy browser-extension endpoint.
 *
 * @packageDocumentation
 * @module Proxy
 */

import type {
  ProxyConfig,
  ProxiedRequest,
  ProxiedResponse,
  ProxyFinding,
  ProxyStats,
  ProxyMode,
  ProxyProtocol,
} from "./types";

// =============================================================================
// CONSTANTS
// =============================================================================

const DEFAULT_WS_ENDPOINT = "wss://api.clovinsec.com/ws/browser-extension";
const DEFAULT_FLUSH_INTERVAL_MS = 3_000;
const DEFAULT_BATCH_SIZE = 50;
const DEFAULT_MAX_BODY_BYTES = 4_096;
const RING_BUFFER_MAX = 500;
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_MAX_MS = 30_000;
const RECONNECT_MAX_ATTEMPTS = 10;

/** Headers always stripped before forwarding (security + privacy) */
const STRIP_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-cloy-api-key",
  "proxy-authorization",
]);

/** URL patterns excluded by default */
const DEFAULT_EXCLUDE_PATTERNS = [
  "*/favicon.ico",
  "*/health",
  "*/healthz",
  "*/ping",
  "chrome-extension://*",
  "moz-extension://*",
];

// =============================================================================
// PROXY CLIENT
// =============================================================================

/**
 * Client for traffic interception and forwarding to Cloy AI.
 *
 * Captures HTTP/HTTPS/WebSocket traffic via a ring buffer and flushes
 * batches to the Cloy backend over WebSocket for real-time AI analysis.
 * Supports multiple proxy modes and includes built-in privacy controls
 * that strip auth headers and limit body capture by default.
 *
 * @remarks
 * Designed for browser extensions and Node.js agents. The client manages
 * its own WebSocket connection with automatic reconnection. Privacy is
 * always-on: Authorization/Cookie headers are stripped, bodies are not
 * captured unless explicitly enabled, and previews are capped at 4096 bytes.
 *
 * @example
 * ```typescript
 * const proxy = new ProxyClient({ mode: "intercept", sessionToken: "..." });
 * proxy.start();
 * proxy.onFinding((finding) => console.log(finding));
 * ```
 */
export class ProxyClient {
  private config: Required<ProxyConfig>;
  private ws: WebSocket | null = null;
  private wsReady = false;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private flushTimer: ReturnType<typeof setInterval> | null = null;

  /** Ring buffer: oldest entries dropped when full */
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

  /**
   * Create a new ProxyClient.
   *
   * @param config - Proxy configuration options
   * @param config.mode - Operating mode (intercept, inspect, forward, block, replay)
   * @param config.wsEndpoint - WebSocket endpoint for event forwarding
   * @param config.sessionToken - Extension session token for authenticated forwarding
   * @param config.protocols - Protocols to intercept (default: all)
   * @param config.includePatterns - URL patterns to include (glob matching)
   * @param config.excludePatterns - URL patterns to exclude
   * @param config.captureBody - Whether to capture request bodies (default: false)
   * @param config.maxBodyBytes - Max body size to capture (default: 4096)
   * @param config.stripAuthHeaders - Strip auth headers before forwarding (default: true)
   * @param config.batchSize - Batch size for event forwarding (default: 50)
   * @param config.flushIntervalMs - Flush interval in ms (default: 3000)
   */
  constructor(config: ProxyConfig) {
    if (!config.mode) {
      throw new Error("ProxyClient requires mode");
    }
    this.config = {
      mode: config.mode,
      wsEndpoint: config.wsEndpoint ?? DEFAULT_WS_ENDPOINT,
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

  // ===========================================================================
  // LIFECYCLE
  // ===========================================================================

  /**
   * Start the proxy client.
   *
   * Opens a WebSocket connection to the Cloy backend and begins
   * periodic flushing of the event queue. Call once on extension/agent start.
   *
   * @throws {Error} If WebSocket connection fails
   *
   * @example
   * proxy.start();
   */
  start(): void {
    if (!this.config.sessionToken?.trim()) {
      throw new Error("ProxyClient.start requires sessionToken (extension auth)");
    }
    this._connectWs();
    this.flushTimer = setInterval(() => this._flush(), this.config.flushIntervalMs);
  }

  /**
   * Stop the proxy client.
   *
   * Flushes the remaining event queue, closes the WebSocket connection,
   * and clears all timers. Call on extension/agent shutdown.
   *
   * @example
   * await proxy.stop();
   */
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

  // ===========================================================================
  // INTERCEPT API  (called by browser extension hooks / Node.js middleware)
  // ===========================================================================

  /**
   * Record an outbound request for interception.
   *
   * Call this from the browser extension's fetch/XHR hook or Node.js
   * agent middleware. Returns a requestId to correlate with the response.
   *
   * @param req - The proxied request data (id and timestamp are auto-generated)
   * @param req.method - HTTP method
   * @param req.url - Request URL
   * @param req.protocol - Protocol (http, https, websocket, grpc)
   * @param req.requestHeaders - Request headers (auth headers stripped automatically)
   * @param req.requestBodySize - Size of request body
   * @param req.requestBodyPreview - Preview of request body (if captureBody enabled)
   * @param req.contextId - Originating tab or context ID
   * @returns A requestId for correlating with the response, or empty string if filtered out
   */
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

  /**
   * Record an inbound response for interception.
   *
   * Call this when the response arrives in the fetch/XHR hook
   * using the requestId returned by interceptRequest.
   *
   * @param resp - The proxied response data
   * @param resp.requestId - The correlating request ID from interceptRequest
   * @param resp.statusCode - HTTP status code
   * @param resp.responseHeaders - Response headers (auth headers stripped automatically)
   * @param resp.durationMs - Request duration in milliseconds
   * @param resp.errorMessage - Optional error message if the request failed
   */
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

  /**
   * Record a WebSocket frame (message send/receive).
   *
   * Call this from the WebSocket hook in the browser extension.
   *
   * @param info - WebSocket frame info
   * @param info.requestId - The correlating request ID
   * @param info.direction - Whether the frame was sent or received
   * @param info.payloadSize - Size of the frame payload
   * @param info.payloadPreview - Preview of the payload (if captureBody enabled)
   */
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

  /**
   * Record a network error event.
   *
   * Captures fetch failures, CORS errors, timeouts, and other
   * network-level issues for AI analysis.
   *
   * @param requestId - The correlating request ID
   * @param errorMessage - Description of the error
   * @param url - Optional URL that caused the error
   */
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

  // ===========================================================================
  // FINDING CALLBACKS
  // ===========================================================================

  /**
   * Register a handler to receive AI-detected findings from the backend.
   *
   * @param handler - Callback invoked with each new finding
   *
   * @example
   * proxy.onFinding((finding) => {
   *   console.log(finding.title, finding.severity);
   * });
   */
  onFinding(handler: (finding: ProxyFinding) => void): void {
    this.findingHandlers.push(handler);
  }

  /**
   * Register a handler for proxy errors.
   *
   * @param handler - Callback invoked when a proxy error occurs
   */
  onError(handler: (err: Error) => void): void {
    this.errorHandlers.push(handler);
  }

  // ===========================================================================
  // STATS
  // ===========================================================================

  /**
   * Get current proxy statistics.
   *
   * @returns A snapshot of current stats including request counts, errors, and queue depth
   */
  getStats(): Readonly<ProxyStats> {
    return { ...this.stats, queueDepth: this.queue.length, lastFlushAt: this.stats.lastFlushAt };
  }

  /**
   * Reset all proxy statistics counters to zero.
   */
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

  // ===========================================================================
  // EXTENDED API
  // ===========================================================================

  /**
   * Export all captured traffic as HAR 1.2 format.
   *
   * Useful for offline analysis, replaying in browser DevTools,
   * or attaching to pentest reports.
   *
   * @returns An object conforming to the HAR 1.2 specification
   *
   * @example
   * const har = proxy.exportHar();
   * fs.writeFileSync("traffic.har", JSON.stringify(har));
   */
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

  /**
   * Get a copy of all AI findings accumulated so far.
   *
   * @returns A new array containing all findings received from the backend
   */
  getFindings(): ProxyFinding[] {
    return [...this._findings];
  }

  /**
   * Clear the in-memory event queue without flushing.
   *
   * Use with caution — events are discarded without being sent to the backend.
   */
  clearQueue(): void {
    this.queue = [];
  }

  /**
   * Change the proxy mode at runtime without restarting.
   *
   * @param mode - The new operating mode
   *
   * @example
   * proxy.setMode("block");
   */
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

  /**
   * Update proxy configuration at runtime.
   *
   * Only primitive fields can be updated (not wsEndpoint or sessionToken).
   *
   * @param partial - Partial configuration with fields to update
   *
   * @example
   * proxy.updateConfig({ captureBody: true, batchSize: 100 });
   */
  updateConfig(partial: Partial<Pick<ProxyConfig,
    "captureBody" | "maxBodyBytes" | "stripAuthHeaders" | "batchSize" | "flushIntervalMs" | "includePatterns" | "excludePatterns"
  >>): void {
    Object.assign(this.config, partial);
    if (partial.flushIntervalMs !== undefined && this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = setInterval(() => this._flush(), this.config.flushIntervalMs);
    }
  }

  /**
   * Force an immediate flush of the event queue to the backend.
   *
   * @example
   * await proxy.flush();
   */
  async flush(): Promise<void> {
    await this._flush();
  }

  // ===========================================================================
  // INTERNAL: WebSocket management
  // ===========================================================================

  private _connectWs(): void {
    if (this.ws && (this.ws.readyState === WebSocket.CONNECTING || this.ws.readyState === WebSocket.OPEN)) {
      return;
    }

    try {
      const url = new URL(this.config.wsEndpoint);
      if (this.config.sessionToken) {
        url.searchParams.set("token", this.config.sessionToken);
      }
      url.searchParams.set("mode", this.config.mode);
      url.searchParams.set("client", "sdk");

      this.ws = new WebSocket(url.toString());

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
      this._connectWs();
    }, delay);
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

  // ===========================================================================
  // INTERNAL: Queue + flush
  // ===========================================================================

  private _enqueue(event: ProxyEvent): void {
    if (this.queue.length >= RING_BUFFER_MAX) {
      this.queue.shift(); // drop oldest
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

  // ===========================================================================
  // INTERNAL: Filtering + stats
  // ===========================================================================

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

// =============================================================================
// INTERNAL TYPES  (not exported — internal queue types)
// =============================================================================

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

// =============================================================================
// UTILS
// =============================================================================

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

/**
 * Simple glob matcher supporting * and ** wildcards.
 * Used for include/exclude URL pattern matching.
 */
function matchGlob(str: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, ".+")
    .replace(/\*/g, "[^/]*");
  return new RegExp(`^${escaped}$`).test(str);
}
