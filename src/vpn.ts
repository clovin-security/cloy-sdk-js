
import type {
  CloyAuthConfig,
  VpnProviderInfo,
  VpnCredentialsRequest,
  VpnConnectRequest,
  VpnRouteRequest,
  VpnDnsRequest,
  VpnStatus,
  VpnOperationResult,
  TailscaleAuthKeyRequest,
  VpnProviderCategory,
} from "./types";
import { resolveAuthHeaders } from "./auth";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const SDK_VERSION = "2.0.1";

const BASE_PATH = "/api/v1/integrations/vpn";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

export class VpnClient {
  private readonly auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken && !config.apiKey) {
      throw new Error("VpnClient requires bearerToken or apiKey");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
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

    const hookStartTime = Date.now();
    this.onRequest?.(method, path, headers);

    let delayMs = RETRY_BASE_DELAY_MS;
    let lastErr: Error = new Error("No attempts made");
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeout);

      try {
        const resp = await fetch(url, {
          method,
          headers,
          body: body ? JSON.stringify(body) : undefined,
          signal: controller.signal,
        });

        if (!RETRY_STATUSES.has(resp.status)) {
          this.onResponse?.(method, path, resp.status, Date.now() - hookStartTime, this._lastRequestId);
          let json: unknown = {};
          const raw = await resp.text();
          if (raw.trim()) {
            try {
              json = JSON.parse(raw);
            } catch (err: unknown) {
              const reason = err instanceof Error ? err.message : String(err);
              throw new VpnApiError(
                `VPN response was not valid JSON (${resp.status}): ${reason}`,
                resp.status,
                raw.slice(0, 500),
              );
            }
          }
          if (!resp.ok) {
            const obj = (json && typeof json === "object") ? json as Record<string, unknown> : {};
            const errMsg =
              (typeof obj.detail === "string" && obj.detail) ||
              (typeof obj.message === "string" && obj.message) ||
              (typeof obj.error === "string" && obj.error) ||
              resp.statusText ||
              `HTTP ${resp.status}`;
            throw new VpnApiError(errMsg, resp.status, json);
          }
          return json as T;
        }

        if (attempt === MAX_RETRIES) {
          lastErr = new VpnApiError(`Server error (${resp.status}) after ${MAX_RETRIES} retries`, resp.status, {});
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

  private requireOperationSuccess(body: VpnOperationResult): VpnOperationResult {
    if (!body || body.success !== true) {
      throw new VpnApiError(
        body?.message || "VPN operation failed",
        502,
        body,
      );
    }
    return body;
  }


  async listProviders(category?: VpnProviderCategory): Promise<VpnProviderInfo[]> {
    const query: Record<string, string> = {};
    if (category) query.category = category;
    const resp = await this.request<VpnProviderInfo[]>("GET", "/providers", undefined, query);
    if (!Array.isArray(resp)) {
      throw new VpnApiError("VPN providers response must be an array", 502, resp);
    }
    return resp;
  }

  async getProvider(providerId: string): Promise<VpnProviderInfo> {
    return this.request<VpnProviderInfo>("GET", `/providers/${encodeURIComponent(providerId)}`);
  }


  async saveCredentials(req: VpnCredentialsRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/credentials", req);
    return this.requireOperationSuccess(resp);
  }


  async connect(req: VpnConnectRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/connect", req);
    return this.requireOperationSuccess(resp);
  }

  async disconnect(providerId: string): Promise<VpnOperationResult> {
    if (!providerId?.trim()) {
      throw new VpnApiError("disconnect requires providerId", 400);
    }
    const resp = await this.request<VpnOperationResult>(
      "POST",
      `/disconnect/${encodeURIComponent(providerId)}`,
    );
    return this.requireOperationSuccess(resp);
  }

  async getStatus(providerId: string): Promise<VpnStatus> {
    return this.request<VpnStatus>("GET", `/status/${encodeURIComponent(providerId)}`);
  }


  async addRoute(req: VpnRouteRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/route", req);
    return this.requireOperationSuccess(resp);
  }

  async configureDns(req: VpnDnsRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/dns", req);
    return this.requireOperationSuccess(resp);
  }


  async listConnections(): Promise<{
    connections: Array<{
      providerId: string;
      providerName: string;
      status: string;
      assignedIp?: string;
      connectedAt?: string;
      tunnelName?: string;
    }>;
    total: number;
  }> {
    const resp = await this.request<{
      profiles?: Array<{
        providerId: string;
        providerName?: string;
        status?: string;
        assignedIp?: string;
        connectedAt?: string;
        tunnelName?: string;
        [key: string]: unknown;
      }>;
      count?: number;
    }>("GET", "/profiles");
    if (!Array.isArray(resp.profiles)) {
      throw new VpnApiError("VPN profiles response missing profiles array", 502, resp);
    }
    const connections = resp.profiles.map((p) => ({
      providerId: String(p.providerId),
      providerName: String(p.providerName ?? p.providerId),
      status: String(p.status ?? "unknown"),
      assignedIp: p.assignedIp as string | undefined,
      connectedAt: p.connectedAt as string | undefined,
      tunnelName: p.tunnelName as string | undefined,
    }));
    return { connections, total: resp.count ?? connections.length };
  }

  async healthCheck(providerId: string): Promise<VpnOperationResult> {
    if (!providerId?.trim()) {
      throw new VpnApiError("healthCheck requires providerId", 400);
    }
    const resp = await this.request<VpnOperationResult>(
      "POST",
      `/health/${encodeURIComponent(providerId)}`,
    );
    return this.requireOperationSuccess(resp);
  }

  /** @deprecated No backend route exists; always throws VpnApiError 501. */
  async testReachability(
    _providerId: string,
    _target: string,
    _options?: { port?: number; timeoutMs?: number },
  ): Promise<never> {
    throw new VpnApiError(
      "VPN reachability probe is not available on /api/v1/integrations/vpn (no backend route)",
      501,
    );
  }

  /** @deprecated No backend route exists; always throws VpnApiError 501. */
  async listRoutes(_providerId: string): Promise<never> {
    throw new VpnApiError(
      "VPN listRoutes is not available on /api/v1/integrations/vpn (no backend route)",
      501,
    );
  }

  /** @deprecated No backend route exists; always throws VpnApiError 501. */
  async removeRoute(_providerId: string, _cidr: string): Promise<never> {
    throw new VpnApiError(
      "VPN removeRoute is not available on /api/v1/integrations/vpn (no backend route)",
      501,
    );
  }

  /** @deprecated No backend route exists; always throws VpnApiError 501. */
  async getHealth(): Promise<never> {
    throw new VpnApiError(
      "VPN getHealth is not available — use healthCheck(providerId) → POST /health/{providerId}",
      501,
    );
  }


  async createTailscaleAuthKey(req?: TailscaleAuthKeyRequest): Promise<{
    key: string;
    expires: string;
    reusable: boolean;
    ephemeral: boolean;
  }> {
    const resp = await this.request<VpnOperationResult>(
      "POST",
      "/tailscale/auth-key",
      req ?? { ephemeral: true },
    );
    this.requireOperationSuccess(resp);
    const data = (resp.data ?? {}) as Record<string, unknown>;
    const key = data.key ?? data.authKey;
    if (typeof key !== "string" || !key) {
      throw new VpnApiError("Tailscale auth-key response missing key", 502, resp);
    }
    return {
      key,
      expires: String(data.expires ?? data.expiry ?? ""),
      reusable: Boolean(data.reusable),
      ephemeral: data.ephemeral !== false,
    };
  }


  async connectAndWait(
    req: VpnConnectRequest,
    pollIntervalMs = 2_000,
    maxWaitMs = 60_000,
  ): Promise<VpnStatus> {
    await this.connect(req);
    const start = Date.now();

    while (Date.now() - start < maxWaitMs) {
      await sleep(pollIntervalMs);
      const status = await this.getStatus(req.providerId);
      if (status.connected) return status;
      if (status.status === "error" || status.status === "failed") {
        throw new VpnApiError(
          `VPN connection to ${req.providerId} failed: ${status.status}`,
          0,
          status,
        );
      }
    }

    throw new VpnApiError(
      `VPN connection to ${req.providerId} timed out after ${maxWaitMs / 1000}s`,
      0,
    );
  }
}


export class VpnApiError extends Error {
  public readonly statusCode: number;
  public readonly response?: unknown;

  constructor(message: string, statusCode: number, response?: unknown) {
    super(message);
    this.name = "VpnApiError";
    this.statusCode = statusCode;
    this.response = response;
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
