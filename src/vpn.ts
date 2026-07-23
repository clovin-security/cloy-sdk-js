/**
 * @fileoverview VPN and network access client (`/api/v1/integrations/vpn`).
 *
 * Responsibilities: authenticated VPN provider, credential, connect/route/DNS,
 * Tailscale, and profile HTTP I/O with retry/idempotency.
 * Boundaries: does not own SIEM/webhooks; auth headers via `auth.ts`.
 * System interactions: `fetch` → Cloy VPN router; errors as `VpnApiError`.
 *
 * @packageDocumentation
 * @module VPN
 */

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
const SDK_VERSION = "2.0.0";

const BASE_PATH = "/api/v1/integrations/vpn";

const IDEMPOTENT_METHODS = new Set(["POST", "PUT", "PATCH"]);
const RETRY_STATUSES = new Set([429, 502, 503, 504]);
const MAX_RETRIES = 3;
const RETRY_BASE_DELAY_MS = 1_000;

/**
 * Client for the Cloy VPN & Network Access API.
 *
 * Manages VPN provider connections, credentials (ENTERPRISE tier),
 * routing, DNS configuration, and reachability testing for remote
 * security testing in isolated environments.
 *
 * @remarks
 * Requires a Bearer token for authentication. CRUD operations on
 * credentials and connections require the ENTERPRISE tier.
 * Supported providers include Tailscale, OpenVPN, WireGuard,
 * Cloudflare Zero Trust, Cisco AnyConnect, and many others.
 *
 * @example
 * ```typescript
 * const vpn = new VpnClient({ bearerToken: "jwt..." });
 * const status = await vpn.connect({ providerId: "tailscale" });
 * ```
 */
export class VpnClient {
  private readonly auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  /**
   * Create a new VpnClient.
   *
   * @param config - Authentication and configuration options
   * @param config.bearerToken - Bearer token (JWT) for API auth
   * @param config.apiKey - Pipeline API key (`X-Cloy-Api-Key`)
   * @param config.baseUrl - Base URL (default: https://api.clovinsec.com)
   * @param config.timeout - Request timeout in ms (default: 30000)
   * @param config.onRequest - Callback before each API request
   * @param config.onResponse - Callback after each API response
   * @throws {Error} When neither bearerToken nor apiKey is provided
   */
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

  /**
   * Return the request ID of the most recent API request.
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

  /**
   * Fail closed when the VPN router returns HTTP 200 with `success: false`.
   *
   * @param body - VpnOperationResponse-shaped body
   * @returns The same body when success is true
   * @throws {VpnApiError} When success is missing or false
   */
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

  // ===========================================================================
  // PROVIDERS
  // ===========================================================================

  /**
   * List all supported VPN providers, optionally filtered by category.
   *
   * @param category - Optional category filter (mesh, traditional, ztna, enterprise)
   * @returns An array of VPN provider information
   * @throws {VpnApiError} When the API returns an error
   *
   * @example
   * const providers = await vpn.listProviders("mesh");
   */
  async listProviders(category?: VpnProviderCategory): Promise<VpnProviderInfo[]> {
    const query: Record<string, string> = {};
    if (category) query.category = category;
    const resp = await this.request<VpnProviderInfo[]>("GET", "/providers", undefined, query);
    if (!Array.isArray(resp)) {
      throw new VpnApiError("VPN providers response must be an array", 502, resp);
    }
    return resp;
  }

  /**
   * Get details for a specific VPN provider.
   *
   * @param providerId - The provider ID
   * @returns Detailed provider information including required configuration fields
   * @throws {VpnApiError} When the API returns an error
   */
  async getProvider(providerId: string): Promise<VpnProviderInfo> {
    return this.request<VpnProviderInfo>("GET", `/providers/${encodeURIComponent(providerId)}`);
  }

  // ===========================================================================
  // CREDENTIALS (ENTERPRISE tier)
  // ===========================================================================

  /**
   * Save VPN credentials for a provider.
   *
   * Credentials are stored encrypted in Supabase Vault per tenant.
   * Required fields differ per provider — call `getProvider()` first.
   *
   * @param req - Credentials request with provider ID and credentials map
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error or success is false
   *
   * @example
   * await vpn.saveCredentials({ providerId: "tailscale", credentials: { apiKey: "..." } });
   */
  async saveCredentials(req: VpnCredentialsRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/credentials", req);
    return this.requireOperationSuccess(resp);
  }

  // ===========================================================================
  // CONNECT / DISCONNECT
  // ===========================================================================

  /**
   * Connect to a VPN provider using stored credentials.
   *
   * @param req - Connection request with provider ID and optional config
   * @returns Operation result from the connect call (poll {@link getStatus} for tunnel state)
   * @throws {VpnApiError} When the API returns an error or success is false
   *
   * @example
   * const result = await vpn.connect({ providerId: "tailscale" });
   */
  async connect(req: VpnConnectRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/connect", req);
    return this.requireOperationSuccess(resp);
  }

  /**
   * Disconnect from a VPN provider.
   *
   * @param providerId - The provider ID to disconnect from
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error or success is false
   */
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

  /**
   * Get the current VPN connection status for a provider.
   *
   * @param providerId - The provider ID
   * @returns Current connection status including connected state and IP
   * @throws {VpnApiError} When the API returns an error
   */
  async getStatus(providerId: string): Promise<VpnStatus> {
    return this.request<VpnStatus>("GET", `/status/${encodeURIComponent(providerId)}`);
  }

  // ===========================================================================
  // ROUTING + DNS
  // ===========================================================================

  /**
   * Add a CIDR route through the VPN tunnel.
   *
   * @param req - Route request with provider ID and CIDR notation
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error or success is false
   *
   * @example
   * await vpn.addRoute({ providerId: "tailscale", cidr: "10.0.0.0/8" });
   */
  async addRoute(req: VpnRouteRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/route", req);
    return this.requireOperationSuccess(resp);
  }

  /**
   * Configure DNS servers for the VPN tunnel.
   *
   * @param req - DNS configuration with provider ID and server addresses
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error or success is false
   */
  async configureDns(req: VpnDnsRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/dns", req);
    return this.requireOperationSuccess(resp);
  }

  // ===========================================================================
  // CONNECTIONS
  // ===========================================================================

  /**
   * List active VPN profiles for the tenant (backend `GET /profiles`).
   *
   * @returns Profiles mapped to the connections list shape
   * @throws {VpnApiError} When the API returns an error or profiles are missing
   */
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

  /**
   * Provider health check (backend `POST /health/{providerId}`).
   *
   * @param providerId - The VPN provider ID
   * @returns Operation result from the health probe
   * @throws {VpnApiError} When providerId is missing or the API returns an error
   */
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

  /**
   * Reachability probes are not exposed by the VPN router.
   *
   * @throws {VpnApiError} Always — no backend `/reachability` route
   */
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

  /**
   * Per-provider route listing is not exposed by the VPN router.
   *
   * @throws {VpnApiError} Always — no backend `GET /routes/{providerId}` route
   */
  async listRoutes(_providerId: string): Promise<never> {
    throw new VpnApiError(
      "VPN listRoutes is not available on /api/v1/integrations/vpn (no backend route)",
      501,
    );
  }

  /**
   * Route removal is not exposed by the VPN router.
   *
   * @throws {VpnApiError} Always — no backend DELETE route endpoint
   */
  async removeRoute(_providerId: string, _cidr: string): Promise<never> {
    throw new VpnApiError(
      "VPN removeRoute is not available on /api/v1/integrations/vpn (no backend route)",
      501,
    );
  }

  /**
   * Service-wide health is not exposed; use {@link healthCheck} per provider.
   *
   * @throws {VpnApiError} Always — prefer `healthCheck(providerId)`
   */
  async getHealth(): Promise<never> {
    throw new VpnApiError(
      "VPN getHealth is not available — use healthCheck(providerId) → POST /health/{providerId}",
      501,
    );
  }

  // ===========================================================================
  // TAILSCALE-SPECIFIC
  // ===========================================================================

  /**
   * Create a Tailscale auth key for provisioning new agent nodes.
   *
   * Useful for ephemeral agent containers that need to join a tailnet.
   *
   * @param req - Optional auth key parameters
   * @param req.reusable - Whether the key can be used multiple times
   * @param req.ephemeral - Whether nodes are ephemeral (default: true)
   * @param req.tags - Optional Tailscale ACL tags
   * @returns The generated key with expiry and properties from the operation `data` field
   * @throws {VpnApiError} When the API returns an error or key payload is missing
   *
   * @example
   * const { key } = await vpn.createTailscaleAuthKey({ ephemeral: true });
   */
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

  // ===========================================================================
  // CONVENIENCE: CONNECT AND VERIFY
  // ===========================================================================

  /**
   * Connect to a VPN and poll until connected or timeout.
   *
   * @param req - Connection request parameters
   * @param pollIntervalMs - Polling interval in milliseconds (default: 2000)
   * @param maxWaitMs - Maximum wait time in milliseconds (default: 60000)
   * @returns Connection status with `connected=true` on success
   * @throws {VpnApiError} When the connection fails or times out
   *
   * @example
   * const status = await vpn.connectAndWait({ providerId: "tailscale" });
   * console.log(status.connected, status.ip);
   */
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

// =============================================================================
// ERROR
// =============================================================================

/**
 * Error returned by the VPN & Network Access API.
 *
 * Includes the HTTP status code and full response body for debugging.
 */
export class VpnApiError extends Error {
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
    this.name = "VpnApiError";
    this.statusCode = statusCode;
    this.response = response;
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
