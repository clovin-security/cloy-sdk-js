/**
 * @fileoverview VPN and network access client.
 *
 * @packageDocumentation
 * @module VPN
 */

import type {
  CloyAuthConfig,
  ApiResponse,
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
  private readonly baseUrl: string;
  private readonly timeout: number;
  private readonly bearerToken: string;
  private readonly onRequest?: (method: string, path: string, headers: Record<string, string>) => void;
  private readonly onResponse?: (method: string, path: string, statusCode: number, durationMs: number, requestId: string) => void;
  private _lastRequestId = "";

  /**
   * Create a new VpnClient.
   *
   * @param config - Authentication and configuration options
   * @param config.bearerToken - Bearer token (JWT) for API auth
   * @param config.apiKey - Fallback API key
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
    this.bearerToken = config.bearerToken || config.apiKey;
    this.baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout || DEFAULT_TIMEOUT;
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
  ): Promise<ApiResponse<T>> {
    let url = `${this.baseUrl}${BASE_PATH}${path}`;
    if (query) {
      const qs = new URLSearchParams(query).toString();
      if (qs) url += `?${qs}`;
    }

    const headers: Record<string, string> = {
      "Authorization": `Bearer ${this.bearerToken}`,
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
          const json = await resp.json();
          if (!resp.ok) {
            const errMsg = json?.detail || json?.message || json?.error || resp.statusText;
            throw new VpnApiError(errMsg, resp.status, json);
          }
          return json as ApiResponse<T>;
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
    return resp.data;
  }

  /**
   * Get details for a specific VPN provider.
   *
   * @param providerId - The provider ID
   * @returns Detailed provider information including required configuration fields
   * @throws {VpnApiError} When the API returns an error
   */
  async getProvider(providerId: string): Promise<VpnProviderInfo> {
    const resp = await this.request<VpnProviderInfo>("GET", `/providers/${providerId}`);
    return resp.data;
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
   * @throws {VpnApiError} When the API returns an error
   *
   * @example
   * await vpn.saveCredentials({ providerId: "tailscale", credentials: { apiKey: "..." } });
   */
  async saveCredentials(req: VpnCredentialsRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/credentials", req);
    return resp.data;
  }

  // ===========================================================================
  // CONNECT / DISCONNECT
  // ===========================================================================

  /**
   * Connect to a VPN provider using stored credentials.
   *
   * @param req - Connection request with provider ID and optional config
   * @returns Connection status including assigned IP and tunnel details
   * @throws {VpnApiError} When the API returns an error
   *
   * @example
   * const status = await vpn.connect({ providerId: "tailscale" });
   */
  async connect(req: VpnConnectRequest): Promise<VpnStatus> {
    const resp = await this.request<VpnStatus>("POST", "/connect", req);
    return resp.data;
  }

  /**
   * Disconnect from a VPN provider.
   *
   * @param providerId - The provider ID to disconnect from
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error
   */
  async disconnect(providerId: string): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/disconnect", { providerId });
    return resp.data;
  }

  /**
   * Get the current VPN connection status for a provider.
   *
   * @param providerId - The provider ID
   * @returns Current connection status including connected state and IP
   * @throws {VpnApiError} When the API returns an error
   */
  async getStatus(providerId: string): Promise<VpnStatus> {
    const resp = await this.request<VpnStatus>("GET", `/status/${providerId}`);
    return resp.data;
  }

  // ===========================================================================
  // ROUTING + DNS
  // ===========================================================================

  /**
   * Add a CIDR route through the VPN tunnel.
   *
   * @param req - Route request with provider ID and CIDR notation
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error
   *
   * @example
   * await vpn.addRoute({ providerId: "tailscale", cidr: "10.0.0.0/8" });
   */
  async addRoute(req: VpnRouteRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/routes", req);
    return resp.data;
  }

  /**
   * Configure DNS servers for the VPN tunnel.
   *
   * @param req - DNS configuration with provider ID and server addresses
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error
   */
  async configureDns(req: VpnDnsRequest): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>("POST", "/dns", req);
    return resp.data;
  }

  // ===========================================================================
  // CONNECTIONS
  // ===========================================================================

  /**
   * List all active VPN connections for the tenant.
   *
   * @returns A list of active connections with provider info and status
   * @throws {VpnApiError} When the API returns an error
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
      connections: Array<{
        providerId: string;
        providerName: string;
        status: string;
        assignedIp?: string;
        connectedAt?: string;
        tunnelName?: string;
      }>;
      total: number;
    }>("GET", "/connections");
    return resp.data;
  }

  /**
   * Test reachability of a host through an active VPN tunnel.
   *
   * Useful to verify the VPN is routing correctly before starting a pentest.
   *
   * @param providerId - The VPN provider ID
   * @param target - The hostname or IP to test
   * @param options - Optional test parameters
   * @param options.port - Specific port to test
   * @param options.timeoutMs - Timeout in milliseconds
   * @returns Reachability result with latency and resolved IP
   * @throws {VpnApiError} When the API returns an error
   *
   * @example
   * const result = await vpn.testReachability("tailscale", "10.0.0.1", { port: 443 });
   */
  async testReachability(
    providerId: string,
    target: string,
    options?: { port?: number; timeoutMs?: number },
  ): Promise<{
    reachable: boolean;
    latencyMs?: number;
    target: string;
    resolvedIp?: string;
    error?: string;
  }> {
    const resp = await this.request<{
      reachable: boolean;
      latencyMs?: number;
      target: string;
      resolvedIp?: string;
      error?: string;
    }>("POST", "/reachability", { providerId, target, ...options });
    return resp.data;
  }

  // ===========================================================================
  // ROUTES
  // ===========================================================================

  /**
   * List all active routes for a VPN connection.
   *
   * @param providerId - The VPN provider ID
   * @returns The list of active CIDR routes with metadata
   * @throws {VpnApiError} When the API returns an error
   */
  async listRoutes(providerId: string): Promise<{
    providerId: string;
    routes: Array<{ cidr: string; addedAt: string; description?: string }>;
  }> {
    const resp = await this.request<{
      providerId: string;
      routes: Array<{ cidr: string; addedAt: string; description?: string }>;
    }>("GET", `/routes/${providerId}`);
    return resp.data;
  }

  /**
   * Remove a specific CIDR route from the VPN tunnel.
   *
   * @param providerId - The VPN provider ID
   * @param cidr - The CIDR notation to remove
   * @returns Operation result indicating success or failure
   * @throws {VpnApiError} When the API returns an error
   */
  async removeRoute(providerId: string, cidr: string): Promise<VpnOperationResult> {
    const resp = await this.request<VpnOperationResult>(
      "DELETE",
      `/routes`,
      { providerId, cidr },
    );
    return resp.data;
  }

  // ===========================================================================
  // HEALTH
  // ===========================================================================

  /**
   * Check VPN service health and active tunnel count.
   *
   * @returns Service health status with active tunnel and provider counts
   * @throws {VpnApiError} When the API returns an error
   */
  async getHealth(): Promise<{
    status: "ok" | "degraded" | "error";
    activeTunnels: number;
    supportedProviders: number;
    message?: string;
  }> {
    const resp = await this.request<{
      status: "ok" | "degraded" | "error";
      activeTunnels: number;
      supportedProviders: number;
      message?: string;
    }>("GET", "/health");
    return resp.data;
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
   * @returns The generated key with expiry and properties
   * @throws {VpnApiError} When the API returns an error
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
    const resp = await this.request<{
      key: string;
      expires: string;
      reusable: boolean;
      ephemeral: boolean;
    }>("POST", "/tailscale/auth-key", req ?? { ephemeral: true });
    return resp.data;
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
