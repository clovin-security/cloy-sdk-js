/**
 * Client Gateway — on-device enforcement and telemetry layer for the CLOY JS SDK.
 *
 * Provides the `ClientGateway` class for SDK proxy mode: provider base URL
 * override, tenant token auth, policy sync with TTL cache, event batching,
 * and fail-closed behavior when the backend is unreachable.
 *
 * @module gateway/clientGateway
 */

export class GatewayApiError extends Error {
  statusCode: number;

  constructor(message: string, statusCode = 0) {
    super(message);
    this.name = 'GatewayApiError';
    this.statusCode = statusCode;
  }
}

const DEFAULT_POLICY_TTL = 300;
const EVENT_BATCH_SIZE = 50;
const EVENT_FLUSH_INTERVAL = 30_000;

export interface PolicyBundle {
  policies: unknown[];
  version: string;
  ttl_seconds: number;
}

export interface RegisterResponse {
  session_id: string;
  client_token: string;
  policy_version: string;
  policy_ttl_seconds: number;
  registered_at: string;
}

export interface ClientEvent {
  event_type: string;
  decision?: string;
  input?: Record<string, unknown>;
  output?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface UploadEventsResponse {
  accepted: number;
  emitted: number;
}

export interface HeartbeatResponse {
  session_id: string;
  last_seen_at: string;
}

export interface ClientGatewayOptions {
  baseUrl?: string;
  token?: string;
  modelAllowlist?: string[];
  policyTtl?: number;
}

export class ClientGateway {
  private baseUrl: string;
  private token: string;
  private modelAllowlist: string[];
  private policyTtl: number;
  private sessionId: string | null = null;
  private policyCache: PolicyBundle | null = null;
  private policyCachedAt = 0;
  private eventBatch: ClientEvent[] = [];
  private lastFlush = Date.now();

  constructor(options: ClientGatewayOptions = {}) {
    this.baseUrl = (
      options.baseUrl ||
      process?.env?.CLOY_GATEWAY_BASE_URL ||
      'https://api.clovinsec.com'
    ).replace(/\/+$/, '');
    this.token = options.token || process?.env?.CLOY_GATEWAY_TOKEN || '';
    const allowlistEnv = process?.env?.CLOY_GATEWAY_MODEL_ALLOWLIST || '';
    this.modelAllowlist =
      options.modelAllowlist ||
      (allowlistEnv ? allowlistEnv.split(',').map((m) => m.trim()).filter(Boolean) : []);
    this.policyTtl =
      options.policyTtl ||
      parseInt(process?.env?.CLOY_GATEWAY_POLICY_TTL || String(DEFAULT_POLICY_TTL), 10);
  }

  private authHeaders(): Record<string, string> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }
    return headers;
  }

  private gatewayKeyHeaders(): Record<string, string> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.token) {
      headers['Cloy-Gateway-Key'] = this.token;
    }
    return headers;
  }

  getProxyBaseUrl(provider: string): string {
    return `${this.baseUrl}/gateway/proxy/v1/${provider}`;
  }

  isPolicyStale(): boolean {
    if (this.policyCache === null) return true;
    return Date.now() - this.policyCachedAt > this.policyTtl * 1000;
  }

  getCachedPolicy(): PolicyBundle | null {
    if (this.isPolicyStale()) return null;
    return this.policyCache;
  }

  checkModelAllowlist(_provider: string, model: string): boolean {
    if (this.modelAllowlist.length === 0) return true;
    return this.modelAllowlist.includes(model);
  }

  async register(
    platform = 'sdk_js',
    version = '',
    deviceFingerprint = '',
  ): Promise<RegisterResponse> {
    const body = { platform, version, device_fingerprint: deviceFingerprint };
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/register`, {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify(body),
      });
      if (!resp.ok) throw new GatewayApiError(`Registration failed: ${resp.status}`, resp.status);
      const data = (await resp.json()) as RegisterResponse;
      this.sessionId = data.session_id;
      if (data.client_token) this.token = data.client_token;
      this.policyCache = data as unknown as PolicyBundle;
      this.policyCachedAt = Date.now();
      return data;
    } catch (exc) {
      if (exc instanceof GatewayApiError) throw exc;
      throw new GatewayApiError(`Registration failed: ${exc}`);
    }
  }

  async getPolicy(): Promise<PolicyBundle> {
    if (!this.isPolicyStale() && this.policyCache) {
      return this.policyCache;
    }
    const params = this.sessionId ? `?session_id=${this.sessionId}` : '';
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/policy${params}`, {
        headers: this.authHeaders(),
      });
      if (!resp.ok) throw new GatewayApiError(`Policy sync failed: ${resp.status}`, resp.status);
      const data = (await resp.json()) as PolicyBundle;
      this.policyCache = data;
      this.policyCachedAt = Date.now();
      return data;
    } catch (exc) {
      if (exc instanceof GatewayApiError && this.policyCache) {
        return this.policyCache;
      }
      if (this.policyCache) return this.policyCache;
      throw exc instanceof GatewayApiError
        ? exc
        : new GatewayApiError(`Policy sync failed and no cache available: ${exc}`);
    }
  }

  async uploadEvents(events: ClientEvent[]): Promise<UploadEventsResponse> {
    if (events.length === 0) return { accepted: 0, emitted: 0 };
    const body = { session_id: this.sessionId, events };
    const params = this.sessionId ? `?session_id=${this.sessionId}` : '';
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/events${params}`, {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify(body),
      });
      if (!resp.ok) throw new GatewayApiError(`Event upload failed: ${resp.status}`, resp.status);
      return (await resp.json()) as UploadEventsResponse;
    } catch (exc) {
      if (exc instanceof GatewayApiError) throw exc;
      throw new GatewayApiError(`Event upload failed: ${exc}`);
    }
  }

  async heartbeat(): Promise<HeartbeatResponse> {
    if (!this.sessionId) throw new GatewayApiError('No active session — call register() first');
    const params = `?session_id=${this.sessionId}`;
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/heartbeat${params}`, {
        method: 'POST',
        headers: this.authHeaders(),
      });
      if (!resp.ok) throw new GatewayApiError(`Heartbeat failed: ${resp.status}`, resp.status);
      return (await resp.json()) as HeartbeatResponse;
    } catch (exc) {
      if (exc instanceof GatewayApiError) throw exc;
      throw new GatewayApiError(`Heartbeat failed: ${exc}`);
    }
  }

  async proxyRequest(
    provider: string,
    path: string,
    method = 'POST',
    body?: Record<string, unknown>,
    headers?: Record<string, string>,
  ): Promise<Response> {
    // Fail-closed: check policy before forwarding.
    const policy = this.getCachedPolicy();
    if (policy === null) {
      try {
        await this.getPolicy();
      } catch {
        throw new GatewayApiError(
          'Cannot reach gateway and no cached policy — failing closed (DENY)',
        );
      }
    }
    const url = `${this.getProxyBaseUrl(provider)}/${path}`;
    const reqHeaders = { ...this.gatewayKeyHeaders(), ...(headers || {}) };
    try {
      const resp = await fetch(url, {
        method: method.toUpperCase(),
        headers: reqHeaders,
        body: method.toUpperCase() !== 'GET' && body ? JSON.stringify(body) : undefined,
      });
      return resp;
    } catch (exc) {
      throw new GatewayApiError(`Proxy request failed: ${exc}`);
    }
  }

  queueEvent(event: ClientEvent): void {
    this.eventBatch.push(event);
    const decision = String(event.decision || '').toLowerCase();
    if (decision === 'block' || decision === 'warn') {
      // Immediate flush recommended for urgent events.
    }
  }

  async flushEvents(): Promise<UploadEventsResponse> {
    if (this.eventBatch.length === 0) return { accepted: 0, emitted: 0 };
    const batch = this.eventBatch.slice(0, EVENT_BATCH_SIZE);
    this.eventBatch = this.eventBatch.slice(EVENT_BATCH_SIZE);
    const result = await this.uploadEvents(batch);
    this.lastFlush = Date.now();
    return result;
  }

  async maybeFlushEvents(): Promise<void> {
    const shouldFlush =
      this.eventBatch.length >= EVENT_BATCH_SIZE ||
      Date.now() - this.lastFlush > EVENT_FLUSH_INTERVAL;
    if (shouldFlush && this.eventBatch.length > 0) {
      await this.flushEvents();
    }
  }
}

export default ClientGateway;
