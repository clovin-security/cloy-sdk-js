/**
 * Client Gateway — on-device enforcement and telemetry layer for the CLOY JS SDK.
 *
 * Provides the `ClientGateway` class for SDK proxy mode: provider base URL
 * override, tenant JWT auth for control-plane APIs, policy sync with TTL cache,
 * event batching, identity-header injection on proxy calls, and fail-closed
 * behavior when the backend is unreachable.
 *
 * DLP block/warn/redact events uploaded via {@link uploadEvents} are forwarded
 * by the backend into `rasp_events` (`data_exfiltration`) — clients must emit
 * the SOC event schema ({@link enrichClientEvent}) or RASP metrics stay empty.
 *
 * Auth contract (current backend):
 *   - /api/v1/gateway/client/* → Authorization: Bearer <JWT>
 *   - /gateway/proxy/* → Cloy-Gateway-Key (CLOY_GATEWAY_PROXY_API_KEY)
 *   - client_token from register is session material, not a JWT replacement
 *
 * @module gateway/clientGateway
 */

import { randomUUID } from "node:crypto";
import {
  formatEntitlementHttpError,
  formatMonitorOnlyMessage,
  type EntitlementModule,
} from "../entitlements";
import {
  mergeProxyIdentityHeaders,
  type ProxyIdentityInput,
} from "../proxyIdentity";

export class GatewayApiError extends Error {
  statusCode: number;
  /** Sellable module denied when known (gateway / genai_session_dlp / rasp). */
  missingModule: EntitlementModule | null;

  constructor(
    message: string,
    statusCode = 0,
    missingModule: EntitlementModule | null = null,
  ) {
    super(message);
    this.name = 'GatewayApiError';
    this.statusCode = statusCode;
    this.missingModule = missingModule;
  }
}

const DEFAULT_POLICY_TTL = 300;
const EVENT_BATCH_SIZE = 50;
const EVENT_FLUSH_INTERVAL = 30_000;
const MAX_QUEUED_EVENTS = 500;

const STATUS_HINTS: Record<number, string> = {
  401: 'Unauthorized — valid JWT required for gateway client APIs',
  403: 'Forbidden — permission or feature flag denied (fail-closed)',
  404: 'Not found — session or resource missing',
  409: 'Conflict — resource state conflict',
  422: 'Unprocessable entity — check session_id and request schema',
};

export interface PolicyBundle {
  policies: unknown[];
  version: string;
  ttl_seconds: number;
  entitled?: boolean;
}

export interface RegisterResponse {
  session_id: string;
  client_token: string;
  policy_version: string;
  policy_ttl_seconds: number;
  registered_at: string;
  entitled?: boolean;
  policies?: unknown[];
}

export interface ClientEvent {
  event_type: string;
  decision?: string;
  verdict?: string;
  event_id?: string;
  timestamp?: string;
  channel?: string;
  action_taken?: string;
  data_classes?: string[];
  evidence?: Array<Record<string, unknown>>;
  input?: Record<string, unknown>;
  output?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface UploadEventsResponse {
  accepted: number;
  emitted: number;
  entitled?: boolean;
  rasp_forwarded?: number;
}

export interface HeartbeatResponse {
  session_id: string;
  last_seen_at: string;
}

export interface ClientGatewayOptions {
  baseUrl?: string;
  token?: string;
  proxyApiKey?: string;
  modelAllowlist?: string[];
  policyTtl?: number;
  /** Identity context auto-injected on {@link ClientGateway.proxyRequest}. */
  identity?: ProxyIdentityInput;
}

/**
 * Enrich a client DLP/governance event so backend `_forwardDlpVerdictsToRasp`
 * can map it into `RaspEvent` (event_id, verdict, data_classes, sanitized evidence).
 * Tenant is auth-scoped (MUST §12) — strip any client tenant override.
 */
export function enrichClientEvent(
  event: ClientEvent,
  sessionId?: string | null,
): ClientEvent {
  const findings = Array.isArray(event.evidence) ? event.evidence : [];
  const safeFindings = findings.map((f) => {
    if (!f || typeof f !== "object") return f;
    const copy = { ...f };
    delete copy.value;
    return copy;
  });
  const dataClasses = [
    ...new Set(
      safeFindings
        .map((f) => String((f && (f.subtype || f.type)) || "").trim())
        .filter(Boolean),
    ),
  ];
  const decision = String(event.decision || event.verdict || "allow").toLowerCase();
  const context =
    (event.input && typeof event.input === "object" && (event.input as { context?: Record<string, unknown> }).context) ||
    (event.output && typeof event.output === "object" && (event.output as { context?: Record<string, unknown> }).context) ||
    {};
  const enriched: ClientEvent = {
    ...event,
    event_id: String(event.event_id || randomUUID().replace(/-/g, "")).slice(0, 128),
    timestamp: event.timestamp || new Date().toISOString(),
    session_id: event.session_id || sessionId || undefined,
    decision,
    verdict: String(event.verdict || decision).toLowerCase(),
    action_taken: String(event.action_taken || decision).toLowerCase(),
    channel: String(event.channel || context.channel || event.event_type || "sdk").slice(0, 64),
    data_classes: event.data_classes?.length ? event.data_classes : dataClasses,
    evidence: safeFindings,
  };
  delete enriched.tenant_id;
  delete enriched.tenantId;
  if (enriched.metadata && typeof enriched.metadata === "object") {
    const meta = { ...(enriched.metadata as Record<string, unknown>) };
    delete meta.tenant_id;
    delete meta.tenantId;
    enriched.metadata = meta;
  }
  return enriched;
}

export class ClientGateway {
  private baseUrl: string;
  /** JWT for /api/v1/gateway/client/* (getCurrentUser). */
  private token: string;
  /** Proxy key for /gateway/proxy Cloy-Gateway-Key. */
  private proxyKey: string;
  /** Opaque session token from register — not used as JWT Bearer. */
  private clientToken = '';
  private modelAllowlist: string[];
  private policyTtl: number;
  private sessionId: string | null = null;
  private policyCache: PolicyBundle | null = null;
  private policyCachedAt = 0;
  private eventBatch: ClientEvent[] = [];
  private lastFlush = Date.now();
  /** Fail-closed: only true when backend returns entitled:true. */
  private entitled = false;
  private identity: ProxyIdentityInput | null;

  constructor(options: ClientGatewayOptions = {}) {
    this.baseUrl = (
      options.baseUrl ||
      process?.env?.CLOY_GATEWAY_BASE_URL ||
      'https://api.clovinsec.com'
    ).replace(/\/+$/, '');
    this.token = options.token || process?.env?.CLOY_GATEWAY_TOKEN || '';
    this.proxyKey =
      options.proxyApiKey ||
      process?.env?.CLOY_GATEWAY_PROXY_API_KEY ||
      this.token;
    const allowlistEnv = process?.env?.CLOY_GATEWAY_MODEL_ALLOWLIST || '';
    this.modelAllowlist =
      options.modelAllowlist ||
      (allowlistEnv ? allowlistEnv.split(',').map((m) => m.trim()).filter(Boolean) : []);
    this.policyTtl =
      options.policyTtl ||
      parseInt(process?.env?.CLOY_GATEWAY_POLICY_TTL || String(DEFAULT_POLICY_TTL), 10);
    this.identity = options.identity ?? null;
  }

  /** Replace or clear the identity context used on proxy calls. */
  setIdentity(identity: ProxyIdentityInput | null): void {
    this.identity = identity;
  }

  getIdentity(): ProxyIdentityInput | null {
    return this.identity;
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
    const key = this.proxyKey || this.token;
    if (key) {
      headers['Cloy-Gateway-Key'] = key;
    }
    return headers;
  }

  private applyEntitled(data: { entitled?: boolean } | null | undefined): void {
    const next = !!(data && data.entitled === true);
    // genai_session_dlp SKU off → monitor-only (not a hard failure).
    if (
      data &&
      typeof data === "object" &&
      "entitled" in data &&
      !next
    ) {
      console.info(`[ClientGateway] ${formatMonitorOnlyMessage()}`);
    }
    this.entitled = next;
  }

  isEntitled(): boolean {
    return this.entitled === true;
  }

  /**
   * Effective enforcement: entitled=false always stays monitor-only
   * (genai_session_dlp modular gate).
   */
  enforcementLabel(): "enforce" | "monitor" {
    return this.isEntitled() ? "enforce" : "monitor";
  }

  private async raiseIfNotOk(resp: Response, action: string): Promise<void> {
    if (resp.ok) return;
    let body: unknown = null;
    try {
      body = await resp.json();
    } catch {
      body = null;
    }
    const { message, missingModule } = formatEntitlementHttpError(
      resp.status,
      action,
      body,
      STATUS_HINTS,
    );
    if (missingModule) {
      console.warn(`[ClientGateway] ${message}`);
    }
    throw new GatewayApiError(message, resp.status, missingModule);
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
      await this.raiseIfNotOk(resp, 'Registration');
      const data = (await resp.json()) as RegisterResponse;
      this.sessionId = data.session_id;
      if (data.client_token) {
        this.clientToken = data.client_token;
      }
      if (Array.isArray(data.policies)) {
        this.policyCache = data as unknown as PolicyBundle;
        this.policyCachedAt = Date.now();
      }
      this.applyEntitled(data);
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
    if (!this.sessionId) {
      throw new GatewayApiError(
        'No active session — call register() first (session_id required)',
        422,
      );
    }
    const params = `?session_id=${encodeURIComponent(this.sessionId)}`;
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/policy${params}`, {
        headers: this.authHeaders(),
      });
      await this.raiseIfNotOk(resp, 'Policy sync');
      const data = (await resp.json()) as PolicyBundle;
      this.policyCache = data;
      this.policyCachedAt = Date.now();
      this.applyEntitled(data);
      return data;
    } catch (exc) {
      if (
        exc instanceof GatewayApiError &&
        this.policyCache &&
        exc.statusCode !== 401 &&
        exc.statusCode !== 403
      ) {
        return this.policyCache;
      }
      if (this.policyCache && !(exc instanceof GatewayApiError)) {
        return this.policyCache;
      }
      throw exc instanceof GatewayApiError
        ? exc
        : new GatewayApiError(`Policy sync failed and no cache available: ${exc}`);
    }
  }

  async uploadEvents(events: ClientEvent[]): Promise<UploadEventsResponse> {
    if (events.length === 0) return { accepted: 0, emitted: 0 };
    if (!this.sessionId) {
      throw new GatewayApiError(
        'No active session — call register() first (session_id required)',
        422,
      );
    }
    const enriched = events.map((evt) => enrichClientEvent(evt, this.sessionId));
    const body = { session_id: this.sessionId, events: enriched };
    const params = `?session_id=${encodeURIComponent(this.sessionId)}`;
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/events${params}`, {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify(body),
      });
      await this.raiseIfNotOk(resp, 'Event upload');
      const data = (await resp.json()) as UploadEventsResponse;
      this.applyEntitled(data);
      return data;
    } catch (exc) {
      if (exc instanceof GatewayApiError) throw exc;
      throw new GatewayApiError(`Event upload failed: ${exc}`);
    }
  }

  async heartbeat(): Promise<HeartbeatResponse> {
    if (!this.sessionId) {
      throw new GatewayApiError('No active session — call register() first', 422);
    }
    const params = `?session_id=${encodeURIComponent(this.sessionId)}`;
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/heartbeat${params}`, {
        method: 'POST',
        headers: this.authHeaders(),
      });
      await this.raiseIfNotOk(resp, 'Heartbeat');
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
    // Auto-inject identity headers when configured (RB-9 residual). Explicit
    // caller headers win. Without identity, proxy is correlation-only / T2
    // policy gate — not fail-open identity enforcement.
    const reqHeaders = mergeProxyIdentityHeaders(
      { ...this.gatewayKeyHeaders(), ...(headers || {}) },
      this.identity,
    );
    try {
      return await fetch(url, {
        method: method.toUpperCase(),
        headers: reqHeaders,
        body: method.toUpperCase() !== 'GET' && body ? JSON.stringify(body) : undefined,
      });
    } catch (exc) {
      throw new GatewayApiError(`Proxy request failed: ${exc}`);
    }
  }

  queueEvent(event: ClientEvent): void {
    const enriched = enrichClientEvent(event, this.sessionId);
    this.eventBatch.push(enriched);
    if (this.eventBatch.length > MAX_QUEUED_EVENTS) {
      this.eventBatch.splice(0, this.eventBatch.length - MAX_QUEUED_EVENTS);
    }
    const decision = String(enriched.decision || '').toLowerCase();
    if (decision === 'block' || decision === 'warn' || decision === 'redact') {
      // Immediate flush recommended for urgent DLP verdicts (RASP forward path).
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
