/**
 * Client Gateway — on-device enforcement and telemetry layer for the CLOY JS SDK.
 *
 * Provides the `ClientGateway` class for SDK proxy mode: provider base URL
 * override, tenant JWT auth for control-plane APIs, policy sync with TTL cache,
 * event batching with an offline re-queue, a background heartbeat/policy-sync
 * loop, a local DLP hook on outbound prompt payloads, identity-header
 * injection on proxy calls, and fail-closed behavior when the backend is
 * unreachable.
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

// ── Local prompt DLP scan (stdlib RegExp only — dependency-free) ───────────
// Findings never carry the matched value — type/subtype/spans only, matching
// the backend sanitizer contract. Confidence mirrors the browser extension
// scanner: >= 0.9 block-eligible, >= 0.7 warn, else allow.
const DLP_SCAN_MAX_CHARS = 20_000;
const DLP_MAX_FINDINGS = 50;

interface DlpPattern {
  type: string;
  subtype: string;
  confidence: number;
  pattern: RegExp;
}

const DLP_PATTERNS: DlpPattern[] = [
  { type: 'secret', subtype: 'private_key', confidence: 0.99, pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { type: 'secret', subtype: 'cloud_access_key', confidence: 0.98, pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    type: 'credential',
    subtype: 'jwt_token',
    confidence: 0.92,
    pattern: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  },
  {
    type: 'secret',
    subtype: 'connection_string',
    confidence: 0.9,
    pattern: /\b(?:postgres|mysql|mongodb|redis):\/\/[^\s]{10,}:[^\s]{10,}@/gi,
  },
  {
    type: 'financial',
    subtype: 'credit_card',
    confidence: 0.92,
    pattern: /\b(?:4\d{3}|5[1-5]\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
  },
  { type: 'financial', subtype: 'credit_card', confidence: 0.92, pattern: /\b3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}\b/g },
  { type: 'pii', subtype: 'ssn', confidence: 0.95, pattern: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: 'credential', subtype: 'bearer_token', confidence: 0.85, pattern: /[Bb]earer\s+[A-Za-z0-9\-_.=]{20,}/g },
  {
    type: 'api_key',
    subtype: 'generic',
    confidence: 0.8,
    pattern: /\b(?:api[_-]?key|apikey|token|secret)["']?\s*[:=]\s*["']?[A-Za-z0-9_\-]{20,}/gi,
  },
  {
    type: 'credential',
    subtype: 'password',
    confidence: 0.75,
    pattern: /\b(?:password|passwd|pwd)["']?\s*[:=]\s*["']?[^\s'"<>]{8,}/gi,
  },
  { type: 'pii', subtype: 'email', confidence: 0.7, pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
];

// Provider slugs are interpolated into proxy URLs — a path-traversal or
// scheme-bearing value must never reach URL construction (SSRF hardening).
const PROVIDER_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

// Provider route slugs served by /gateway/proxy/v1/{provider}.
const KNOWN_PROXY_PROVIDERS: string[] = [
  'openai',
  'anthropic',
  'google',
  'deepinfra',
  'groq',
  'mistral',
  'cohere',
];

// Upload statuses worth an offline re-queue: transport failure (0), request
// timeout (408), throttling (429), and any server-side 5xx. Permanent
// rejections (401/403/404/422) surface to the caller instead of looping.
const RETRYABLE_UPLOAD_STATUS = new Set([0, 408, 429]);

export interface PromptScanFinding {
  type: string;
  subtype: string;
  confidence: number;
  severity: string;
  index: number;
  length: number;
}

export interface PromptScanResult {
  decision: 'allow' | 'warn' | 'block' | 'redact';
  /** Raw pre-enforcement verdict from the pattern table. */
  verdict: 'allow' | 'warn' | 'block';
  risk: 'high' | 'medium' | 'low';
  mode: 'block' | 'monitor';
  findings: PromptScanFinding[];
  /** Present for string payloads with a warn/block verdict. */
  redacted_text?: string;
}

function dlpSeverity(confidence: number): string {
  if (confidence >= 0.9) return 'critical';
  if (confidence >= 0.7) return 'high';
  return 'medium';
}

function scanDlpText(text: string): { findings: PromptScanFinding[]; redacted: string } {
  const window = text.slice(0, DLP_SCAN_MAX_CHARS);
  const findings: PromptScanFinding[] = [];
  for (const { type, subtype, confidence, pattern } of DLP_PATTERNS) {
    pattern.lastIndex = 0;
    for (const match of window.matchAll(pattern)) {
      findings.push({
        type,
        subtype,
        confidence,
        severity: dlpSeverity(confidence),
        index: match.index ?? 0,
        length: match[0].length,
      });
      if (findings.length >= DLP_MAX_FINDINGS) break;
    }
    if (findings.length >= DLP_MAX_FINDINGS) break;
  }
  let redacted = window;
  for (const finding of [...findings].sort((a, b) => b.index - a.index)) {
    const start = finding.index;
    redacted =
      redacted.slice(0, start) + `[REDACTED:${finding.subtype}]` + redacted.slice(start + finding.length);
  }
  return { findings, redacted };
}

function dlpWorstConfidence(findings: PromptScanFinding[]): number {
  return findings.reduce((worst, f) => Math.max(worst, f.confidence), 0);
}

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
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;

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
    const slug = String(provider || '').trim().toLowerCase();
    if (!PROVIDER_SLUG_RE.test(slug)) {
      throw new GatewayApiError(`Invalid provider slug: ${provider}`, 422);
    }
    return `${this.baseUrl}/gateway/proxy/v1/${slug}`;
  }

  /**
   * AI SDK base-URL overrides that route through the gateway proxy
   * (base-URL override mode — the alternative to HTTP(S)_PROXY routing).
   */
  getProviderOverrides(providers?: string[]): Record<string, string> {
    const names = providers && providers.length ? providers : KNOWN_PROXY_PROVIDERS;
    const overrides: Record<string, string> = {};
    for (const name of names) {
      overrides[name] = this.getProxyBaseUrl(name);
    }
    return overrides;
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

  /**
   * Strictest enabled policy mode for one action type from the cached
   * bundle: "block" when any matching enabled policy enforces block,
   * "monitor" when matching policies are monitor/audit only, null when
   * nothing matches.
   */
  private policyModeForAction(
    policy: PolicyBundle,
    actionType: string,
  ): 'block' | 'monitor' | null {
    const modes: string[] = [];
    for (const row of policy.policies || []) {
      if (!row || typeof row !== 'object') continue;
      const record = row as Record<string, unknown>;
      if (!record.enabled) continue;
      if (String(record.type || '').trim().toLowerCase() !== actionType.trim().toLowerCase()) {
        continue;
      }
      modes.push(String(record.mode || '').trim().toLowerCase());
    }
    if (modes.some((m) => m === 'block')) return 'block';
    if (modes.some((m) => m === 'monitor' || m === 'audit')) return 'monitor';
    return null;
  }

  /**
   * Resolve the enforcement decision for an action — fail-closed offline.
   * Fresh policy: strictest matching enabled mode wins. Stale/missing
   * policy (backend unreachable): HIGH-risk actions fail closed to block,
   * everything else stays monitor.
   */
  async evaluateAction(actionType: string, riskLevel = 'medium'): Promise<'block' | 'monitor'> {
    if (this.isPolicyStale()) {
      try {
        await this.getPolicy();
      } catch {
        // Offline — the stale/missing cache drives the fallback below.
      }
    }
    const cached = this.getCachedPolicy();
    if (cached) {
      const mode = this.policyModeForAction(cached, actionType);
      if (mode) return mode;
    }
    return String(riskLevel || '').toLowerCase() === 'high' ? 'block' : 'monitor';
  }

  /** Downgrade a raw block verdict when the effective mode is monitor. */
  private enforceDecision(
    rawDecision: 'allow' | 'warn' | 'block',
    mode: 'block' | 'monitor',
  ): 'allow' | 'warn' | 'block' {
    if (rawDecision === 'block' && mode !== 'block') return 'warn';
    return rawDecision;
  }

  /** Collect bounded string values from a prompt payload (depth ≤ 4). */
  private extractPromptTexts(
    payload: string | Record<string, unknown> | unknown[],
    depth = 0,
    budget = { remaining: DLP_SCAN_MAX_CHARS * 4 },
  ): string[] {
    if (depth > 4 || budget.remaining <= 0) return [];
    if (typeof payload === 'string') {
      budget.remaining -= payload.length;
      return payload ? [payload.slice(0, DLP_SCAN_MAX_CHARS)] : [];
    }
    const texts: string[] = [];
    const values: unknown[] = Array.isArray(payload)
      ? [...payload]
      : payload && typeof payload === 'object'
        ? Object.values(payload)
        : [];
    for (const value of values) {
      if (budget.remaining <= 0) break;
      if (typeof value === 'string') {
        budget.remaining -= value.length;
        if (value) texts.push(value.slice(0, DLP_SCAN_MAX_CHARS));
      } else if (Array.isArray(value) || (value && typeof value === 'object')) {
        texts.push(...this.extractPromptTexts(value as Record<string, unknown>, depth + 1, budget));
      }
    }
    return texts;
  }

  /**
   * Local DLP hook for outbound prompt payloads. Scans the payload (string
   * or nested AI SDK request body) with the pattern table, resolves the
   * enforcement mode via {@link ClientGateway.evaluateAction} (fail-closed
   * offline), and queues an `input_check` client event for every non-allow
   * verdict. Findings never carry matched values.
   */
  async scanPrompt(
    payload: string | Record<string, unknown> | unknown[],
    context: Record<string, unknown> = {},
  ): Promise<PromptScanResult> {
    const texts = this.extractPromptTexts(payload);
    const findings: PromptScanFinding[] = [];
    for (const text of texts) {
      findings.push(...scanDlpText(text).findings);
      if (findings.length >= DLP_MAX_FINDINGS) {
        findings.length = DLP_MAX_FINDINGS;
        break;
      }
    }
    const worst = dlpWorstConfidence(findings);
    const verdict: 'allow' | 'warn' | 'block' =
      worst >= 0.9 ? 'block' : worst >= 0.7 ? 'warn' : 'allow';
    const risk: 'high' | 'medium' | 'low' =
      worst >= 0.9 ? 'high' : worst >= 0.7 ? 'medium' : 'low';
    const mode = await this.evaluateAction('input', risk);
    let decision = this.enforceDecision(verdict, mode) as PromptScanResult['decision'];

    const result: PromptScanResult = { decision, verdict, risk, mode, findings };
    if (typeof payload === 'string' && findings.length > 0 && decision !== 'allow') {
      result.redacted_text = scanDlpText(payload).redacted;
      if (decision === 'warn') {
        // Monitor-mode downgrade: redact-and-let-through so the prompt can
        // proceed with sensitive spans stripped.
        decision = 'redact';
        result.decision = 'redact';
      }
    }
    if (decision !== 'allow') {
      const safeContext: Record<string, string> = {};
      for (const [key, value] of Object.entries(context)) {
        if (['string', 'number', 'boolean'].includes(typeof value)) {
          safeContext[key] = String(value).slice(0, 256);
        }
      }
      this.queueEvent({
        event_type: 'input_check',
        decision: result.decision,
        verdict,
        enforcement: this.enforcementLabel(),
        channel: String(safeContext.channel || 'sdk').slice(0, 64),
        input: { text_length: texts.reduce((n, t) => n + t.length, 0), context: safeContext },
        evidence: findings as unknown as Array<Record<string, unknown>>,
      });
    }
    return result;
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
    // Pop first — a permanent rejection drops the batch, a transient one
    // re-queues it below (nothing is silently kept twice).
    this.eventBatch = this.eventBatch.slice(EVENT_BATCH_SIZE);
    try {
      const result = await this.uploadEvents(batch);
      this.lastFlush = Date.now();
      return result;
    } catch (exc) {
      const status = exc instanceof GatewayApiError ? exc.statusCode : 0;
      if (RETRYABLE_UPLOAD_STATUS.has(status) || status >= 500) {
        this.eventBatch = [...batch, ...this.eventBatch].slice(0, MAX_QUEUED_EVENTS);
        console.warn(`[ClientGateway] ${batch.length} events re-queued (status=${status})`);
      }
      throw exc;
    }
  }

  async maybeFlushEvents(): Promise<void> {
    const shouldFlush =
      this.eventBatch.length >= EVENT_BATCH_SIZE ||
      Date.now() - this.lastFlush > EVENT_FLUSH_INTERVAL;
    if (shouldFlush && this.eventBatch.length > 0) {
      await this.flushEvents();
    }
  }

  /**
   * Start the background heartbeat / policy-sync / flush loop. Returns true
   * when a new loop started, false when one is already running. Throws
   * (422) when no session is registered yet.
   */
  startHeartbeat(intervalSeconds?: number): boolean {
    if (this.heartbeatTimer !== null) return false;
    if (!this.sessionId) {
      throw new GatewayApiError('No active session — call register() first', 422);
    }
    const raw = intervalSeconds || this.policyTtl / 2;
    const intervalMs = Math.min(Math.max(raw, 5), 3600) * 1000;
    this.heartbeatTimer = setInterval(() => {
      this.heartbeat().catch(() => {});
      // Keep the policy cache fresh so fail-closed evaluation has current
      // modes; a stale cache degrades to the offline rule.
      this.getPolicy().catch(() => {});
      this.maybeFlushEvents().catch(() => {});
    }, intervalMs);
    const timer = this.heartbeatTimer as unknown as { unref?: () => void };
    if (typeof timer.unref === 'function') timer.unref();
    return true;
  }

  /** Stop the background heartbeat loop (idempotent). */
  stopHeartbeat(): void {
    if (this.heartbeatTimer === null) return;
    clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = null;
  }
}

export default ClientGateway;
