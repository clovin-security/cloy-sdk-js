
import {
  createHash,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import { Buffer } from "node:buffer";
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

const DLP_SCAN_MAX_CHARS = 20_000;
const DLP_MAX_FINDINGS = 50;

interface DpopPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

interface DpopKeyPair {
  publicJwk: DpopPublicJwk;
  privateKey: KeyObject;
}

function base64Url(value: Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

function createDpopKeyPair(): DpopKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const exported = publicKey.export({ format: 'jwk' });
  return {
    publicJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: String(exported.x || ''),
      y: String(exported.y || ''),
    },
    privateKey,
  };
}

function canonicalDpopHtu(requestUrl: string): string {
  const url = new URL(requestUrl);
  return `${url.protocol}//${url.host}${url.pathname || '/'}`;
}

function createDpopProof(
  keyPair: DpopKeyPair,
  sessionId: string,
  clientToken: string,
  method: string,
  requestUrl: string,
): string {
  const header = {
    typ: 'dpop+jwt',
    alg: 'ES256',
    jwk: keyPair.publicJwk,
  };
  const payload = {
    htu: canonicalDpopHtu(requestUrl),
    htm: String(method || '').toUpperCase(),
    iat: Math.floor(Date.now() / 1000),
    jti: randomUUID().replace(/-/g, ''),
    workload_id: sessionId,
    ath: base64Url(createHash('sha256').update(clientToken).digest()),
    lease: '',
  };
  const signingInput = [
    base64Url(Buffer.from(JSON.stringify(header), 'utf8')),
    base64Url(Buffer.from(JSON.stringify(payload), 'utf8')),
  ].join('.');
  const signature = cryptoSign('sha256', Buffer.from(signingInput, 'ascii'), {
    key: keyPair.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${signingInput}.${base64Url(signature)}`;
}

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

const PROVIDER_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

const KNOWN_PROXY_PROVIDERS: string[] = [
  'openai',
  'anthropic',
  'google',
  'deepinfra',
  'groq',
  'mistral',
  'cohere',
];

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
  verdict: 'allow' | 'warn' | 'block';
  risk: 'high' | 'medium' | 'low';
  mode: 'block' | 'monitor';
  findings: PromptScanFinding[];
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
  device_binding?: 'dpop' | 'session_token';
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
  identity?: ProxyIdentityInput;
}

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
  private token: string;
  private proxyKey: string;
  private clientToken = '';
  private dpopKeyPair: DpopKeyPair | null = null;
  private modelAllowlist: string[];
  private policyTtl: number;
  private sessionId: string | null = null;
  private policyCache: PolicyBundle | null = null;
  private policyCachedAt = 0;
  private eventBatch: ClientEvent[] = [];
  private lastFlush = Date.now();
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

  private clientSessionHeaders(method: string, requestUrl: string): Record<string, string> {
    if (!this.sessionId || !this.clientToken) {
      throw new GatewayApiError('Client session token is unavailable', 401);
    }
    const headers = this.authHeaders();
    headers['X-Client-Token'] = this.clientToken;
    if (this.dpopKeyPair) {
      headers.DPoP = createDpopProof(
        this.dpopKeyPair,
        this.sessionId,
        this.clientToken,
        method,
        requestUrl,
      );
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

  private enforceDecision(
    rawDecision: 'allow' | 'warn' | 'block',
    mode: 'block' | 'monitor',
  ): 'allow' | 'warn' | 'block' {
    if (rawDecision === 'block' && mode !== 'block') return 'warn';
    return rawDecision;
  }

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
    const dpopKeyPair = createDpopKeyPair();
    const body = {
      platform,
      version,
      device_fingerprint: deviceFingerprint,
      device_public_jwk: dpopKeyPair.publicJwk,
    };
    try {
      const resp = await fetch(`${this.baseUrl}/api/v1/gateway/client/register`, {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify(body),
      });
      await this.raiseIfNotOk(resp, 'Registration');
      const data = (await resp.json()) as RegisterResponse;
      this.sessionId = data.session_id;
      this.dpopKeyPair = dpopKeyPair;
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

  /** Read one gateway HITL approval (`GET /api/v1/gateway/hitl/{id}/status`). */
  async getApprovalStatus(approvalId: string): Promise<Record<string, unknown>> {
    const id = String(approvalId || '').trim();
    if (!id) {
      throw new GatewayApiError('approval id is required', 422);
    }
    const url = `${this.baseUrl}/api/v1/gateway/hitl/${encodeURIComponent(id)}/status`;
    const resp = await fetch(url, { headers: this.authHeaders() });
    await this.raiseIfNotOk(resp, 'HITL approval status');
    const data = (await resp.json()) as unknown;
    return data && typeof data === 'object' ? (data as Record<string, unknown>) : {};
  }

  /**
   * Poll a deferred call's approval until a human decides, failing closed. Only `approved` allows resending the
   * original request once; rejected, expired, already consumed, unknown, timeout and repeated read failures do not.
   */
  async waitForApproval(
    approvalId: string,
    opts: { timeoutMs?: number; pollMs?: number; maxPollMs?: number } = {},
  ): Promise<{ outcome: 'approved' | 'rejected' | 'expired' | 'timeout' | 'unavailable'; approval: Record<string, unknown>; error?: string }> {
    const deadline = Date.now() + Math.max(0, opts.timeoutMs ?? 300_000);
    const maxPoll = opts.maxPollMs ?? 15_000;
    let delay = Math.max(50, opts.pollMs ?? 2_000);
    let failures = 0;
    let last: Record<string, unknown> = {};
    for (;;) {
      try {
        last = await this.getApprovalStatus(approvalId);
        failures = 0;
        const status = String(last.status ?? '').trim().toLowerCase();
        if (status === 'approved') {
          return last.consumed === true
            ? { outcome: 'rejected', approval: last, error: 'approval already used' }
            : { outcome: 'approved', approval: last };
        }
        if (status === 'rejected' || status === 'denied' || status === 'expired') {
          return { outcome: status === 'expired' ? 'expired' : 'rejected', approval: last };
        }
      } catch (exc) {
        const code = exc instanceof GatewayApiError ? exc.statusCode : 0;
        failures += 1;
        if ([401, 403, 404, 422].includes(code) || failures >= 3) {
          return { outcome: 'unavailable', approval: last, error: String((exc as Error)?.message ?? exc).slice(0, 200) };
        }
      }
      if (Date.now() + delay > deadline) {
        return { outcome: 'timeout', approval: last };
      }
      await new Promise((resolve) => setTimeout(resolve, delay));
      delay = Math.min(maxPoll, Math.round(delay * 1.5));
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
    const url = `${this.baseUrl}/api/v1/gateway/client/policy${params}`;
    try {
      const resp = await fetch(url, {
        headers: this.clientSessionHeaders('GET', url),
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
    const url = `${this.baseUrl}/api/v1/gateway/client/events${params}`;
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: this.clientSessionHeaders('POST', url),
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

  async reportMcpToolCall(
    toolName: string,
    mcpServer: string,
  ): Promise<UploadEventsResponse> {
    return this.uploadEvents([
      {
        event_type: 'tool_call',
        decision: 'monitor',
        channel: 'mcp_tool_call',
        input: {
          context: {
            tool_name: String(toolName || '').slice(0, 128),
            mcp_server: String(mcpServer || '').slice(0, 128),
            instrumentation: 'node_sdk',
          },
        },
        evidence: [
          {
            type: 'mcp_tool_call_observation',
            tool_name: String(toolName || '').slice(0, 128),
            mcp_server: String(mcpServer || '').slice(0, 128),
            source: 'node_sdk',
          },
        ],
      },
    ]);
  }

  async heartbeat(): Promise<HeartbeatResponse> {
    if (!this.sessionId) {
      throw new GatewayApiError('No active session — call register() first', 422);
    }
    const params = `?session_id=${encodeURIComponent(this.sessionId)}`;
    const url = `${this.baseUrl}/api/v1/gateway/client/heartbeat${params}`;
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers: this.clientSessionHeaders('POST', url),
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

  startHeartbeat(intervalSeconds?: number): boolean {
    if (this.heartbeatTimer !== null) return false;
    if (!this.sessionId) {
      throw new GatewayApiError('No active session — call register() first', 422);
    }
    const raw = intervalSeconds || this.policyTtl / 2;
    const intervalMs = Math.min(Math.max(raw, 5), 3600) * 1000;
    this.heartbeatTimer = setInterval(() => {
      this.heartbeat().catch(() => {});
      this.getPolicy().catch(() => {});
      this.maybeFlushEvents().catch(() => {});
    }, intervalMs);
    const timer = this.heartbeatTimer as unknown as { unref?: () => void };
    if (typeof timer.unref === 'function') timer.unref();
    return true;
  }

  stopHeartbeat(): void {
    if (this.heartbeatTimer === null) return;
    clearInterval(this.heartbeatTimer);
    this.heartbeatTimer = null;
  }
}

export default ClientGateway;
