import type { CloyAuthConfig } from "./types";
import { resolveAuthHeaders } from "./auth";
import { resolveCloyError } from "./errors";

const DEFAULT_BASE_URL = "https://api.clovinsec.com";
const DEFAULT_TIMEOUT = 30_000;
const BASE_PATH = "/api/v1/identity";

export interface IdentityLease {
  leaseId?: string;
  workloadId?: string;
  scope?: string;
  expiresAt?: string;
  dpopJkt?: string | null;
  revoked?: boolean;
}

export interface IdentityDelegationAllowlistEntry {
  caller?: string;
  targets?: string[];
  updated_at?: string;
}

/** Tenant-scoped operator API for agent identity and credential leases. */
export class IdentityAdminClient {
  private readonly auth: CloyAuthConfig;
  private readonly baseUrl: string;
  private readonly timeout: number;

  constructor(config: CloyAuthConfig) {
    if (!config.bearerToken && !config.apiKey) {
      throw new Error("IdentityAdminClient requires bearerToken or apiKey");
    }
    this.auth = config;
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.timeout = config.timeout ?? DEFAULT_TIMEOUT;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const url = new URL(`${this.baseUrl}${BASE_PATH}${path}`);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);
    try {
      const response = await fetch(url.toString(), {
        method,
        headers: {
          "Content-Type": "application/json",
          ...resolveAuthHeaders(this.auth),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      const payload = response.status === 204 ? undefined : await response.json().catch(() => undefined);
      if (!response.ok) {
        const detail =
          payload && typeof payload === "object" && "detail" in payload
            ? String((payload as { detail?: unknown }).detail ?? "")
            : `Identity ${method} ${path} failed`;
        throw resolveCloyError(detail || `Identity ${method} ${path} failed`, response.status, payload);
      }
      return payload as T;
    } finally {
      clearTimeout(timer);
    }
  }

  listAgents(): Promise<Record<string, unknown>> {
    return this.request("GET", "/zerotrust/lifecycle");
  }

  lifecycleSummary(): Promise<Record<string, unknown>> {
    return this.request("GET", "/zerotrust/lifecycle/summary");
  }

  suspendAgent(agentId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.request(
      "POST",
      `/zerotrust/lifecycle/${encodeURIComponent(agentId)}/suspend`,
      reason ? { reason } : {},
    );
  }

  reactivateAgent(agentId: string): Promise<Record<string, unknown>> {
    return this.request(
      "POST",
      `/zerotrust/lifecycle/${encodeURIComponent(agentId)}/reactivate`,
      {},
    );
  }

  deprovisionAgent(agentId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.request(
      "POST",
      `/zerotrust/lifecycle/${encodeURIComponent(agentId)}/deprovision`,
      reason ? { reason } : {},
    );
  }

  inspectLease(leaseId: string): Promise<{ tenant_id?: string; lease: IdentityLease }> {
    return this.request(
      "GET",
      `/zerotrust/leases/${encodeURIComponent(String(leaseId))}`,
    );
  }

  listLeases(workloadId?: string): Promise<{
    tenant_id?: string;
    leases: IdentityLease[];
    count?: number;
  }> {
    const params = workloadId
      ? `?workloadId=${encodeURIComponent(workloadId)}`
      : "";
    return this.request("GET", `/zerotrust/leases${params}`);
  }

  revokeLease(
    leaseId: string,
  ): Promise<{ tenant_id?: string; lease_id?: string; revoked?: boolean }> {
    return this.request(
      "POST",
      `/zerotrust/leases/${encodeURIComponent(String(leaseId))}/revoke`,
      {},
    );
  }

  renewLease(
    leaseId: string,
    ttlSeconds?: number,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/leases/renew", {
      leaseId,
      ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
    });
  }

  rotateLease(
    leaseId: string,
    ttlSeconds?: number,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/leases/rotate", {
      leaseId,
      ...(ttlSeconds === undefined ? {} : { ttlSeconds }),
    });
  }

  explainDelegation(
    agentId: string,
    scope?: string,
  ): Promise<Record<string, unknown>> {
    const params = scope ? `?scope=${encodeURIComponent(scope)}` : "";
    return this.request(
      "GET",
      `/zerotrust/delegation/${encodeURIComponent(agentId)}/explain${params}`,
    );
  }

  revokeDelegation(agentId: string): Promise<Record<string, unknown>> {
    return this.request(
      "POST",
      `/zerotrust/delegation/${encodeURIComponent(agentId)}/revoke`,
      {},
    );
  }

  listDelegationAllowlist(): Promise<{
    items?: IdentityDelegationAllowlistEntry[];
    count?: number;
  }> {
    return this.request("GET", "/delegation-allowlist");
  }

  setDelegationAllowlist(
    caller: string,
    targets: string[],
  ): Promise<IdentityDelegationAllowlistEntry> {
    return this.request("POST", "/delegation-allowlist", { caller, targets });
  }

  removeDelegationAllowlist(caller: string): Promise<Record<string, unknown>> {
    return this.request(
      "DELETE",
      `/delegation-allowlist/${encodeURIComponent(caller)}`,
    );
  }

  removeDelegationAllowlistTarget(
    caller: string,
    target: string,
  ): Promise<Record<string, unknown>> {
    return this.request(
      "DELETE",
      `/delegation-allowlist/${encodeURIComponent(caller)}/targets/${encodeURIComponent(target)}`,
    );
  }

  listEnforcementDecisions(
    before?: string,
    limit = 100,
  ): Promise<Record<string, unknown>> {
    const params = new URLSearchParams();
    if (before) params.set("before", before);
    params.set("limit", String(limit));
    return this.request(
      "GET",
      `/zerotrust/enforcement/decisions?${params.toString()}`,
    );
  }

  dryRunEnforcement(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/enforcement/dry-run", payload);
  }

  listSsfReceivers(): Promise<Record<string, unknown>> {
    return this.request("GET", "/zerotrust/ssf/receivers");
  }

  registerSsfReceiver(url: string, label?: string): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/ssf/receivers", {
      url,
      ...(label ? { label } : {}),
    });
  }

  removeSsfReceiver(receiverId: string): Promise<Record<string, unknown>> {
    return this.request(
      "DELETE",
      `/zerotrust/ssf/receivers/${encodeURIComponent(receiverId)}`,
    );
  }

  rotateSignerKey(): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/keys/rotate", {});
  }

  exportAuditReceipt(): Promise<Record<string, unknown>> {
    return this.request("GET", "/zerotrust/audit-chain/export");
  }

  getJwks(): Promise<Record<string, unknown>> {
    return this.request("GET", "/zerotrust/jwks");
  }

  getTrustMetrics(): Promise<Record<string, unknown>> {
    return this.request("GET", "/observability/identity-trust-metrics");
  }

  trustFingerprint(
    fingerprintHash: string,
    metadata?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/fingerprints/trust", {
      fingerprint_hash: fingerprintHash,
      ...(metadata ? { metadata } : {}),
    });
  }

  blockFingerprint(fingerprintHash: string): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/fingerprints/block", {
      fingerprint_hash: fingerprintHash,
    });
  }

  removeTrustedFingerprint(
    fingerprintHash: string,
  ): Promise<{ removed?: boolean }> {
    return this.request(
      "DELETE",
      `/zerotrust/fingerprints/trust/${encodeURIComponent(fingerprintHash)}`,
    );
  }

  unblockFingerprint(
    fingerprintHash: string,
  ): Promise<{ unblocked?: boolean }> {
    return this.request(
      "DELETE",
      `/zerotrust/fingerprints/block/${encodeURIComponent(fingerprintHash)}`,
    );
  }

  computeFingerprint(
    fingerprintData: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/fingerprints/compute", {
      fingerprint_data: fingerprintData,
    });
  }

  evaluateAccess(
    fingerprintHash: string,
    options?: {
      userAgent?: string;
      clientIp?: string;
      metadata?: Record<string, unknown>;
    },
  ): Promise<Record<string, unknown>> {
    return this.request("POST", "/zerotrust/evaluate-access", {
      fingerprint_hash: fingerprintHash,
      ...(options?.userAgent ? { user_agent: options.userAgent } : {}),
      ...(options?.clientIp ? { client_ip: options.clientIp } : {}),
      ...(options?.metadata ? { metadata: options.metadata } : {}),
    });
  }
}
