
export const PROXY_IDENTITY_SCOPE = "tool:call";

export const PROXY_IDENTITY_REQUEST_SCHEMA = {
  auth: {
    required: ["Cloy-Gateway-Key | Authorization: Bearer <gateway-key>"],
    notes: "Data-plane key; distinct from gateway client session token.",
  },
  identityHeaders: {
    "x-cloy-workload-id": "Trusted workload fingerprint (preferred) or agent id",
    "x-cloy-lease-id": "Credential lease handle (alias: x-cloy-credential-lease-id)",
    "x-cloy-attestation": "JSON attestation record from WorkloadAttestor.issue",
    "x-cloy-attestation-nonce": "Nonce bound to the attestation (optional if in record)",
    "x-cloy-scope": `Call scope; default ${PROXY_IDENTITY_SCOPE}`,
    "x-cloy-identity-context": "JSON blob combining the fields above",
  },
  correlationHeaders: {
    "x-cloy-agent-id": "Agent id for event correlation (does not alone enforce)",
    "x-cloy-run-id": "Run/session id",
    "x-cloy-trace-id": "Trace id (or W3C traceparent)",
  },
  bodyIdentity: {
    cloy_identity: {
      workload_id: "string",
      lease_id: "string",
      attestation: "object",
      nonce: "string",
      scope: "string",
      agent_id: "string",
      run_id: "string",
    },
    alias: "gateway_identity",
  },
  endpoints: [
    "POST /gateway/proxy/mcp",
    "POST /gateway/proxy/a2a",
    "POST /gateway/proxy/v1/{provider}/{path}",
  ],
} as const;

export interface ProxyIdentityInput {
  workloadId: string;
  leaseId?: string;
  attestation?: Record<string, unknown>;
  nonce?: string;
  scope?: string;
  agentId?: string;
  runId?: string;
  traceId?: string;
  dpopProof?: string;
}

export function buildProxyIdentityHeaders(input: ProxyIdentityInput): Record<string, string> {
  const headers: Record<string, string> = {
    "x-cloy-workload-id": String(input.workloadId || "").trim(),
  };
  if (input.leaseId) {
    headers["x-cloy-lease-id"] = String(input.leaseId).trim();
  }
  if (input.attestation && typeof input.attestation === "object") {
    headers["x-cloy-attestation"] = JSON.stringify(input.attestation);
  }
  if (input.nonce) {
    headers["x-cloy-attestation-nonce"] = String(input.nonce).trim();
  }
  headers["x-cloy-scope"] = String(input.scope || PROXY_IDENTITY_SCOPE).trim() || PROXY_IDENTITY_SCOPE;
  if (input.agentId) {
    headers["x-cloy-agent-id"] = String(input.agentId).trim();
  }
  if (input.runId) {
    headers["x-cloy-run-id"] = String(input.runId).trim();
  }
  if (input.traceId) {
    headers["x-cloy-trace-id"] = String(input.traceId).trim();
  }
  if (input.dpopProof) {
    headers.DPoP = String(input.dpopProof).trim();
  }
  return headers;
}

export function mergeProxyIdentityHeaders(
  base: Record<string, string>,
  identity?: ProxyIdentityInput | null,
): Record<string, string> {
  if (!identity || !String(identity.workloadId || "").trim()) {
    return { ...base };
  }
  return { ...buildProxyIdentityHeaders(identity), ...base };
}

/**
 * Wrap a fetch implementation so every call carries the proxy identity
 * headers. Headers already on the request win. Nothing is added when
 * `workloadId` is empty. `identity` may be a function so a lease or DPoP
 * proof can be refreshed per call.
 */
export function withProxyIdentity(
  baseFetch: typeof fetch,
  identity: ProxyIdentityInput | (() => ProxyIdentityInput),
): typeof fetch {
  return (input: RequestInfo | URL, init?: RequestInit) => {
    const resolved = typeof identity === "function" ? identity() : identity;
    const existing: Record<string, string> = {};
    new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined)).forEach(
      (value, key) => {
        existing[key] = value;
      },
    );
    const lowered = new Set(Object.keys(existing).map((k) => k.toLowerCase()));
    const merged = mergeProxyIdentityHeaders({}, resolved);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    for (const [key, value] of Object.entries(merged)) {
      if (!lowered.has(key.toLowerCase())) headers.set(key, value);
    }
    return baseFetch(input, { ...init, headers });
  };
}
