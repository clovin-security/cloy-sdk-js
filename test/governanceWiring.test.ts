import { describe, it, expect } from "vitest";
import {
  PROXY_IDENTITY_SCOPE,
  PROXY_IDENTITY_REQUEST_SCHEMA,
  buildProxyIdentityHeaders,
  mergeProxyIdentityHeaders,
} from "@cloy-sdk-src/proxyIdentity";
import { buildDlpRaspEvent } from "@cloy-sdk-src/rasp";
import { enrichClientEvent } from "@cloy-sdk-src/gateway/clientGateway";

describe("proxy identity helpers", () => {
  it("defaults scope to tool:call", () => {
    expect(PROXY_IDENTITY_SCOPE).toBe("tool:call");
    const headers = buildProxyIdentityHeaders({
      workloadId: "wl-1",
      leaseId: "lease-1",
    });
    expect(headers["x-cloy-workload-id"]).toBe("wl-1");
    expect(headers["x-cloy-lease-id"]).toBe("lease-1");
    expect(headers["x-cloy-scope"]).toBe("tool:call");
  });

  it("serializes attestation JSON", () => {
    const headers = buildProxyIdentityHeaders({
      workloadId: "fp-1",
      attestation: { workloadId: "fp-1", nonce: "n1" },
      agentId: "agent-1",
    });
    expect(JSON.parse(headers["x-cloy-attestation"]).nonce).toBe("n1");
    expect(headers["x-cloy-agent-id"]).toBe("agent-1");
  });

  it("lets caller headers win over auto-injected identity", () => {
    const merged = mergeProxyIdentityHeaders(
      { "x-cloy-workload-id": "override", "Cloy-Gateway-Key": "gk" },
      { workloadId: "auto", leaseId: "lease-9" },
    );
    expect(merged["x-cloy-workload-id"]).toBe("override");
    expect(merged["x-cloy-lease-id"]).toBe("lease-9");
    expect(merged["Cloy-Gateway-Key"]).toBe("gk");
  });

  it("documents proxy endpoints in the request schema", () => {
    expect(PROXY_IDENTITY_REQUEST_SCHEMA.endpoints).toContain("POST /gateway/proxy/mcp");
  });
});

describe("DLP / client event schema", () => {
  it("builds data_exfiltration RaspEvent without secret values", () => {
    const event = buildDlpRaspEvent({
      agentId: "rasp-node-1",
      decision: "block",
      findings: [{ type: "secret", subtype: "aws_access_key", value: "AKIASECRET" }],
      channel: "prompt",
    });
    expect(event.attack_type).toBe("data_exfiltration");
    expect(event.blocked).toBe(true);
    expect(event.action).toBe("block");
    expect(event.metadata?.verdict).toBe("block");
    expect(event.metadata?.data_classes).toEqual(["aws_access_key"]);
    expect((event.metadata?.findings as Array<Record<string, unknown>>)[0]).not.toHaveProperty("value");
  });

  it("enriches client gateway events for RASP forward", () => {
    const enriched = enrichClientEvent({
      event_type: "input_check",
      decision: "warn",
      evidence: [{ type: "pii", subtype: "ssn", value: "123-45-6789" }],
    });
    expect(enriched.event_id).toBeTruthy();
    expect(enriched.verdict).toBe("warn");
    expect(enriched.action_taken).toBe("warn");
    expect(enriched.data_classes).toEqual(["ssn"]);
    expect(enriched.evidence?.[0]).not.toHaveProperty("value");
  });

  it("strips client tenant_id overrides from enriched events", () => {
    const enriched = enrichClientEvent({
      event_type: "input_check",
      decision: "block",
      tenant_id: "client-override",
      tenantId: "also-override",
      metadata: { tenant_id: "meta-evil", channel: "prompt" },
      evidence: [{ type: "secret", subtype: "api_key", value: "sk-secret" }],
    });
    expect(enriched.tenant_id).toBeUndefined();
    expect(enriched.tenantId).toBeUndefined();
    expect((enriched.metadata as Record<string, unknown>).tenant_id).toBeUndefined();
    expect((enriched.metadata as Record<string, unknown>).channel).toBe("prompt");
    expect(enriched.data_classes).toEqual(["api_key"]);
  });
});
