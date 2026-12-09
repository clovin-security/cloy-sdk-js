import { afterEach, describe, expect, it, vi } from "vitest";
import { RaspApiError, RaspSensorClient, buildDlpRaspEvent } from "@cloy-sdk-src/rasp";

type Call = { url: string; init: RequestInit };

function stubFetch(status: number, body: unknown) {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(JSON.stringify(body), { status });
    }),
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("RaspSensorClient transport (RASP-8, mocked fetch)", () => {
  it("requires a credential", () => {
    expect(() => new RaspSensorClient({} as never)).toThrow();
  });

  it("register strips tenant ids, targets /api/v1/rasp, adopts the agent token", async () => {
    const calls = stubFetch(200, { agent_token: " tok-1 " });
    const c = new RaspSensorClient({ bearerToken: "jwt", baseUrl: "https://x.test/" });
    await c.register({
      agent_id: "a1",
      application: "app",
      language: "nodejs",
      tenant_id: "evil",
      metadata: { tenant_id: "evil", tenantId: "evil", ok: 1 },
    });
    expect(calls[0].url).toBe("https://x.test/api/v1/rasp/agents/register");
    const sent = JSON.parse(String(calls[0].init.body));
    expect(sent.tenant_id).toBeUndefined();
    expect(sent.metadata).toEqual({ ok: 1 });
    expect(sent.mode).toBe("monitor");
    expect(c.getAgentToken()).toBe("tok-1");
    expect((calls[0].init.headers as Record<string, string>).Authorization).toBe("Bearer jwt");
  });

  it("uses the agent token for later calls and sends telemetry/policies correctly", async () => {
    const calls = stubFetch(200, { ok: true });
    const c = new RaspSensorClient({ bearerToken: "jwt", agentToken: "agent" });
    await c.ingestTelemetry({ agent_id: "a1", events: [] });
    await c.listPolicies();
    expect((calls[0].init.headers as Record<string, string>).Authorization).toBe("Bearer agent");
    expect(calls[1].url).toContain("/policies?enabled=true");
  });

  it("maps HTTP errors to RaspApiError with the status", async () => {
    stubFetch(403, { detail: "no" });
    const c = new RaspSensorClient({ bearerToken: "jwt" });
    await expect(c.evaluateToolCall({ tool_name: "t" })).rejects.toBeInstanceOf(RaspApiError);
  });

  it("DLP event drops raw values and tenant keys", () => {
    const ev = buildDlpRaspEvent({
      agentId: "a",
      decision: "block",
      findings: [{ type: "pan", value: "4111" }],
      metadata: { tenant_id: "x" },
    });
    expect(ev.blocked).toBe(true);
    expect(JSON.stringify(ev)).not.toContain("4111");
    expect(ev.metadata).not.toHaveProperty("tenant_id");
  });
});
