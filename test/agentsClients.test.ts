import { describe, it, expect, vi, afterEach } from "vitest";
import {
  AgentsClient,
  SkillsClient,
  PersonasClient,
  buildRunBody,
  normalizeRunInput,
} from "@cloy-sdk-src/agents";
import { validateTarget } from "@cloy-sdk-src/targetValidation";
import { CloyClient } from "@cloy-sdk-src/client";

function mockFetch(body: unknown, status = 200) {
  const fn = vi.fn().mockResolvedValue({
    ok: status < 400,
    status,
    statusText: "x",
    headers: { get: () => null },
    text: async () => JSON.stringify(body),
  });
  globalThis.fetch = fn as unknown as typeof fetch;
  return fn;
}

describe("agents clients (Python parity)", () => {
  const originalFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("requires credentials", () => {
    expect(() => new AgentsClient({} as never)).toThrow("apiKey or bearerToken is required");
    expect(() => new SkillsClient({} as never)).toThrow();
    expect(() => new PersonasClient({} as never)).toThrow();
  });

  it("normalizes run input like Python", () => {
    expect(normalizeRunInput("scan it")).toEqual({ task: "scan it" });
    expect(() => normalizeRunInput({ task: "  " })).toThrow("non-empty task");
    expect(buildRunBody({ task: "t", target: "a.com" }, { metadata: { k: 1 } })).toEqual({
      task: "t",
      target: "a.com",
      metadata: { k: 1 },
    });
  });

  it("run posts to /{agent}/runs and returns runId", async () => {
    const fetchMock = mockFetch({ data: { runId: "r1", agentId: "a1", status: "queued" } });
    const c = new AgentsClient({ apiKey: "cloy_live_x", baseUrl: "https://api.test" });
    expect(await c.run("pentester", "enumerate")).toBe("r1");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.test/api/v1/agents/pentester/runs");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({ task: "enumerate" });
  });

  it("run fails when runId is missing", async () => {
    mockFetch({ data: {} });
    const c = new AgentsClient({ apiKey: "cloy_live_x" });
    await expect(c.run("p", "t")).rejects.toThrow("runId");
  });

  it("runStatus and getRun parse the snapshot", async () => {
    mockFetch({ data: { runId: "r1", status: "completed", findingsCount: 3, metadata: { a: 1 } } });
    const c = new AgentsClient({ apiKey: "cloy_live_x" });
    const s = await c.getRun("r1");
    expect(s.status).toBe("completed");
    expect(s.findingsCount).toBe(3);
    expect(s.metadata).toEqual({ a: 1 });
  });

  it("list accepts agents array in data", async () => {
    mockFetch({ data: { agents: [{ id: "a" }] } });
    expect(await new AgentsClient({ apiKey: "k" }).list()).toEqual([{ id: "a" }]);
  });

  it("surfaces API errors", async () => {
    mockFetch({ detail: "nope" }, 403);
    await expect(new AgentsClient({ apiKey: "k" }).runStatus("r")).rejects.toThrow("nope");
  });

  it("skills client lists and gets", async () => {
    const fetchMock = mockFetch({
      data: { skills: [{ name: "waf_bypass", frontmatter: { "allowed-tools": ["curl"] } }] },
    });
    const c = new SkillsClient({ apiKey: "k", baseUrl: "https://api.test" });
    const rows = await c.listSkills("pentester");
    expect(rows[0].allowedTools).toEqual(["curl"]);
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.test/api/v1/agents/skills/pentester");
    mockFetch({ data: {} });
    await expect(c.getSkill("pentester", "x")).rejects.toThrow("Skill not found");
  });

  it("personas client lists and gets with personaId query", async () => {
    mockFetch({ data: { personas: [{ id: "pentester", name: "Pentester", requiresTarget: true }] } });
    const c = new PersonasClient({ apiKey: "k", baseUrl: "https://api.test" });
    expect((await c.list())[0].requiresTarget).toBe(true);
    const fetchMock = mockFetch({ data: { persona: { id: "pentester" } } });
    expect((await c.get("pentester")).id).toBe("pentester");
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.test/api/v1/agents/personas?personaId=pentester");
    mockFetch({ data: {} });
    await expect(c.get("zzz")).rejects.toThrow("Persona not found");
  });
});

describe("validateTarget (SDK-S3)", () => {
  it("matches the Python rules", () => {
    expect(validateTarget("https://example.com")).toBe(true);
    expect(validateTarget("example.com")).toBe(true);
    expect(validateTarget("http://169.254.169.254/x")).toBe(false);
    expect(validateTarget("http://10.0.0.1")).toBe(false);
    expect(validateTarget("a\nb")).toBe(false);
    expect(validateTarget("")).toBe(false);
  });

  it("startRun rejects unsafe targets before any request", async () => {
    const fetchMock = vi.fn();
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    const c = new CloyClient({ apiKey: "cloy_sk_live_test" });
    await expect(c.startRun({ persona: "pentester", target: "http://169.254.169.254/" })).rejects.toThrow(
      "unsafe target",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
