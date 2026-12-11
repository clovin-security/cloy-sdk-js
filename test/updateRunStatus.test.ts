/** Status write-back: updateRunStatus and updateFindingStatus PATCH the API-key routes of the pipeline router. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { CloyClient } from "@cloy-sdk-src/client";

const KEY = "cloy_live_testkey000000000000000000000000";

function reply(status: number, body: unknown): Response {
  const headers = new Headers({ "content-type": "application/json" });
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: "x",
    headers,
    text: async () => JSON.stringify(body),
    json: async () => body,
  } as unknown as Response;
}

describe("status write-back", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("updateRunStatus PATCHes /runs/{id}/remediation-status with the body and an idempotency key", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply(200, { success: true, data: { changed: true } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new CloyClient({ apiKey: KEY, baseUrl: "https://api.example.test" });
    await client.updateRunStatus("run-1", { status: "in_remediation", source: "pagerduty", metadata: { incidentSysId: "abc" } });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/api/v1/pipeline/runs/run-1/remediation-status");
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(init.body)).toEqual({ status: "in_remediation", source: "pagerduty", metadata: { incidentSysId: "abc" } });
    expect(init.headers["Idempotency-Key"]).toBeTruthy();
  });

  it("updateFindingStatus PATCHes /findings/{id}/status and encodes the id", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply(200, { success: true, data: { changed: false } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new CloyClient({ apiKey: KEY, baseUrl: "https://api.example.test" });
    await client.updateFindingStatus("f/1 x", { status: "acknowledged", source: "slack", runId: "run-1" });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("https://api.example.test/api/v1/pipeline/findings/f%2F1%20x/status");
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(init.body)).toEqual({ status: "acknowledged", source: "slack", runId: "run-1" });
  });

  it("a refused transition surfaces as an API error with status 409", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue(reply(409, { detail: { code: "INVALID_STATUS_TRANSITION" } })) as typeof fetch;
    const client = new CloyClient({ apiKey: KEY, baseUrl: "https://api.example.test" });
    await expect(client.updateFindingStatus("f1", { status: "acknowledged" })).rejects.toMatchObject({ statusCode: 409 });
  });
});
