/** L19 (2026-12-10): testConnector posted no body; every connector test route requires one (live 422 'Field required: body'). */
import { afterEach, describe, expect, it, vi } from "vitest";
import { EnterpriseInfraClient } from "@cloy-sdk-src/enterpriseInfra";

function reply(body: unknown): Response {
  return {
    ok: true,
    status: 200,
    statusText: "OK",
    headers: new Headers({ "content-type": "application/json" }),
    text: async () => JSON.stringify(body),
    json: async () => body,
  } as unknown as Response;
}

describe("EnterpriseInfraClient.testConnector", () => {
  const original = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = original;
    vi.restoreAllMocks();
  });

  it("sends a credentials body", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply({ success: true, data: { success: true } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new EnterpriseInfraClient({ bearerToken: "jwt-token-value", baseUrl: "https://api.example.test" });
    await client.testConnector("ticketing" as never, "jira", { api_token: "x" });
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/ticketing/connectors/jira/test");
    expect(JSON.parse(init.body)).toEqual({ credentials: { api_token: "x" } });
  });

  it("still sends an object when no credentials are given", async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply({ success: true, data: { success: true } }));
    globalThis.fetch = fetchMock as typeof fetch;
    const client = new EnterpriseInfraClient({ bearerToken: "jwt-token-value", baseUrl: "https://api.example.test" });
    await client.testConnector("collaboration" as never, "slack");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ credentials: {} });
  });
});
