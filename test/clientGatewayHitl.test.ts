import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientGateway } from "@cloy-sdk-src/gateway/clientGateway";

function respond(status: number, body: unknown): Response {
  return { ok: status >= 200 && status < 300, status, json: async () => body } as Response;
}

function gateway(): ClientGateway {
  return new ClientGateway({ baseUrl: "https://api.example.test", token: "jwt" });
}

afterEach(() => vi.unstubAllGlobals());

describe("ClientGateway.waitForApproval (fails closed)", () => {
  it("allows a resend only for an unused approval", async () => {
    const seq = [{ status: "pending" }, { status: "approved", consumed: false }];
    vi.stubGlobal("fetch", vi.fn(async () => respond(200, seq.shift())));
    expect((await gateway().waitForApproval("a1", { pollMs: 50 })).outcome).toBe("approved");

    vi.stubGlobal("fetch", vi.fn(async () => respond(200, { status: "approved", consumed: true })));
    expect((await gateway().waitForApproval("a1", { pollMs: 50 })).outcome).toBe("rejected");
  });

  it("maps rejected, expired, unknown id, repeated failures and timeout to non-approval", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => respond(200, { status: "rejected" })));
    expect((await gateway().waitForApproval("a1", { pollMs: 50 })).outcome).toBe("rejected");
    vi.stubGlobal("fetch", vi.fn(async () => respond(200, { status: "expired" })));
    expect((await gateway().waitForApproval("a1", { pollMs: 50 })).outcome).toBe("expired");
    vi.stubGlobal("fetch", vi.fn(async () => respond(404, { detail: "nope" })));
    expect((await gateway().waitForApproval("a1", { pollMs: 50 })).outcome).toBe("unavailable");
    vi.stubGlobal("fetch", vi.fn(async () => respond(500, {})));
    expect((await gateway().waitForApproval("a1", { pollMs: 50, timeoutMs: 5000 })).outcome).toBe("unavailable");
    vi.stubGlobal("fetch", vi.fn(async () => respond(200, { status: "pending" })));
    expect((await gateway().waitForApproval("a1", { pollMs: 50, timeoutMs: 120 })).outcome).toBe("timeout");
  });
});
