import { describe, it, expect, vi, afterEach } from "vitest";
import { CloyClient } from "@cloy-sdk-src/client";
import { SDK_NAME, SDK_VERSION } from "@cloy-sdk-src/sdkInfo";

const KEY = "cloy_test_abcdefghijklmnop";

function res(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: "x",
    headers: new Headers(),
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

const original = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = original;
  vi.restoreAllMocks();
});

describe("onRequest header contribution", () => {
  it("merges headers returned by onRequest into the wire request; the hook still sees redacted headers", async () => {
    const f = vi.fn().mockResolvedValue(res(200, { success: true, data: { status: "ok", version: "x" } }));
    globalThis.fetch = f as typeof fetch;
    let seen: Record<string, string> | undefined;
    const c = new CloyClient({
      apiKey: KEY,
      onRequest: (_m, _p, h) => {
        seen = h;
        return { "X-Cloy-SDK-Name": "cloy-github-action", "X-Cloy-SDK-Version": "1.0.0", "X-CI-OIDC-Token": "tok" };
      },
    });
    await c.health();
    const wire = (f.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(wire["X-Cloy-SDK-Name"]).toBe("cloy-github-action");
    expect(wire["X-Cloy-SDK-Version"]).toBe("1.0.0");
    expect(wire["X-CI-OIDC-Token"]).toBe("tok");
    // observation stays redacted: the hook never sees the raw key
    expect(seen?.["X-Cloy-Api-Key"]).toBe("cloy_test_***");
    expect(seen?.["X-Cloy-SDK-Name"]).toBe(SDK_NAME);
  });

  it("keeps contributed headers across a 401 re-auth rebuild", async () => {
    const f = vi
      .fn()
      .mockResolvedValueOnce(res(401, { success: false, error: "expired" }))
      .mockResolvedValueOnce(res(200, { success: true, data: { status: "ok" } }));
    globalThis.fetch = f as typeof fetch;
    let calls = 0;
    const c = new CloyClient({
      apiKey: KEY,
      keyProvider: () => (calls++ === 0 ? KEY : "cloy_test_rotatedkey123456"),
      onRequest: () => ({ "X-Test-Extra": "yes" }),
    });
    await c.health();
    expect(f).toHaveBeenCalledTimes(2);
    const wire = (f.mock.calls[1][1] as RequestInit).headers as Record<string, string>;
    expect(wire["X-Test-Extra"]).toBe("yes");
    expect(wire["X-Cloy-Api-Key"]).toBe("cloy_test_rotatedkey123456");
  });

  it("applies contributed headers to the SSE events request too", async () => {
    const stream = new ReadableStream({ start(c) { c.close(); } });
    const f = vi.fn().mockResolvedValue(
      new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } }),
    );
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({
      apiKey: KEY,
      onRequest: (_m, p) => (p.endsWith("/events") ? { "X-Cloy-SDK-Name": "cloy-github-action" } : undefined),
    });
    await expect(c.waitRunViaEvents("run-1")).rejects.toThrow();
    const wire = (f.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(wire["X-Cloy-SDK-Name"]).toBe("cloy-github-action");
  });

  it("ignores void/invalid hook returns", async () => {
    const f = vi.fn().mockResolvedValue(res(200, { success: true, data: {} }));
    globalThis.fetch = f as typeof fetch;
    const c = new CloyClient({ apiKey: KEY, onRequest: () => undefined });
    await c.health();
    const wire = (f.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(wire["X-Cloy-SDK-Name"]).toBe(SDK_NAME);
    expect(wire["X-Cloy-SDK-Version"]).toBe(SDK_VERSION);
  });
});
