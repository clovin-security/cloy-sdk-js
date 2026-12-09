import { describe, expect, it } from "vitest";
import { buildProxyIdentityHeaders, withProxyIdentity } from "@cloy-sdk-src/proxyIdentity";

function recorder() {
  const calls: Headers[] = [];
  const fakeFetch = (async (_input: unknown, init?: RequestInit) => {
    calls.push(new Headers(init?.headers));
    return new Response("ok");
  }) as unknown as typeof fetch;
  return { calls, fakeFetch };
}

describe("withProxyIdentity", () => {
  it("injects identity headers including DPoP", async () => {
    const { calls, fakeFetch } = recorder();
    const wrapped = withProxyIdentity(fakeFetch, { workloadId: "wl-1", leaseId: "l-1", dpopProof: "p" });
    await wrapped("http://x.test/a");
    expect(calls[0].get("x-cloy-workload-id")).toBe("wl-1");
    expect(calls[0].get("x-cloy-lease-id")).toBe("l-1");
    expect(calls[0].get("dpop")).toBe("p");
  });
  it("lets the caller's own header win and resolves a function per call", async () => {
    const { calls, fakeFetch } = recorder();
    let n = 0;
    const wrapped = withProxyIdentity(fakeFetch, () => ({ workloadId: "wl-" + ++n }));
    await wrapped("http://x.test/a", { headers: { "x-cloy-scope": "custom" } });
    await wrapped("http://x.test/b");
    expect(calls[0].get("x-cloy-scope")).toBe("custom");
    expect(calls[1].get("x-cloy-workload-id")).toBe("wl-2");
  });
  it("adds nothing without a workload id", async () => {
    const { calls, fakeFetch } = recorder();
    await withProxyIdentity(fakeFetch, { workloadId: "" })("http://x.test/");
    expect(calls[0].get("x-cloy-workload-id")).toBeNull();
    expect(buildProxyIdentityHeaders({ workloadId: "w", dpopProof: "d" }).DPoP).toBe("d");
  });
});
