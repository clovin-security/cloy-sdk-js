import { afterEach, describe, expect, it, vi } from "vitest";

import { IdentityAdminClient } from "@cloy-sdk-src/identity";

describe("IdentityAdminClient", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("inspects a lease using the encoded opaque handle", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          tenant_id: "tenant-from-token",
          lease: { leaseId: "lease/1", workloadId: "fp-1" },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({
      bearerToken: "test-token",
      baseUrl: "https://api.example.test",
    });

    const result = await client.inspectLease("lease/1");

    expect(result.lease.leaseId).toBe("lease/1");
    expect(fetchMock).toHaveBeenCalledWith(
      "https://api.example.test/api/v1/identity/zerotrust/leases/lease%2F1",
      expect.objectContaining({
        method: "GET",
        headers: expect.objectContaining({ Authorization: "Bearer test-token" }),
      }),
    );
  });

  it("revokes with POST and does not send a tenant override", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ tenant_id: "tenant-from-token", lease_id: "lease-1", revoked: true }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ apiKey: "test-key" });

    const result = await client.revokeLease("lease-1");

    expect(result.revoked).toBe(true);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/leases/lease-1/revoke",
    );
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(
      expect.objectContaining({ method: "POST", body: "{}" }),
    );
  });

  it("lists leases with an optional workload filter", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ tenant_id: "tenant-from-token", leases: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ bearerToken: "test-token" });

    await expect(client.listLeases("fp/1")).resolves.toEqual({
      tenant_id: "tenant-from-token",
      leases: [],
    });
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/leases?workloadId=fp%2F1",
    );
  });

  it("requires authentication", () => {
    expect(() => new IdentityAdminClient({})).toThrow("requires bearerToken or apiKey");
  });

  it("suspends and deprovisions agents through lifecycle routes", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ state: "suspended" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ bearerToken: "test-token" });

    await client.suspendAgent("agent/1", "compromised");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/lifecycle/agent%2F1/suspend",
    );
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(
      expect.objectContaining({ method: "POST", body: '{"reason":"compromised"}' }),
    );

    await client.reactivateAgent("agent/1");
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/lifecycle/agent%2F1/reactivate",
    );

    await client.deprovisionAgent("agent/1");
    expect(fetchMock.mock.calls[2]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/lifecycle/agent%2F1/deprovision",
    );
    expect(fetchMock.mock.calls[2]?.[1]).toEqual(
      expect.objectContaining({ method: "POST", body: "{}" }),
    );
  });

  it("trusts, blocks and removes fingerprints through fingerprint routes", async () => {
    const jsonResponse = (payload: unknown) =>
      new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ fingerprint_hash: "fp/1" }))
      .mockResolvedValueOnce(jsonResponse({ fingerprint_hash: "fp/1" }))
      .mockResolvedValueOnce(jsonResponse({ removed: true }))
      .mockResolvedValueOnce(jsonResponse({ unblocked: true }));
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ bearerToken: "test-token" });

    await client.trustFingerprint("fp/1", { source: "browser" });
    await client.blockFingerprint("fp/1");
    await expect(client.removeTrustedFingerprint("fp/1")).resolves.toEqual({
      removed: true,
    });
    await expect(client.unblockFingerprint("fp/1")).resolves.toEqual({
      unblocked: true,
    });

    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
      "https://api.clovinsec.com/api/v1/identity/zerotrust/fingerprints/trust",
      "https://api.clovinsec.com/api/v1/identity/zerotrust/fingerprints/block",
      "https://api.clovinsec.com/api/v1/identity/zerotrust/fingerprints/trust/fp%2F1",
      "https://api.clovinsec.com/api/v1/identity/zerotrust/fingerprints/block/fp%2F1",
    ]);
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(
      expect.objectContaining({
        method: "POST",
        body: '{"fingerprint_hash":"fp/1","metadata":{"source":"browser"}}',
      }),
    );
    expect(fetchMock.mock.calls[1]?.[1]).toEqual(
      expect.objectContaining({
        method: "POST",
        body: '{"fingerprint_hash":"fp/1"}',
      }),
    );
  });

  it("computes a fingerprint from client data", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ fingerprint_hash: "computed-hash", tenant_id: "tenant-1" }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ apiKey: "test-key" });

    const result = await client.computeFingerprint({ user_agent: "UA" });

    expect(result.fingerprint_hash).toBe("computed-hash");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/fingerprints/compute",
    );
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(
      expect.objectContaining({
        method: "POST",
        body: '{"fingerprint_data":{"user_agent":"UA"}}',
      }),
    );
  });

  it("evaluates access without a tenant override", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          allowed: true,
          action: "allow",
          decision: "trusted",
          reason: "trusted fingerprint",
          fingerprint_hash: "fp-1",
          requires_challenge: false,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ bearerToken: "test-token" });

    const result = await client.evaluateAccess("fp-1", {
      userAgent: "Mozilla/5.0",
      clientIp: "203.0.113.7",
      metadata: { category: "browser" },
    });

    expect(result.allowed).toBe(true);
    expect(result.action).toBe("allow");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "https://api.clovinsec.com/api/v1/identity/zerotrust/evaluate-access",
    );
    expect(fetchMock.mock.calls[0]?.[1]).toEqual(
      expect.objectContaining({
        method: "POST",
        body: '{"fingerprint_hash":"fp-1","user_agent":"Mozilla/5.0","client_ip":"203.0.113.7","metadata":{"category":"browser"}}',
      }),
    );
  });

  it("manages the delegation allowlist through the allowlist routes", async () => {
    const jsonResponse = (payload: unknown) =>
      new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({
          items: [{ caller: "caller-1", targets: ["target-a"], updated_at: "t" }],
          count: 1,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ caller: "caller/1", targets: ["target-a"], updated_at: "t" }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ caller: "caller/1", deleted: true, targets: [] }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ caller: "caller/1", deleted: false, targets: ["target-b"] }),
      );
    vi.stubGlobal("fetch", fetchMock);
    const client = new IdentityAdminClient({ bearerToken: "test-token" });

    await expect(client.listDelegationAllowlist()).resolves.toEqual({
      items: [{ caller: "caller-1", targets: ["target-a"], updated_at: "t" }],
      count: 1,
    });
    await client.setDelegationAllowlist("caller/1", ["target-a", "target-b"]);
    await client.removeDelegationAllowlist("caller/1");
    await expect(
      client.removeDelegationAllowlistTarget("caller/1", "target/b"),
    ).resolves.toEqual({ caller: "caller/1", deleted: false, targets: ["target-b"] });

    expect(fetchMock.mock.calls.map((call) => call[0])).toEqual([
      "https://api.clovinsec.com/api/v1/identity/delegation-allowlist",
      "https://api.clovinsec.com/api/v1/identity/delegation-allowlist",
      "https://api.clovinsec.com/api/v1/identity/delegation-allowlist/caller%2F1",
      "https://api.clovinsec.com/api/v1/identity/delegation-allowlist/caller%2F1/targets/target%2Fb",
    ]);
    expect(fetchMock.mock.calls[1]?.[1]).toEqual(
      expect.objectContaining({
        method: "POST",
        body: '{"caller":"caller/1","targets":["target-a","target-b"]}',
      }),
    );
  });
});
