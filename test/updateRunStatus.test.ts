/** DB-C-175: the backend has no run-status route, so updateRunStatus fails loudly instead of sending a PATCH. */
import { describe, expect, it, vi } from "vitest";
import { CloyClient } from "@cloy-sdk-src/client";
import { CloyNotSupportedError } from "@cloy-sdk-src/errors";

describe("CloyClient.updateRunStatus", () => {
  it("throws CloyNotSupportedError and never calls the network", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const client = new CloyClient({ apiKey: "cloy_live_testkey000000000000000000000000", baseUrl: "https://api.example.test" });
    await expect(client.updateRunStatus("run-1", { status: "in_remediation" })).rejects.toBeInstanceOf(CloyNotSupportedError);
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});
