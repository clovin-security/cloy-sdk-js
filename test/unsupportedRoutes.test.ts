import { describe, expect, it, vi } from "vitest";
import { CloyClient } from "@cloy-sdk-src/client";
import { CloyNotSupportedError } from "@cloy-sdk-src/errors";

describe("routes with no API-key endpoint (lane I)", () => {
  const make = () => new CloyClient({ apiKey: "cloy_live_" + "a".repeat(40), baseUrl: "http://127.0.0.1:1" });

  it("retryRun fails at once without a request", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    await expect(make().retryRun("00000000-0000-4000-8000-000000000000")).rejects.toBeInstanceOf(CloyNotSupportedError);
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it("exportFindings fails at once without a request", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    await expect(make().exportFindings("00000000-0000-4000-8000-000000000000")).rejects.toThrow(/not available with an API key/);
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });
});
