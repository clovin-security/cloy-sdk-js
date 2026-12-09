import { describe, it, expect } from "vitest";
import {
  resolveCloyError,
  PipelineLimitExceededError,
  SubscriptionRequiredError,
  InsufficientPermissionsError,
} from "@cloy-sdk-src/errors";

describe("typed API errors", () => {
  it("maps PIPELINE_LIMIT_EXCEEDED", () => {
    const err = resolveCloyError("Limit hit", 429, { detail: { code: "PIPELINE_LIMIT_EXCEEDED" } });
    expect(err).toBeInstanceOf(PipelineLimitExceededError);
  });

  it("maps SUBSCRIPTION_REQUIRED", () => {
    const err = resolveCloyError("Upgrade", 403, { detail: { code: "SUBSCRIPTION_REQUIRED" } });
    expect(err).toBeInstanceOf(SubscriptionRequiredError);
  });

  it("maps INSUFFICIENT_PERMISSIONS", () => {
    const err = resolveCloyError("Denied", 403, { detail: { code: "INSUFFICIENT_PERMISSIONS" } });
    expect(err).toBeInstanceOf(InsufficientPermissionsError);
  });
});
