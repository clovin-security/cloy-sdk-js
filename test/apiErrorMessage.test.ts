import { describe, expect, it } from "vitest";
import { describeApiError } from "@cloy-sdk-src/errors";

describe("describeApiError (lane I: CloyApiError printed '[object Object]')", () => {
  it("reads error.message from the API's {error:{code,message}} envelope", () => {
    expect(describeApiError({ success: false, error: { code: "INVALID_RUN_ID", message: "runId must be a valid UUID" } }, "Bad Request"))
      .toBe("INVALID_RUN_ID: runId must be a valid UUID");
  });
  it("reads detail strings and detail objects", () => {
    expect(describeApiError({ detail: "quota reached" }, "x")).toBe("quota reached");
    expect(describeApiError({ detail: { code: "PIPELINE_LIMIT_EXCEEDED", message: "limit" } }, "x")).toBe("PIPELINE_LIMIT_EXCEEDED: limit");
  });
  it("falls back to message, a plain error string, then the status text", () => {
    expect(describeApiError({ message: "m" }, "x")).toBe("m");
    expect(describeApiError({ error: "plain" }, "x")).toBe("plain");
    expect(describeApiError({}, "Not Found")).toBe("Not Found");
    expect(describeApiError(null, "Teapot")).toBe("Teapot");
  });
  it("never returns [object Object]", () => {
    expect(describeApiError({ error: { weird: true } }, "fallback")).not.toContain("[object Object]");
  });
});
