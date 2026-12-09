import { describe, it, expect } from "vitest";
import {
  normalizeEntitlementModule,
  extractMissingModule,
  sanitizeEntitlementDetail,
  formatMissingModuleMessage,
  formatMonitorOnlyMessage,
  formatEntitlementHttpError,
  ENTITLEMENT_MODULES,
} from "@cloy-sdk-src/entitlements";
import { ClientGateway, GatewayApiError } from "@cloy-sdk-src/gateway/clientGateway";

describe("modular entitlements", () => {
  it("exposes the three sellable modules", () => {
    expect([...ENTITLEMENT_MODULES]).toEqual([
      "gateway",
      "genai_session_dlp",
      "rasp",
    ]);
  });

  it("maps asvm_rasp → rasp and flag keys to modules", () => {
    expect(normalizeEntitlementModule("asvm_rasp")).toBe("rasp");
    expect(normalizeEntitlementModule("gateway")).toBe("gateway");
    expect(normalizeEntitlementModule("genai_session_dlp")).toBe(
      "genai_session_dlp",
    );
    expect(
      normalizeEntitlementModule("Gateway feature not enabled for this tenant"),
    ).toBe("gateway");
  });

  it("extracts missing module from structured 403 detail", () => {
    expect(
      extractMissingModule({
        detail: {
          error: "feature_not_available",
          flag_key: "asvm_rasp",
          message: "Feature disabled",
        },
      }),
    ).toBe("rasp");
    expect(
      extractMissingModule({
        detail: {
          error: "feature_not_available",
          flag_key: "gateway",
        },
      }),
    ).toBe("gateway");
  });

  it("sanitizes secrets and tenant_id from detail strings", () => {
    const cleaned = sanitizeEntitlementDetail(
      "denied Bearer eyJhbGciOi.secret tenant_id=abc-123-uuid",
    );
    expect(cleaned).not.toMatch(/eyJhbGciOi/);
    expect(cleaned).toContain("tenant_id=[redacted]");
    expect(cleaned).toContain("[redacted]");
  });

  it("formats monitor-only for genai_session_dlp", () => {
    expect(formatMonitorOnlyMessage()).toContain("genai_session_dlp");
    expect(formatMonitorOnlyMessage()).toContain("monitor-only");
    expect(formatMissingModuleMessage("gateway", "Registration")).toContain(
      "Missing module: gateway",
    );
  });

  it("builds HTTP errors that name the missing module", () => {
    const { message, missingModule } = formatEntitlementHttpError(
      403,
      "Registration",
      { detail: "Gateway feature not enabled for this tenant" },
    );
    expect(missingModule).toBe("gateway");
    expect(message).toContain("Missing module: gateway");
  });
});

describe("ClientGateway entitlement surface", () => {
  it("defaults entitled=false (monitor-only) and enforcementLabel", () => {
    const gw = new ClientGateway({
      baseUrl: "https://api.example.test",
      token: "jwt",
    });
    expect(gw.isEntitled()).toBe(false);
    expect(gw.enforcementLabel()).toBe("monitor");
  });

  it("GatewayApiError carries missingModule", () => {
    const err = new GatewayApiError("Missing module: rasp", 403, "rasp");
    expect(err.missingModule).toBe("rasp");
    expect(err.statusCode).toBe(403);
  });
});
