/**
 * Backend deprecation / upgrade signals, surfaced as warnings (never thrown).
 * Headers read: `Deprecation`, `Sunset`, `X-Cloy-Min-SDK-Version`.
 */
import { SDK_VERSION } from "./sdkInfo";

export type SdkWarningKind = "deprecation" | "sunset" | "upgradeRequired";

export interface SdkWarning {
  kind: SdkWarningKind;
  message: string;
  /** Raw header value that triggered the warning. */
  value: string;
  /** Parsed date for deprecation / sunset, when the value is a date. */
  date?: Date;
  /** Minimum SDK version the server asks for (upgradeRequired). */
  minSdkVersion?: string;
  sdkVersion: string;
  path: string;
}

export type SdkWarningHandler = (warning: SdkWarning) => void;

interface HeaderReader {
  get(name: string): string | null;
}

/** Compares dotted numeric versions (ignores any pre-release/build suffix). Returns <0, 0, >0; NaN when unparseable. */
export function compareSemver(a: string, b: string): number {
  const parse = (v: string): number[] | null => {
    const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] : null;
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return NaN;
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i];
  return 0;
}

function parseDeprecationDate(value: string): Date | undefined {
  const v = value.trim();
  const at = /^@(\d{1,12})$/.exec(v); // RFC 9745 structured date: @<unix seconds>
  if (at) return new Date(Number(at[1]) * 1000);
  const t = Date.parse(v);
  return Number.isNaN(t) ? undefined : new Date(t);
}

/** Extracts zero or more warnings from response headers. Never throws. */
export function readVersionSignals(headers: HeaderReader | undefined | null, path: string): SdkWarning[] {
  const out: SdkWarning[] = [];
  if (!headers || typeof headers.get !== "function") return out;
  try {
    const deprecation = headers.get("Deprecation");
    if (deprecation && deprecation.trim() && deprecation.trim().toLowerCase() !== "false") {
      const date = parseDeprecationDate(deprecation);
      out.push({
        kind: "deprecation",
        value: deprecation,
        date,
        sdkVersion: SDK_VERSION,
        path,
        message: `The endpoint ${path} is deprecated${date ? ` (since ${date.toISOString()})` : ""}`,
      });
    }
    const sunset = headers.get("Sunset");
    if (sunset && sunset.trim()) {
      const date = parseDeprecationDate(sunset);
      out.push({
        kind: "sunset",
        value: sunset,
        date,
        sdkVersion: SDK_VERSION,
        path,
        message: `The endpoint ${path} will be removed${date ? ` on ${date.toISOString()}` : ""}`,
      });
    }
    const min = headers.get("X-Cloy-Min-SDK-Version");
    if (min && min.trim() && compareSemver(SDK_VERSION, min) < 0) {
      out.push({
        kind: "upgradeRequired",
        value: min,
        minSdkVersion: min.trim(),
        sdkVersion: SDK_VERSION,
        path,
        message: `@cloy/sdk ${SDK_VERSION} is older than the minimum supported version ${min.trim()}; upgrade with: curl -fsSL https://api.clovinsec.com/sdk/install.sh | bash`,
      });
    }
  } catch {
    /* version signals are advisory: never break a request */
  }
  return out;
}
