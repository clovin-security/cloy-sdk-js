/**
 * Single source of the SDK name and version, and the headers sent on every request.
 * Keep `SDK_VERSION` equal to package.json "version".
 */
export const SDK_NAME = "cloy-sdk-js";
export const SDK_VERSION = "2.0.2";

/** Identification headers added to every SDK request (User-Agent, X-Cloy-SDK-Name, X-Cloy-SDK-Version). */
export function sdkHeaders(): Record<string, string> {
  return {
    "User-Agent": `${SDK_NAME}/${SDK_VERSION}`,
    "X-Cloy-SDK-Name": SDK_NAME,
    "X-Cloy-SDK-Version": SDK_VERSION,
  };
}
