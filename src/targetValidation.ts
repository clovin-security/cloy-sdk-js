/**
 * Pure target validation shared by the client and the Express middleware.
 * Kept free of Node-only imports so the browser build can use it.
 */
export function validateTarget(t: unknown): t is string {
  if (typeof t !== "string" || t.length === 0 || t.length > 2048) return false;
  if (/[\x00-\x1f\x7f]/.test(t)) return false;
  if (/^https?:\/\//i.test(t)) {
    try {
      const h = new URL(t).hostname.toLowerCase();
      if (/^(localhost|127\.|0\.0\.0\.0|::1$)/.test(h)) return false;
      if (/^10\./.test(h)) return false;
      if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return false;
      if (/^192\.168\./.test(h)) return false;
      if (/^169\.254\./.test(h)) return false;
      if (/^(metadata\.google\.internal|metadata\.internal|100\.100\.100\.200)$/.test(h)) return false;
    } catch (urlErr: unknown) {
      if (!(urlErr instanceof TypeError)) throw urlErr;
      return false;
    }
  }
  return true;
}
