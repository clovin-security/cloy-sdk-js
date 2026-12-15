import { describe, it, expect, vi, afterEach } from "vitest";
import { ProxyClient, ProxyConfig } from "@cloy-sdk-src/proxy";

// R25-10 live findings (SDK-009):
// 1. The WS handshake sent ?token=<cloy_ext_*> but the backend accepts only a
//    one-time ?ticket=cloy_wst_* from POST /api/v1/integrations/extension/ws-ticket.
// 2. The WS origin guard rejects Origin-less handshakes unless they carry a
//    Bearer header (non-browser clients).
// 3. matchGlob's `*` -> `[^/]*` never matched real URLs, so the default
//    includePatterns=["*"] rejected every http(s) URL.

const originalFetch = globalThis.fetch;
const OriginalWebSocket = globalThis.WebSocket;
afterEach(() => {
  globalThis.fetch = originalFetch;
  globalThis.WebSocket = OriginalWebSocket;
  vi.restoreAllMocks();
});

function res(status: number, body: unknown) {
  const h = new Headers();
  return { ok: status >= 200 && status < 300, status, statusText: "x", headers: h, json: async () => body } as unknown as Response;
}

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  url: string;
  options: unknown;
  readyState = 0;
  listeners = new Map<string, Function[]>();
  constructor(url: string, options?: unknown) {
    this.url = url;
    this.options = options;
    FakeWebSocket.instances.push(this);
    setTimeout(() => {
      this.readyState = 1;
      this.emit("open", {});
    }, 0);
  }
  addEventListener(type: string, fn: Function) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  emit(type: string, evt: unknown) {
    for (const fn of this.listeners.get(type) ?? []) fn(evt);
  }
  send() {}
  close() { this.readyState = 3; }
}

describe("ProxyClient WS ticket + headers", () => {
  it("mints a ticket and connects with ?ticket= and a Bearer header", async () => {
    FakeWebSocket.instances = [];
    (globalThis as any).WebSocket = FakeWebSocket;
    const fetchMock = vi.fn().mockResolvedValue(res(200, { success: true, data: { ticket: "cloy_wst_abc" } }));
    globalThis.fetch = fetchMock as typeof fetch;

    const c = new ProxyClient({
      mode: "intercept",
      sessionToken: "cloy_ext_" + "a".repeat(40),
      wsEndpoint: "wss://api.example.com/ws/browser-extension",
      apiBaseUrl: "https://api.example.com",
    });
    await c.start();
    await new Promise((r) => setTimeout(r, 20));
    await c.stop();

    const [ticketUrl, ticketInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(ticketUrl).toBe("https://api.example.com/api/v1/integrations/extension/ws-ticket");
    expect((ticketInit.headers as Record<string, string>).Authorization).toMatch(/^Bearer cloy_ext_/);

    expect(FakeWebSocket.instances).toHaveLength(1);
    const ws = FakeWebSocket.instances[0];
    expect(ws.url).toContain("ticket=cloy_wst_abc");
    expect(ws.url).toContain("mode=intercept");
    expect(ws.url).toContain("client=sdk");
    expect(ws.url).not.toContain("token=cloy_ext");
    const opts = ws.options as { headers?: Record<string, string> };
    expect(opts?.headers?.Authorization).toMatch(/^Bearer cloy_ext_/);
  });
});

describe("ProxyClient URL glob", () => {
  it("default include pattern intercepts real URLs", () => {
    const c = new ProxyClient({ mode: "intercept", sessionToken: "cloy_ext_" + "a".repeat(40) });
    const rid = c.interceptRequest({ method: "GET", url: "https://example.com/", protocol: "https", requestHeaders: {} });
    expect(rid).toBeTruthy();
    expect(c.getStats().totalRequests).toBe(1);
  });
});
