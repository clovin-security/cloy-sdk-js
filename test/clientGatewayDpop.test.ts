import { createPublicKey, verify } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ClientGateway } from '@cloy-sdk-src/gateway/clientGateway';

function decodeBase64Url(value: string): Buffer {
  return Buffer.from(value, 'base64url');
}

describe('ClientGateway DPoP session binding', () => {
  it('registers a public key and sends token-bound proofs on session APIs', async () => {
    const sessionId = '00000000-0000-0000-0000-000000000099';
    const clientToken = 'one-time-client-token';
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const replies = [
      {
        session_id: sessionId,
        client_token: clientToken,
        policy_version: 'v1',
        policy_ttl_seconds: 300,
        registered_at: '2026-10-30T10:00:00+00:00',
        device_binding: 'dpop',
      },
      { policies: [], version: 'v1', ttl_seconds: 300 },
      { accepted: 1, emitted: 1 },
    ];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
      calls.push({ url: String(input), init });
      return {
        ok: true,
        status: 200,
        json: async () => replies.shift(),
      } as Response;
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const gateway = new ClientGateway({
        baseUrl: 'https://api.example.test',
        token: 'jwt-token',
      });
      await gateway.register('sdk_js', 'test');
      await gateway.getPolicy();
      await gateway.reportMcpToolCall('send_email', 'mail-server');

      const registrationBody = JSON.parse(String(calls[0].init.body));
      const publicJwk = registrationBody.device_public_jwk;
      expect(Object.keys(publicJwk).sort()).toEqual(['crv', 'kty', 'x', 'y']);
      expect(publicJwk.kty).toBe('EC');
      expect(publicJwk.crv).toBe('P-256');
      expect(calls[0].init.headers).toMatchObject({
        Authorization: 'Bearer jwt-token',
      });

      const headers = calls[1].init.headers as Record<string, string>;
      expect(headers['X-Client-Token']).toBe(clientToken);
      const proof = headers.DPoP;
      expect(proof.split('.')).toHaveLength(3);
      const [encodedHeader, encodedPayload, encodedSignature] = proof.split('.');
      const protectedHeader = JSON.parse(decodeBase64Url(encodedHeader).toString('utf8'));
      const claims = JSON.parse(decodeBase64Url(encodedPayload).toString('utf8'));
      expect(protectedHeader).toMatchObject({
        typ: 'dpop+jwt',
        alg: 'ES256',
        jwk: publicJwk,
      });
      expect(claims).toMatchObject({
        htm: 'GET',
        htu: 'https://api.example.test/api/v1/gateway/client/policy',
        workload_id: sessionId,
        ath: expect.any(String),
        lease: '',
      });

      const publicKey = createPublicKey({ key: publicJwk, format: 'jwk' });
      const signingInput = `${encodedHeader}.${encodedPayload}`;
      expect(
        verify(
          'sha256',
          Buffer.from(signingInput, 'ascii'),
          { key: publicKey, dsaEncoding: 'ieee-p1363' },
          decodeBase64Url(encodedSignature),
        ),
      ).toBe(true);

      const toolCallHeaders = calls[2].init.headers as Record<string, string>;
      const toolCallBody = JSON.parse(String(calls[2].init.body));
      expect(toolCallHeaders['X-Client-Token']).toBe(clientToken);
      expect(toolCallHeaders.DPoP).toMatch(/^[^.]+\.[^.]+\.[^.]+$/);
      expect(toolCallBody.events[0].event_type).toBe('tool_call');
      expect(toolCallBody.events[0].input.context).toMatchObject({
        tool_name: 'send_email',
        mcp_server: 'mail-server',
        instrumentation: 'node_sdk',
      });
      expect(toolCallBody.events[0]).not.toHaveProperty('arguments');
      expect(toolCallBody.events[0]).not.toHaveProperty('result');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
