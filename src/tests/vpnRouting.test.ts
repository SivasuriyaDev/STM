import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeDohProvider,
  validateProxyUrlInput,
  parseDohJsonAnswers,
  resolveViaDoH,
} from '../security/dohResolver.ts';
import { validateUrlForScraping } from '../security/ssrfValidator.ts';
import {
  sanitizeStoredVpnConfig,
  getEffectiveRoutingParams,
  DEFAULT_VPN_CONFIG,
} from '../utils/vpnConfig.ts';

test('normalizeDohProvider only accepts supported providers and falls back to system', () => {
  assert.equal(normalizeDohProvider('cloudflare'), 'cloudflare');
  assert.equal(normalizeDohProvider('google'), 'google');
  assert.equal(normalizeDohProvider('quad9'), 'quad9');
  assert.equal(normalizeDohProvider('system'), 'system');
  assert.equal(normalizeDohProvider('invalid-provider'), 'system');
  assert.equal(normalizeDohProvider(null), 'system');
});

test('validateProxyUrlInput validates http/https URLs and rejects invalid schemes', () => {
  assert.deepEqual(validateProxyUrlInput(''), { valid: true, normalized: '' });
  assert.deepEqual(validateProxyUrlInput('   '), { valid: true, normalized: '' });

  const ok = validateProxyUrlInput('https://proxy.example.com:8443/path');
  assert.equal(ok.valid, true);
  assert.equal(ok.normalized, 'https://proxy.example.com:8443');

  const badProto = validateProxyUrlInput('socks5://127.0.0.1:1080');
  assert.equal(badProto.valid, false);
  assert.match(badProto.error || '', /http:\/\/ or https:\/\//i);

  const malformed = validateProxyUrlInput('not-a-proxy-url');
  assert.equal(malformed.valid, false);
});

test('parseDohJsonAnswers extracts unique IPv4 and IPv6 answers when Status === 0', () => {
  const ips = parseDohJsonAnswers({
    Status: 0,
    Answer: [
      { name: 'example.com', type: 5, data: 'alias.example.com' },
      { name: 'example.com', type: 1, data: '93.184.216.34' },
      { name: 'example.com', type: 1, data: '93.184.216.34' },
      { name: 'example.com', type: 28, data: '2606:2800:220:1:248:1893:25c8:1946' },
    ],
  });
  assert.deepEqual(ips, ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']);

  // NXDOMAIN / error status returns empty
  assert.deepEqual(parseDohJsonAnswers({ Status: 3, Answer: [{ type: 1, data: '93.184.216.34' }] }), []);
});

test('resolveViaDoH queries provider endpoint and parses IPs via mock transport', async () => {
  let requestedUrl = '';
  const result = await resolveViaDoH(
    'video.example.com',
    'cloudflare',
    async (url, headers) => {
      requestedUrl = url;
      assert.equal(headers.Accept, 'application/dns-json');
      return {
        status: 200,
        body: JSON.stringify({
          Status: 0,
          Answer: [{ type: 1, data: '104.21.10.20' }],
        }),
      };
    }
  );

  assert.equal(requestedUrl, 'https://cloudflare-dns.com/dns-query?name=video.example.com&type=A');
  assert.deepEqual(result.ips, ['104.21.10.20']);
  assert.equal(result.provider, 'cloudflare');
  assert.ok(result.latencyMs >= 1);
});

test('validateUrlForScraping blocks private IPs even with literal hosts or DoH enabled', async () => {
  const blockedLocal = await validateUrlForScraping('http://127.0.0.1:8080/video', {
    dohProvider: 'cloudflare',
  });
  assert.equal(blockedLocal.isSafe, false);
  assert.equal(blockedLocal.errorCode, 'LOOPBACK_BLOCKED');

  const blockedMeta = await validateUrlForScraping('http://169.254.169.254/latest/meta-data/', {
    dohProvider: 'google',
  });
  assert.equal(blockedMeta.isSafe, false);
  assert.equal(blockedMeta.errorCode, 'METADATA_ENDPOINT_BLOCKED');
});

test('sanitizeStoredVpnConfig sanitizes corrupted storage and computes effective routing params', () => {
  const sanitized = sanitizeStoredVpnConfig({
    enabled: false,
    dohProvider: 'quad9',
    proxyUrl: 'http://myproxy.example.com:8080/foo',
    stealthUserAgent: 'CustomAgent/1.0\r\nInjected: bad',
  });
  assert.equal(sanitized.enabled, false);
  assert.equal(sanitized.dohProvider, 'quad9');
  assert.equal(sanitized.proxyUrl, 'http://myproxy.example.com:8080');
  assert.equal(sanitized.stealthUserAgent, 'CustomAgent/1.0Injected: bad');

  // When disabled, effective routing resets to system DNS and no proxy
  assert.deepEqual(getEffectiveRoutingParams(sanitized), {
    dohProvider: 'system',
    proxyUrl: undefined,
    userAgent: DEFAULT_VPN_CONFIG.stealthUserAgent,
  });

  // When enabled, effective routing uses configured DoH, proxy, and user agent
  const enabledCfg = { ...sanitized, enabled: true };
  assert.deepEqual(getEffectiveRoutingParams(enabledCfg), {
    dohProvider: 'quad9',
    proxyUrl: 'http://myproxy.example.com:8080',
    userAgent: 'CustomAgent/1.0Injected: bad',
  });
});
