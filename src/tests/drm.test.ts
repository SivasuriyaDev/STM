import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildShakaDrmConfiguration,
  DRM_KEY_SYSTEMS,
  extractDrmHintsFromText,
  getDrmBadgeLabel,
  isDashStreamUrl,
  normalizeDrmKeyToken,
  parseClearKeyInput,
  sanitizeDrmConfig,
  sanitizeDrmHeaders,
  shouldUseShakaEngine,
} from '../utils/drmSupport.ts';
import { extractMediaFromHtml } from '../security/htmlSanitizer.ts';

test('isDashStreamUrl and shouldUseShakaEngine route DASH and DRM streams to Shaka cleanly', () => {
  assert.equal(isDashStreamUrl('https://cdn.example.com/live/manifest.mpd?token=abc'), true);
  assert.equal(isDashStreamUrl('https://cdn.example.com/stream', 'dash'), true);
  assert.equal(isDashStreamUrl('https://cdn.example.com/video.mp4', 'mp4'), false);

  assert.equal(shouldUseShakaEngine('https://cdn.example.com/video.mp4', 'mp4', undefined), false);
  assert.equal(shouldUseShakaEngine('https://cdn.example.com/manifest.mpd', 'dash', undefined), true);
  assert.equal(
    shouldUseShakaEngine('https://cdn.example.com/master.m3u8', 'hls', {
      system: 'widevine',
      licenseUrl: 'https://license.example.com/wv',
    }),
    true
  );
  assert.equal(
    shouldUseShakaEngine('https://cdn.example.com/video.mp4', 'mp4', {
      system: 'clearkey',
      clearKeys: {
        eb676abbcb345e96bbcf616630f1a3da: '100b6c20940f779a4589152b57d2dacb',
      },
    }),
    true
  );
});

test('normalizeDrmKeyToken and parseClearKeyInput support hex, dashed UUID, base64url, and JSON ClearKeys', () => {
  assert.equal(
    normalizeDrmKeyToken('eb676abb-cb34-5e96-bbcf-616630f1a3da'),
    'eb676abbcb345e96bbcf616630f1a3da'
  );
  assert.equal(
    normalizeDrmKeyToken('62dqu8s0Xpa7z2FmMPGj2g'),
    'eb676abbcb345e96bbcf616630f1a3da'
  );
  assert.equal(normalizeDrmKeyToken('short-invalid'), null);

  const fromPair = parseClearKeyInput(
    'eb676abbcb345e96bbcf616630f1a3da:100b6c20940f779a4589152b57d2dacb'
  );
  assert.deepEqual(fromPair, {
    eb676abbcb345e96bbcf616630f1a3da: '100b6c20940f779a4589152b57d2dacb',
  });

  const fromJson = parseClearKeyInput(
    '{"eb676abb-cb34-5e96-bbcf-616630f1a3da":"EAtsIJQPd5pFiRUrV9Layw"}'
  );
  assert.deepEqual(fromJson, {
    eb676abbcb345e96bbcf616630f1a3da: '100b6c20940f779a4589152b57d2dacb',
  });
});

test('sanitizeDrmConfig and sanitizeDrmHeaders block unsafe license URLs and forbidden HTTP headers', () => {
  const cleanHeaders = sanitizeDrmHeaders({
    Authorization: 'Bearer token123',
    Cookie: 'session=secret',
    Host: 'evil.example',
    'X-Injected': 'abc\r\nEvil: 1',
    'X-Custom-Drm': 'valid-value',
  });
  assert.deepEqual(cleanHeaders, {
    Authorization: 'Bearer token123',
    'X-Injected': 'abcEvil: 1',
    'X-Custom-Drm': 'valid-value',
  });

  const clean = sanitizeDrmConfig({
    system: 'widevine',
    licenseUrl: 'javascript:alert(1)',
    certificateUrl: 'https://drm.example.org/cert.bin',
    clearKeys: { invalid: 'bad' },
    useLicenseProxy: true,
  });
  assert.equal(clean?.licenseUrl, undefined);
  assert.equal(clean?.certificateUrl, 'https://drm.example.org/cert.bin');
  assert.equal(clean?.clearKeys, undefined);
  assert.equal(clean?.useLicenseProxy, true);
});

test('buildShakaDrmConfiguration maps Widevine, PlayReady, FairPlay, ClearKey, and license proxy cleanly', () => {
  const wv = buildShakaDrmConfiguration(
    {
      system: 'widevine',
      licenseUrl: 'https://lic.example.org/wv',
      certificateUrl: 'https://lic.example.org/cert',
    },
    (u) => `/api/drm-license-proxy?url=${encodeURIComponent(u)}`
  );
  assert.equal(wv.servers[DRM_KEY_SYSTEMS.widevine], '/api/drm-license-proxy?url=https%3A%2F%2Flic.example.org%2Fwv');
  assert.equal(wv.servers[DRM_KEY_SYSTEMS.playready], undefined);
  assert.equal(wv.advanced?.[DRM_KEY_SYSTEMS.widevine]?.serverCertificateUri, 'https://lic.example.org/cert');

  const autoCfg = buildShakaDrmConfiguration({
    system: 'auto',
    licenseUrl: 'https://lic.example.org/multi',
  });
  assert.equal(autoCfg.servers[DRM_KEY_SYSTEMS.widevine], 'https://lic.example.org/multi');
  assert.equal(autoCfg.servers[DRM_KEY_SYSTEMS.playready], 'https://lic.example.org/multi');

  const ckCfg = buildShakaDrmConfiguration({
    system: 'clearkey',
    clearKeys: { eb676abbcb345e96bbcf616630f1a3da: '100b6c20940f779a4589152b57d2dacb' },
  });
  assert.deepEqual(ckCfg.clearKeys, {
    eb676abbcb345e96bbcf616630f1a3da: '100b6c20940f779a4589152b57d2dacb',
  });
  assert.equal(getDrmBadgeLabel({ system: 'widevine', licenseUrl: 'https://lic.example.org/wv' }), 'Widevine DRM');
});

test('extractDrmHintsFromText and extractMediaFromHtml extract Widevine & ClearKey DRM configs safely', () => {
  const html = `
    <html>
      <head><title>Protected Stream</title></head>
      <body>
        <script>
          const playerConfig = {
            file: "https://cdn.example.org/protected/manifest.mpd",
            drm: {
              widevine: { url: "https:\\/\\/license.example.org\\/wv?token=ok" },
              playready: { url: "javascript:alert(1)" }
            }
          };
        </script>
      </body>
    </html>
  `;
  const hints = extractDrmHintsFromText(html, 'https://ott.example.org/watch/1');
  assert.equal(hints?.system, 'widevine');
  assert.equal(hints?.licenseUrl, 'https://license.example.org/wv?token=ok');

  const items = extractMediaFromHtml(html, 'https://ott.example.org/watch/1', { mp4Only: true });
  assert.equal(items.length, 1);
  assert.equal(items[0].format, 'dash');
  assert.equal(items[0].drm?.system, 'widevine');
  assert.equal(items[0].drm?.licenseUrl, 'https://license.example.org/wv?token=ok');
});
