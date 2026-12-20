import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isHlsStreamUrl,
  isMpegTsOrFlvStreamUrl,
  isLegacyContainerUrl,
  isUnplayablePageItem,
  isExternalEmbedItem,
  isAllowedMediaProxyContentType,
  inferSafeMediaContentType,
  sniffMediaStreamFormat,
  selectFallbackRecoveryStep,
  collectPlayableFallbackCandidates,
  rewriteHlsManifestForProxy,
} from '../utils/playbackRecovery.ts';
import { extractMediaFromHtml } from '../security/htmlSanitizer.ts';
import { nativeResolveMediaItem } from '../services/nativeAndroidScraper.ts';
import type { MediaItem } from '../types/index.ts';

function makeMedia(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: 'vid-1',
    title: 'Sample Video',
    description: 'Test description',
    sourceUrl: 'https://ott.example.org/watch/sample',
    streamUrl: 'https://cdn.example.org/sample.mp4',
    mediaType: 'video',
    format: 'mp4',
    duration: 120,
    durationFormatted: '2:00',
    thumbnail: 'https://cdn.example.org/thumb.jpg',
    category: 'Movies & Features',
    tags: ['VIDEO'],
    extractedAt: new Date().toISOString(),
    verifiedSafe: true,
    securityChecks: {
      ssrfClean: true,
      noXss: true,
      validProtocol: true,
      mimeVerified: true,
    },
    ...overrides,
  };
}

test('isHlsStreamUrl identifies HLS manifests regardless of query strings', () => {
  assert.equal(isHlsStreamUrl('https://cdn.example.org/stream/master.m3u8?token=abc', 'mp4'), true);
  assert.equal(isHlsStreamUrl('https://cdn.example.org/playlist', 'hls'), true);
  assert.equal(isHlsStreamUrl('https://cdn.example.org/movie.mp4', 'mp4'), false);
});

test('isMpegTsOrFlvStreamUrl and isLegacyContainerUrl detect broadcast and legacy formats accurately', () => {
  assert.equal(isMpegTsOrFlvStreamUrl('https://cdn.example.org/live/channel.flv?t=1', 'mp4'), true);
  assert.equal(isMpegTsOrFlvStreamUrl('https://cdn.example.org/live/channel.ts', 'mp4'), true);
  assert.equal(isMpegTsOrFlvStreamUrl('https://cdn.example.org/live/channel.m2ts', ''), true);
  assert.equal(isMpegTsOrFlvStreamUrl('https://cdn.example.org/live/master.m3u8?ext=.ts', 'hls'), false);
  assert.equal(isMpegTsOrFlvStreamUrl('https://cdn.example.org/movie.mp4', 'mp4'), false);

  assert.equal(isLegacyContainerUrl('https://cdn.example.org/movie.mkv', 'mkv'), true);
  assert.equal(isLegacyContainerUrl('https://cdn.example.org/clip.avi?dl=1', ''), true);
  assert.equal(isLegacyContainerUrl('https://cdn.example.org/clip.wmv', ''), true);
  assert.equal(isLegacyContainerUrl('https://cdn.example.org/clip.mp4', 'mp4'), false);
});

test('sniffMediaStreamFormat detects HLS, DASH, FLV, MPEG-TS, MP4, WebM, MKV, AVI, OGG, WMV, and disguised HTML', () => {
  const enc = (s: string) => Uint8Array.from(Buffer.from(s, 'latin1'));

  assert.deepEqual(sniffMediaStreamFormat(enc('#EXTM3U\n#EXT-X-VERSION:3\n')), {
    kind: 'hls',
    mimeType: 'application/vnd.apple.mpegurl',
  });
  assert.deepEqual(sniffMediaStreamFormat(enc('<?xml version="1.0"?><MPD type="static">')), {
    kind: 'dash',
    mimeType: 'application/dash+xml',
  });
  assert.deepEqual(sniffMediaStreamFormat(enc('<!DOCTYPE html><html><body>Expired</body></html>')), {
    kind: 'html',
    mimeType: 'text/html',
  });
  assert.deepEqual(sniffMediaStreamFormat(Uint8Array.from([0x46, 0x4c, 0x56, 0x01, 0x05])), {
    kind: 'flv',
    mimeType: 'video/x-flv',
  });
  assert.deepEqual(
    sniffMediaStreamFormat(Uint8Array.from([0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d])),
    { kind: 'mp4', mimeType: 'video/mp4' }
  );
  assert.deepEqual(
    sniffMediaStreamFormat(Uint8Array.from([0x1a, 0x45, 0xdf, 0xa3, 0x00, 0x00, ...enc('webm')])),
    { kind: 'webm', mimeType: 'video/webm' }
  );
  assert.deepEqual(
    sniffMediaStreamFormat(Uint8Array.from([0x1a, 0x45, 0xdf, 0xa3, 0x00, 0x00, ...enc('matroska')])),
    { kind: 'mkv', mimeType: 'video/x-matroska' }
  );
  assert.deepEqual(
    sniffMediaStreamFormat(Uint8Array.from([0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, 0x41, 0x56, 0x49, 0x20])),
    { kind: 'avi', mimeType: 'video/x-msvideo' }
  );
  assert.deepEqual(sniffMediaStreamFormat(enc('OggS\x00\x02')), {
    kind: 'ogg',
    mimeType: 'video/ogg',
  });

  // MPEG-TS 188-byte sync pattern
  const tsBuf = new Uint8Array(377);
  tsBuf[0] = 0x47;
  tsBuf[188] = 0x47;
  tsBuf[376] = 0x47;
  assert.deepEqual(sniffMediaStreamFormat(tsBuf), {
    kind: 'mpegts',
    mimeType: 'video/mp2t',
  });
});

test('inferSafeMediaContentType returns accurate MIME types for legacy and modern containers', () => {
  assert.equal(inferSafeMediaContentType('https://cdn.example.org/a.mkv'), 'video/x-matroska');
  assert.equal(inferSafeMediaContentType('https://cdn.example.org/a.flv'), 'video/x-flv');
  assert.equal(inferSafeMediaContentType('https://cdn.example.org/a.avi'), 'video/x-msvideo');
  assert.equal(inferSafeMediaContentType('https://cdn.example.org/a.wmv'), 'video/x-ms-wmv');
  assert.equal(inferSafeMediaContentType('https://cdn.example.org/a.3gp'), 'video/3gpp');
  assert.equal(inferSafeMediaContentType('https://cdn.example.org/a.m2ts', 'application/octet-stream'), 'video/mp2t');
});

test('selectFallbackRecoveryStep escalates proxy -> HLS -> MPEG-TS -> transcode -> mirror -> error cleanly', () => {
  const base = {
    activeEngine: 'html5' as const,
    useProxy: false,
    hasDrm: false,
    isHlsOrDash: false,
    canUseProxy: true,
    canUseTranscode: true,
    canUseHls: true,
    canUseMpegTs: true,
    triedEngines: new Set<'html5' | 'hls' | 'dash' | 'mpegts' | 'transcode'>(),
    candidateIdx: 0,
    totalCandidates: 2,
    errCode: 4,
  };

  assert.deepEqual(selectFallbackRecoveryStep(base), { kind: 'proxy' });
  assert.deepEqual(selectFallbackRecoveryStep({ ...base, useProxy: true }), {
    kind: 'engine',
    engine: 'hls',
    useProxy: true,
  });
  assert.deepEqual(
    selectFallbackRecoveryStep({
      ...base,
      useProxy: true,
      triedEngines: new Set(['html5', 'hls']),
    }),
    { kind: 'engine', engine: 'mpegts', useProxy: true }
  );
  assert.deepEqual(
    selectFallbackRecoveryStep({
      ...base,
      useProxy: true,
      triedEngines: new Set(['html5', 'hls', 'mpegts']),
    }),
    { kind: 'engine', engine: 'transcode', useProxy: false }
  );
  // DRM streams must never route through FFmpeg transcode
  assert.deepEqual(
    selectFallbackRecoveryStep({
      ...base,
      useProxy: true,
      hasDrm: true,
      triedEngines: new Set(['html5', 'hls', 'mpegts']),
    }),
    { kind: 'next-candidate' }
  );
  assert.deepEqual(
    selectFallbackRecoveryStep({
      ...base,
      useProxy: true,
      candidateIdx: 1,
      triedEngines: new Set(['html5', 'hls', 'mpegts', 'transcode']),
    }),
    { kind: 'error' }
  );
});

test('isUnplayablePageItem and isExternalEmbedItem prevent raw HTML or iframe pages from hitting <video src>', () => {
  assert.equal(isUnplayablePageItem(makeMedia({ format: 'page', sourceKind: 'catalog', playLinkAttached: false })), true);
  assert.equal(isUnplayablePageItem(makeMedia({ format: 'mp4', sourceKind: 'catalog', playLinkAttached: false })), true);
  assert.equal(isUnplayablePageItem(makeMedia({ format: 'mp4', sourceKind: 'catalog', playLinkAttached: true })), false);
  assert.equal(isExternalEmbedItem(makeMedia({ format: 'player', playMode: 'external' })), true);
  assert.equal(isExternalEmbedItem(makeMedia({ format: 'hls', playMode: 'direct' })), false);
});

test('isAllowedMediaProxyContentType rejects HTML/SVG/JS while normalizing video/HLS/octet-stream', () => {
  assert.equal(isAllowedMediaProxyContentType('text/html; charset=utf-8', 'https://cdn.example.org/x.mp4').allowed, false);
  assert.equal(isAllowedMediaProxyContentType('image/svg+xml', 'https://cdn.example.org/x.svg').allowed, false);
  assert.equal(isAllowedMediaProxyContentType('application/javascript', 'https://cdn.example.org/x.js').allowed, false);

  const octetMp4 = isAllowedMediaProxyContentType('application/octet-stream', 'https://cdn.example.org/movie.mp4?dl=1');
  assert.equal(octetMp4.allowed, true);
  assert.equal(octetMp4.normalizedType, 'video/mp4');

  const hlsPlain = isAllowedMediaProxyContentType('text/plain', 'https://cdn.example.org/hls/master.m3u8');
  assert.equal(hlsPlain.allowed, true);
  assert.equal(hlsPlain.normalizedType, 'application/vnd.apple.mpegurl');

  const tsSeg = isAllowedMediaProxyContentType('application/octet-stream', 'https://cdn.example.org/hls/seg01.ts');
  assert.equal(tsSeg.allowed, true);
  assert.equal(tsSeg.normalizedType, 'video/mp2t');

  const mkvStream = isAllowedMediaProxyContentType('application/octet-stream', 'https://cdn.example.org/video.mkv');
  assert.equal(mkvStream.allowed, true);
  assert.equal(mkvStream.normalizedType, 'video/x-matroska');
});

test('collectPlayableFallbackCandidates orders preferred quality, main stream, variants, and playlist mirrors safely', () => {
  const main = makeMedia({
    id: 'main-1',
    title: 'Ocean Explorer 1080p',
    streamUrl: 'https://cdn.example.org/ocean_1080p.mp4',
    qualityVariants: [
      makeMedia({ id: 'v720', streamUrl: 'https://cdn.example.org/ocean_720p.mp4', resolution: '720p', format: 'mp4' }),
      makeMedia({ id: 'vhls', streamUrl: 'https://cdn.example.org/ocean/master.m3u8', format: 'hls' }),
      makeMedia({ id: 'vext', streamUrl: 'https://youtube.com/embed/abc', playMode: 'external', format: 'player' }),
    ],
  });

  const mirror = makeMedia({
    id: 'mirror-1',
    title: 'Ocean Explorer 720p',
    streamUrl: 'https://mirror.example.org/ocean_720p.webm',
    format: 'webm',
  });

  const candidates = collectPlayableFallbackCandidates(main, 'https://cdn.example.org/ocean_720p.mp4', [main, mirror]);
  assert.deepEqual(
    candidates.map((c) => c.url),
    [
      'https://cdn.example.org/ocean_720p.mp4',
      'https://cdn.example.org/ocean_1080p.mp4',
      'https://cdn.example.org/ocean/master.m3u8',
      'https://mirror.example.org/ocean_720p.webm',
    ]
  );
});

test('rewriteHlsManifestForProxy rewrites relative, absolute, and tag URI= references safely', () => {
  const manifest = [
    '#EXTM3U',
    '#EXT-X-VERSION:3',
    '#EXT-X-MAP:URI="init.mp4"',
    '#EXT-X-KEY:METHOD=AES-128,URI="/keys/stream.key"',
    'chunk_001.ts?t=1',
    'https://edge2.cdn.example.org/chunk_002.ts',
    'javascript:alert(1)',
  ].join('\n');

  const rewritten = rewriteHlsManifestForProxy(
    manifest,
    'https://cdn.example.org/hls/720p/index.m3u8',
    'https://ott.example.org/',
    (targetUrl, ref) => `/api/media-proxy?url=${encodeURIComponent(targetUrl)}&ref=${encodeURIComponent(ref)}`
  );

  assert.ok(rewritten.includes('#EXT-X-MAP:URI="/api/media-proxy?url=https%3A%2F%2Fcdn.example.org%2Fhls%2F720p%2Finit.mp4'));
  assert.ok(rewritten.includes('#EXT-X-KEY:METHOD=AES-128,URI="/api/media-proxy?url=https%3A%2F%2Fcdn.example.org%2Fkeys%2Fstream.key'));
  assert.ok(rewritten.includes('/api/media-proxy?url=https%3A%2F%2Fcdn.example.org%2Fhls%2F720p%2Fchunk_001.ts%3Ft%3D1'));
  assert.ok(rewritten.includes('/api/media-proxy?url=https%3A%2F%2Fedge2.cdn.example.org%2Fchunk_002.ts'));
  assert.equal(rewritten.includes('/api/media-proxy?url=javascript'), false);
});

test('extractMediaFromHtml extracts Video.js data-setup, protocol-relative script streams, and &amp; decoded tokens', () => {
  const html = `
    <html>
      <body>
        <video data-setup='{"poster":"/img/poster.jpg","sources":[{"src":"https://cdn.example.org/play.mp4?token=1&amp;sig=ok","type":"video/mp4","label":"1080p"}]}'></video>
        <script>
          window.PLAYER_CFG = {
            file: "//edge.example.org/hls/master.m3u8?a=1&amp;b=2",
            alt: "/streams/backup.mp4"
          };
        </script>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://ott.example.org/watch/1', { mp4Only: true });
  const urls = items.map((i) => i.streamUrl);
  assert.ok(urls.includes('https://cdn.example.org/play.mp4?token=1&sig=ok'));
  assert.ok(urls.includes('https://edge.example.org/hls/master.m3u8?a=1&b=2'));
  assert.ok(urls.includes('https://ott.example.org/streams/backup.mp4'));
});

test('nativeResolveMediaItem falls back to HTML5 webm and 1-hop download/player links when watch page has no direct mp4', async () => {
  const responses: Record<string, { status: number; headers: Record<string, string>; data: string }> = {
    'https://ott.example.org/watch/hop-movie': {
      status: 200,
      headers: { 'content-type': 'text/html' },
      data: `<html><body><h1>Hop Movie</h1><a href="/player/hop-movie-stream" class="dl-btn">Play Mirror</a></body></html>`,
    },
    'https://ott.example.org/player/hop-movie-stream': {
      status: 200,
      headers: { 'content-type': 'text/html' },
      data: `<html><body><video controls><source src="https://cdn.example.org/hop-movie.webm" type="video/webm" /></video></body></html>`,
    },
  };

  const mockHttp = {
    async request(opts: { method?: string; url: string }) {
      if (opts.method === 'HEAD') {
        return { status: 200, headers: { 'content-type': 'text/html' }, data: '', url: opts.url };
      }
      const hit = responses[opts.url];
      return {
        status: hit?.status ?? 404,
        headers: hit?.headers ?? { 'content-type': 'text/html' },
        data: hit?.data ?? '',
        url: opts.url,
      };
    },
  };

  const resolved = await nativeResolveMediaItem(
    { url: 'https://ott.example.org/watch/hop-movie', mp4Only: true },
    undefined,
    mockHttp
  );

  assert.equal(resolved.success, true);
  assert.ok(resolved.bestItem);
  assert.equal(resolved.bestItem.streamUrl, 'https://cdn.example.org/hop-movie.webm');
  assert.equal(resolved.bestItem.format, 'webm');
});
