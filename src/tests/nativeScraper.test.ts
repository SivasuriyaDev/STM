import test from 'node:test';
import assert from 'node:assert/strict';
import type { HttpResponse } from '@capacitor/core';
import { safeParseJsonResponse } from '../utils/apiClient.ts';
import {
  validatePublicHttpUrlForDevice,
  nativeScrapeWebsite,
  nativeResolveMediaItem,
  NativeHttpClient,
} from '../services/nativeAndroidScraper.ts';

test('safeParseJsonResponse rejects HTML fallback pages without throwing Unexpected token', async () => {
  const htmlRes = new Response('<!doctype html><html><body>SPA Fallback</body></html>', {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
  await assert.rejects(
    () => safeParseJsonResponse(htmlRes),
    (err: Error) => !err.message.includes('Unexpected token') && err.message.includes('HTML')
  );

  const invalidRes = new Response('not-json-payload', {
    status: 502,
    headers: { 'Content-Type': 'application/json' },
  });
  await assert.rejects(
    () => safeParseJsonResponse(invalidRes),
    (err: Error) => err.message.includes('Invalid API response format')
  );

  const okRes = new Response(JSON.stringify({ success: true, count: 3 }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
  const parsed = await safeParseJsonResponse<{ success: boolean; count: number }>(okRes);
  assert.equal(parsed.success, true);
  assert.equal(parsed.count, 3);
});

test('validatePublicHttpUrlForDevice blocks SSRF local/private/metadata targets and allows public URLs', () => {
  const blocked = [
    'http://localhost:3000',
    'http://127.0.0.1/admin',
    'http://192.168.1.50/',
    'http://10.0.0.5/stream',
    'http://169.254.169.254/latest/meta-data',
    'http://[::1]/',
    'http://0x7f000001/',
    'https://user:pass@movies.example.com/',
    'file:///etc/passwd',
  ];

  for (const url of blocked) {
    const res = validatePublicHttpUrlForDevice(url);
    assert.equal(res.valid, false, `Expected blocked URL: ${url}`);
  }

  const ok = validatePublicHttpUrlForDevice('https://movies.example.com/browse');
  assert.equal(ok.valid, true);
  assert.equal(ok.url, 'https://movies.example.com/browse');
});

test('nativeScrapeWebsite discovers categories, MP4s, and catalogs via CapacitorHttp mock without buffering video binaries', async () => {
  let fetchedBinaryBody = false;

  const mockClient: NativeHttpClient = {
    async request(options): Promise<HttpResponse> {
      const target = options.url;
      if (options.method === 'HEAD') {
        if (target.endsWith('.mp4')) {
          return {
            status: 200,
            url: target,
            headers: {
              'Content-Type': 'video/mp4',
              'Content-Length': '52428800',
            },
            data: '',
          };
        }
        return {
          status: 200,
          url: target,
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
          data: '',
        };
      }

      if (target.endsWith('.mp4')) {
        fetchedBinaryBody = true;
      }

      if (target === 'https://cinema.example.com/' || target === 'https://cinema.example.com') {
        return {
          status: 200,
          url: 'https://cinema.example.com/',
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
          data: `
            <html>
              <head><title>Cinema Demo</title></head>
              <body>
                <nav><a href="/category/action">Action</a></nav>
                <section>
                  <h2>Trending Movies</h2>
                  <video poster="/posters/hero.jpg" src="/streams/hero_1080p.mp4" title="Hero Stream"></video>
                  <a href="/watch/night-chase" title="Night Chase">
                    <img src="/posters/night.jpg" alt="Night Chase" />
                    <span>Night Chase</span>
                  </a>
                </section>
              </body>
            </html>
          `,
        };
      }

      if (target === 'https://cinema.example.com/category/action') {
        return {
          status: 200,
          url: 'https://cinema.example.com/category/action',
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
          data: `
            <html>
              <body>
                <video src="https://cdn.example.com/action_clip.mp4" title="Action Clip"></video>
              </body>
            </html>
          `,
        };
      }

      return { status: 404, url: target, headers: {}, data: '' };
    },
  };

  const result = await nativeScrapeWebsite(
    {
      url: 'https://cinema.example.com/',
      deepCrawl: true,
      mp4Only: true,
      includeCatalog: true,
      maxPagesInBatch: 4,
    },
    undefined,
    mockClient
  );

  assert.equal(result.success, true);
  assert.equal(fetchedBinaryBody, false);
  assert.ok(result.siteCategories.some((c) => c.slug === 'action'));
  assert.ok(result.items.some((i) => i.streamUrl.includes('hero_1080p.mp4')));
  assert.ok(result.items.some((i) => i.streamUrl.includes('action_clip.mp4')));
});

test('nativeResolveMediaItem resolves detail page to verified MP4 download via HEAD probe', async () => {
  const mockClient: NativeHttpClient = {
    async request(options): Promise<HttpResponse> {
      if (options.method === 'HEAD') {
        if (options.url.includes('download')) {
          return {
            status: 200,
            url: 'https://cdn.example.com/files/movie_2160p.mp4',
            headers: {
              'Content-Type': 'video/mp4',
              'Content-Disposition': 'attachment; filename="movie_2160p.mp4"',
              'Content-Length': '104857600',
            },
            data: '',
          };
        }
        return {
          status: 200,
          url: options.url,
          headers: { 'Content-Type': 'text/html' },
          data: '',
        };
      }

      return {
        status: 200,
        url: options.url,
        headers: { 'Content-Type': 'text/html' },
        data: `
          <html>
            <head><title>Space Odyssey 4K</title></head>
            <body>
              <a href="https://cinema.example.com/download?id=99&ext=.mp4" download="movie_2160p.mp4">
                ⬇ Download 4K MP4
              </a>
            </body>
          </html>
        `,
      };
    },
  };

  const resolved = await nativeResolveMediaItem(
    { url: 'https://cinema.example.com/watch/space-odyssey', mp4Only: true },
    undefined,
    mockClient
  );

  assert.equal(resolved.success, true);
  assert.ok(resolved.bestItem);
  assert.equal(resolved.bestItem.format, 'mp4');
  assert.equal(resolved.bestItem.streamUrl, 'https://cdn.example.com/files/movie_2160p.mp4');
  assert.equal(resolved.bestItem.verificationStatus, 'verified');
});

test('nativeScrapeWebsite enriches missing thumbnail when duplicate video link appears on a subsequent page with poster', async () => {
  const mockClient: NativeHttpClient = {
    async request(options) {
      if (options.url.includes('page=2')) {
        return {
          status: 200,
          url: 'https://cinema.example.com/videos?page=2',
          headers: { 'Content-Type': 'text/html' },
          data: `
            <html>
              <body>
                <section>
                  <h2>Sci-Fi</h2>
                  <article class="video-card">
                    <a href="/watch/shared-film">
                      <img data-src="https://cdn.example.com/posters/shared-film.jpg" alt="Shared Film" />
                      <h3>Shared Film</h3>
                    </a>
                  </article>
                </section>
              </body>
            </html>
          `,
        };
      }
      return {
        status: 200,
        url: 'https://cinema.example.com/videos',
        headers: { 'Content-Type': 'text/html' },
        data: `
          <html>
            <body>
              <section>
                <h2>Latest</h2>
                <div class="plain-list">
                  <a href="/watch/shared-film">Shared Film</a>
                </div>
              </section>
              <div class="pagination"><a href="/videos?page=2">Next</a></div>
            </body>
          </html>
        `,
      };
    },
  };

  const result = await nativeScrapeWebsite(
    {
      url: 'https://cinema.example.com/videos',
      deepCrawl: true,
      includeCatalog: true,
      mp4Only: false,
      maxPagesInBatch: 3,
    },
    undefined,
    mockClient
  );

  assert.equal(result.success, true);
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].thumbnail, 'https://cdn.example.com/posters/shared-film.jpg');
  assert.equal(result.items[0].siteCategory, 'Sci-Fi');
});

test('nativeResolveMediaItem returns pageThumbnail and pageDescription even when page has no direct stream', async () => {
  const mockClient: NativeHttpClient = {
    async request(options) {
      return {
        status: 200,
        url: options.url,
        headers: { 'Content-Type': 'text/html' },
        data: `
          <html>
            <head>
              <title>Poster Only Page</title>
              <meta property="og:image" content="https://cdn.example.com/posters/only.jpg" />
              <meta property="og:description" content="Poster detail summary." />
            </head>
            <body><h1>Poster Only Page</h1></body>
          </html>
        `,
      };
    },
  };

  const resolved = await nativeResolveMediaItem(
    { url: 'https://cinema.example.com/watch/poster-only', mp4Only: true },
    undefined,
    mockClient
  );

  assert.equal(resolved.success, true);
  assert.equal(resolved.bestItem, null);
  assert.equal(resolved.pageThumbnail, 'https://cdn.example.com/posters/only.jpg');
  assert.equal(resolved.pageDescription, 'Poster detail summary.');
});

test('nativeResolveMediaItem traverses cross-domain redirect & embed hops to attach direct MP4', async () => {
  const mockClient: NativeHttpClient = {
    async request(options): Promise<HttpResponse> {
      if (options.method === 'HEAD') {
        if (options.url.includes('final_clip.mp4')) {
          return {
            status: 200,
            url: options.url,
            headers: { 'Content-Type': 'video/mp4', 'Content-Length': '41943040' },
            data: '',
          };
        }
        return {
          status: 200,
          url: options.url,
          headers: { 'Content-Type': 'text/html' },
          data: '',
        };
      }

      if (options.url === 'https://cinema.example.com/watch/redirected') {
        return {
          status: 200,
          url: options.url,
          headers: { 'Content-Type': 'text/html' },
          data: `
            <html>
              <body>
                <a href="https://popads.net/ad">Skip Pop</a>
                <a href="https://gate.mirror-host.org/continue?id=42">Continue to Video</a>
              </body>
            </html>
          `,
        };
      }

      if (options.url === 'https://gate.mirror-host.org/continue?id=42') {
        return {
          status: 200,
          url: options.url,
          headers: { 'Content-Type': 'text/html' },
          data: `
            <html>
              <head><meta http-equiv="refresh" content="2;url=https://edge.mirror-host.org/stream/final_clip.mp4" /></head>
              <body><p>Redirecting...</p></body>
            </html>
          `,
        };
      }

      return { status: 404, url: options.url, headers: {}, data: '' };
    },
  };

  const resolved = await nativeResolveMediaItem(
    { url: 'https://cinema.example.com/watch/redirected', mp4Only: true },
    undefined,
    mockClient
  );

  assert.equal(resolved.success, true);
  assert.ok(resolved.bestItem);
  assert.equal(resolved.bestItem.streamUrl, 'https://edge.mirror-host.org/stream/final_clip.mp4');
  assert.equal(resolved.bestItem.playMode, 'direct');
  assert.ok((resolved.hopsCount ?? 0) >= 2);
});


