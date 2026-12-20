import test from 'node:test';
import assert from 'node:assert/strict';
import {
  unwrapWrappedTargetUrl,
  isLikelyAdOrSpamUrl,
  extractRedirectAndPickerCandidates,
  resolvePlayableLinkWithHops,
  type LinkPickerPageResponse,
} from '../security/linkPicker.ts';

test('unwrapWrappedTargetUrl decodes query-param and base64 redirect wrappers while keeping clean targets', () => {
  const doubleEncoded =
    'https://go.site.org/out?url=https%253A%252F%252Fmirror.host.net%252Fdl%252Fmovie.mp4%253Fhd%253D1';
  assert.equal(
    unwrapWrappedTargetUrl(doubleEncoded, 'https://go.site.org/watch/1'),
    'https://mirror.host.net/dl/movie.mp4?hd=1'
  );

  const b64Target = btoa('https://cdn.mirror-host.org/files/video_1080p.mp4');
  const wrappedB64 = `https://shortener.example.org/click?token=${b64Target}`;
  assert.equal(
    unwrapWrappedTargetUrl(wrappedB64, 'https://shortener.example.org/'),
    'https://cdn.mirror-host.org/files/video_1080p.mp4'
  );

  // Reject unsafe javascript: / private URLs even inside wrappers
  assert.equal(unwrapWrappedTargetUrl('javascript:alert(1)', 'https://site.org/'), '');
});

test('isLikelyAdOrSpamUrl blocks ad trackers and casino spam while preserving legitimate Skip Ad / Get Link CTAs', () => {
  assert.equal(isLikelyAdOrSpamUrl('https://popads.net/pop.php?id=99', 'Play Video'), true);
  assert.equal(isLikelyAdOrSpamUrl('https://promo.example.org/offer', 'Claim Bonus Casino Slots'), true);
  assert.equal(isLikelyAdOrSpamUrl('https://cdn.example.org/style.css'), true);
  assert.equal(isLikelyAdOrSpamUrl('https://site.org/login'), true);

  assert.equal(isLikelyAdOrSpamUrl('https://gate.mirror.org/step2?id=44', 'Skip Ad & Continue'), false);
  assert.equal(isLikelyAdOrSpamUrl('https://files.hoster.net/get?token=abc', 'Get Link 1080p MP4'), false);
  assert.equal(isLikelyAdOrSpamUrl('https://hoster.net/dl/clip.mp4', 'Download MP4'), false);
});

test('extractRedirectAndPickerCandidates extracts meta-refresh, JS atob, GET form, buttons, and cross-domain mirrors', () => {
  const html = `
    <html>
      <head>
        <meta http-equiv="refresh" content="3;url=https://step1.mirror.org/wait?go=https%3A%2F%2Fstep2.mirror.org%2Fcheck" />
      </head>
      <body>
        <nav>
          <a href="/home">Home</a>
          <a href="/categories">Categories</a>
        </nav>
        <a href="https://doubleclick.net/ad?id=12">Watch HD Free</a>
        <a href="https://spam.example.org/promo">Install Extension to Watch</a>
        <form method="get" action="https://gate.hoster.org/continue">
          <input type="hidden" name="vid" value="7788" />
          <button type="submit">Proceed to Video</button>
        </form>
        <button data-download="https://cdn.hoster.org/get/clip_720p.mp4">Download 720p MP4</button>
        <iframe src="https://embed.hoster.net/e/clip77"></iframe>
        <script>
          var targetUrl = "https://js.mirror.net/redirect?token=xyz";
          var decoded = atob("${btoa('https://b64.hoster.net/mirror/77')}");
        </script>
      </body>
    </html>
  `;

  const candidates = extractRedirectAndPickerCandidates(html, 'https://movies.example.org/watch/77');
  const urls = candidates.map((c) => c.url);

  assert.ok(!urls.some((u) => u.includes('doubleclick.net')));
  assert.ok(!urls.some((u) => u.includes('spam.example.org')));
  assert.ok(!urls.some((u) => u.endsWith('/home')));
  assert.ok(urls.includes('https://step2.mirror.org/check'));
  assert.ok(urls.includes('https://gate.hoster.org/continue?vid=7788'));
  assert.ok(urls.includes('https://cdn.hoster.org/get/clip_720p.mp4'));
  assert.ok(urls.includes('https://embed.hoster.net/e/clip77'));
  assert.ok(urls.includes('https://js.mirror.net/redirect?token=xyz'));
  assert.ok(urls.includes('https://b64.hoster.net/mirror/77'));
});

test('resolvePlayableLinkWithHops traverses 4 ad/redirect/cross-domain hops and attaches the verified MP4 stream', async () => {
  const referersSeen: Array<{ url: string; ref?: string }> = [];

  const pages: Record<string, LinkPickerPageResponse> = {
    'https://movies.example.org/watch/action-film': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://movies.example.org/watch/action-film',
      body: `
        <html>
          <head>
            <meta property="og:image" content="https://cdn.movies.example.org/posters/action.jpg" />
            <meta property="og:description" content="Action movie past multi-hop redirects." />
          </head>
          <body>
            <a href="https://popads.net/ad-trap">Ad Trap</a>
            <a href="https://movies.example.org/download.php?id=55" download>Download Movie</a>
          </body>
        </html>
      `,
    },
    'https://movies.example.org/download.php?id=55': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://movies.example.org/download.php?id=55',
      body: `
        <html>
          <body>
            <p>Preparing link... please wait</p>
            <script>
              setTimeout(function() {
                window.location.replace(atob("${btoa('https://shortener.mirror.org/gate?step=2')}"));
              }, 3000);
            </script>
          </body>
        </html>
      `,
    },
    'https://shortener.mirror.org/gate?step=2': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://shortener.mirror.org/gate?step=2',
      body: `
        <html>
          <body>
            <a href="https://casino.spam.org/offer">Claim Bonus Now</a>
            <form method="get" action="https://files.cdn-hoster.net/prepare">
              <input type="hidden" name="file" value="action_1080p" />
              <button type="submit">Skip Ad &amp; Get Link</button>
            </form>
          </body>
        </html>
      `,
    },
    'https://files.cdn-hoster.net/prepare?file=action_1080p': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://files.cdn-hoster.net/prepare?file=action_1080p',
      body: `
        <html>
          <body>
            <a href="https://dl.cdn-hoster.net/media/action_1080p.mp4?token=ok" download="action_1080p.mp4">
              Direct Download 1080p MP4
            </a>
          </body>
        </html>
      `,
    },
  };

  const result = await resolvePlayableLinkWithHops({
    initialPage: pages['https://movies.example.org/watch/action-film'],
    mp4Only: true,
    maxHops: 4,
    maxFetches: 7,
    fetchPage: async (url, refererUrl) => {
      referersSeen.push({ url, ref: refererUrl });
      return (
        pages[url] || {
          statusCode: 404,
          headers: { 'content-type': 'text/html' },
          finalUrl: url,
          body: '',
        }
      );
    },
    probeHead: async (url) => {
      if (url.includes('action_1080p.mp4')) {
        return {
          finalUrl: url,
          statusCode: 200,
          isDownloadableFile: true,
          contentType: 'video/mp4',
          fileSizeBytes: 209_715_200,
        };
      }
      // Fake download.php returns HTML countdown page instead of binary video
      return {
        finalUrl: url,
        statusCode: 200,
        isDownloadableFile: false,
        contentType: 'text/html',
      };
    },
  });

  assert.ok(result.bestItem);
  assert.equal(result.bestItem.streamUrl, 'https://dl.cdn-hoster.net/media/action_1080p.mp4?token=ok');
  assert.equal(result.bestItem.playMode, 'direct');
  assert.equal(result.bestItem.verificationStatus, 'verified');
  assert.equal(result.pageThumbnail, 'https://cdn.movies.example.org/posters/action.jpg');
  assert.ok(referersSeen.some((r) => r.url.includes('shortener.mirror.org') && r.ref?.includes('movies.example.org')));
});

test('resolvePlayableLinkWithHops inspects cross-domain embed iframe and upgrades to nested HLS/MP4 stream', async () => {
  const initialPage: LinkPickerPageResponse = {
    statusCode: 200,
    headers: { 'content-type': 'text/html' },
    finalUrl: 'https://movies.example.org/watch/series-ep1',
    body: `
      <html>
        <body>
          <iframe src="https://player.cross-embed.net/embed/ep1"></iframe>
        </body>
      </html>
    `,
  };

  const result = await resolvePlayableLinkWithHops({
    initialPage,
    mp4Only: true,
    maxHops: 4,
    fetchPage: async (url) => {
      if (url === 'https://player.cross-embed.net/embed/ep1') {
        return {
          statusCode: 200,
          headers: { 'content-type': 'text/html' },
          finalUrl: url,
          body: `
            <html>
              <script>
                const sources = [{ file: "https://edge.cross-embed.net/hls/ep1/master.m3u8" }];
              </script>
            </html>
          `,
        };
      }
      return { statusCode: 404, headers: {}, finalUrl: url, body: '' };
    },
  });

  assert.ok(result.bestItem);
  assert.equal(result.bestItem.streamUrl, 'https://edge.cross-embed.net/hls/ep1/master.m3u8');
  assert.equal(result.bestItem.format, 'hls');
  assert.equal(result.bestItem.playMode, 'direct');
});

test('extractRedirectAndPickerCandidates skips WordPress search/newsletter forms and prioritizes JW/Plyr mirrors over walled Vimeo mirrors', () => {
  const html = `
    <html>
      <body>
        <form role="search" method="get" action="https://serialhub.example.org/">
          <input type="search" name="s" value="" />
          <button type="submit">Search</button>
        </form>
        <figure class="td-featured-thumb">
          <div class="td-source-label">Vimeo</div>
          <a href="https://redirect.example.org/?video=1256737836#vimeo" rel="noopener nofollow">
            <img src="https://i.vimeocdn.com/video/poster1.jpg" alt="Watch Episode" />
          </a>
          <a href="https://redirect.example.org/?video=1256737836#vimeo">
            <figcaption class="td-safe-note">Tap to watch – opens external video source</figcaption>
          </a>
        </figure>
        <figure class="td-featured-thumb">
          <div class="td-source-label">JW Player</div>
          <a href="https://redirect.example.org/?video=9a262b84aba974c5" rel="noopener nofollow">
            <img src="https://serialhub.example.org/thumbs/ep.jpg" alt="Watch Episode" />
          </a>
          <a href="https://redirect.example.org/?video=9a262b84aba974c5">
            <figcaption class="td-safe-note">Tap to watch – opens external video source</figcaption>
          </a>
        </figure>
      </body>
    </html>
  `;

  const candidates = extractRedirectAndPickerCandidates(html, 'https://serialhub.example.org/show/ep-104/');
  assert.equal(candidates.some((c) => c.url === 'https://serialhub.example.org/' && c.kind === 'form-action'), false);

  const jwIdx = candidates.findIndex((c) => c.url.includes('9a262b84aba974c5'));
  const vimeoIdx = candidates.findIndex((c) => c.url.includes('1256737836'));
  assert.ok(jwIdx >= 0 && vimeoIdx >= 0, 'both mirrors should be detected');
  assert.ok(jwIdx < vimeoIdx, 'JW Player direct mirror should outrank walled Vimeo mirror');
});

test('resolvePlayableLinkWithHops traverses Referer redirector + decoy blog, prunes sidebar noise, preserves initial poster, and extracts custom video-player HLS', async () => {
  const visitedUrls: string[] = [];
  const pages: Record<string, LinkPickerPageResponse> = {
    'https://serialhub.example.org/show/episode-19': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://serialhub.example.org/show/episode-19',
      body: `
        <html>
          <head>
            <meta property="og:title" content="Moondru Mudichu Episode 19" />
            <meta property="og:image" content="https://serialhub.example.org/posters/ep19.jpg" />
          </head>
          <body>
            <form role="search" method="get" action="https://serialhub.example.org/">
              <input type="search" name="s" value="" />
            </form>
            <figure class="td-featured-thumb">
              <div class="td-source-label">Plyr Player</div>
              <a href="https://gate.redirector.example/?video=uuid-5352">
                <img src="https://serialhub.example.org/posters/ep19.jpg" alt="Watch Episode" />
              </a>
              <a href="https://gate.redirector.example/?video=uuid-5352">
                <figcaption>Tap to watch – opens external video source</figcaption>
              </a>
            </figure>
          </body>
        </html>
      `,
    },
    'https://gate.redirector.example/?video=uuid-5352': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://decoyblog.example.com/future-of-work/?video_id=uuid-5352',
      body: `
        <html>
          <head><meta property="og:image" content="https://images.stock.example/unrelated-blog-photo.jpg" /></head>
          <body>
            <a href="https://decoyblog.example.com/eating-well/">Eating Well</a>
            <a href="https://decoyblog.example.com/medical-disclaimer/">Medical Disclaimer</a>
            <iframe src="https://player.mediadelivery.net/embed/74500/uuid-5352"></iframe>
          </body>
        </html>
      `,
    },
    'https://player.mediadelivery.net/embed/74500/uuid-5352': {
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      finalUrl: 'https://player.mediadelivery.net/embed/74500/uuid-5352',
      body: `
        <html>
          <head><meta property="og:image" content="https://vz-edge.b-cdn.net/uuid-5352/thumbnail.jpg" /></head>
          <body>
            <video-player content-src="https://vz-edge.b-cdn.net/uuid-5352/playlist.m3u8" cast-src="https://vz-edge.b-cdn.net/uuid-5352/playlist.m3u8"></video-player>
          </body>
        </html>
      `,
    },
  };

  const res = await resolvePlayableLinkWithHops({
    initialPage: pages['https://serialhub.example.org/show/episode-19'],
    mp4Only: true,
    maxHops: 4,
    maxFetches: 7,
    fetchPage: async (url) => {
      visitedUrls.push(url);
      return pages[url] || { statusCode: 404, headers: {}, finalUrl: url, body: '' };
    },
  });

  assert.ok(res.bestItem);
  assert.equal(res.bestItem.streamUrl, 'https://vz-edge.b-cdn.net/uuid-5352/playlist.m3u8');
  assert.equal(res.bestItem.format, 'hls');
  assert.equal(res.bestItem.playMode, 'direct');
  assert.equal(res.bestItem.thumbnail, 'https://serialhub.example.org/posters/ep19.jpg');
  assert.equal(res.bestItem.title, 'Moondru Mudichu Episode 19');
  assert.equal(visitedUrls.some((u) => u.includes('eating-well') || u.includes('medical-disclaimer')), false);
});

