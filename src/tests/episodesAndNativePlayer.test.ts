import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseEpisodeMetadata,
  sortEpisodesNaturally,
  groupSeriesAndEpisodes,
  getSeriesPlaybackContext,
} from '../utils/episodeOrganizer.ts';
import {
  shouldUseNativeExoPlayer,
  buildNativePlayerOptions,
  buildAndroidExternalPlayerIntentUrl,
  isBrowserUnsupportedFormat,
  isBrowserUnsupportedMediaError,
} from '../utils/nativePlayer.ts';
import { categorizeMedia } from '../services/mediaCategorizer.ts';
import { extractCatalogContentItems } from '../security/htmlSanitizer.ts';
import { buildCategoryShelves, createSavedSource } from '../utils/sourceManager.ts';
import type { MediaItem, SiteCategory } from '../types/index.ts';

function makeVideo(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: overrides.id || 'v1',
    title: overrides.title || 'Sample Video',
    description: overrides.description || 'Desc',
    sourceUrl: overrides.sourceUrl || 'https://example.org/',
    streamUrl: overrides.streamUrl || 'https://cdn.example.org/video.mp4',
    mediaType: 'video',
    format: overrides.format || 'mp4',
    duration: overrides.duration ?? 1800,
    durationFormatted: overrides.durationFormatted || '30:00',
    thumbnail: overrides.thumbnail || 'https://cdn.example.org/thumb.jpg',
    category: overrides.category || 'TV & Web Series',
    tags: overrides.tags || [],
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

test('parseEpisodeMetadata parses SxxExx, Episode N, numeric grid links, and ignores pagination', () => {
  const s1e2 = parseEpisodeMetadata('Cosmic Odyssey S01E02 1080p', 'https://site.org/watch/cosmic-odyssey-s01e02');
  assert.equal(s1e2.isEpisode, true);
  assert.equal(s1e2.seasonNumber, 1);
  assert.equal(s1e2.episodeNumber, 2);
  assert.equal(s1e2.seriesTitle, 'Cosmic Odyssey');
  assert.equal(s1e2.episodeLabel, 'S1 · Ep 2');

  const ep10 = parseEpisodeMetadata('Midnight Harbor Episode 10', 'https://site.org/series/midnight-harbor/episode-10');
  assert.equal(ep10.isEpisode, true);
  assert.equal(ep10.episodeNumber, 10);
  assert.equal(ep10.seriesTitle, 'Midnight Harbor');
  assert.equal(ep10.episodeLabel, 'Episode 10');

  const numericGrid = parseEpisodeMetadata(
    '7',
    'https://site.org/anime/starlight-blade/episode-7',
    'Episodes Starlight Blade'
  );
  assert.equal(numericGrid.isEpisode, true);
  assert.equal(numericGrid.episodeNumber, 7);
  assert.equal(numericGrid.episodeLabel, 'Episode 7');

  const pagination = parseEpisodeMetadata('Page 2', 'https://site.org/movies/page/2/', 'pagination');
  assert.equal(pagination.isEpisode, false);

  const queryPagination = parseEpisodeMetadata('2', 'https://site.org/catalog?page=2', 'pagination');
  assert.equal(queryPagination.isEpisode, false);
});

test('sortEpisodesNaturally orders Episode 1..10 and Season 1 before Season 2 numerically', () => {
  const mixed = [
    makeVideo({ id: 'e10', title: 'Shadow Quest Episode 10' }),
    makeVideo({ id: 'e2', title: 'Shadow Quest Episode 2' }),
    makeVideo({ id: 's2e1', title: 'Shadow Quest S02E01' }),
    makeVideo({ id: 'e1', title: 'Shadow Quest Episode 1' }),
    makeVideo({ id: 's1e3', title: 'Shadow Quest S01E03' }),
  ];

  const sorted = sortEpisodesNaturally(mixed);
  assert.deepEqual(
    sorted.map((item) => item.id),
    ['e1', 'e2', 's1e3', 'e10', 's2e1']
  );
});

test('groupSeriesAndEpisodes and getSeriesPlaybackContext arrange multi-episode series cleanly', () => {
  const items: MediaItem[] = [
    makeVideo({ id: 'ep3', title: 'Harbor Nights Episode 3', streamUrl: 'https://cdn.site.org/hn-3.mp4' }),
    makeVideo({ id: 'movie1', title: 'Solo Action Feature', category: 'Movies & Features', streamUrl: 'https://cdn.site.org/solo.mp4' }),
    makeVideo({ id: 'ep1', title: 'Harbor Nights Episode 1', streamUrl: 'https://cdn.site.org/hn-1.mp4' }),
    makeVideo({ id: 'ep2', title: 'Harbor Nights Episode 2', streamUrl: 'https://cdn.site.org/hn-2.mp4' }),
  ];

  const { seriesGroups, standaloneItems } = groupSeriesAndEpisodes(items);
  assert.equal(seriesGroups.length, 1);
  assert.equal(seriesGroups[0].seriesTitle, 'Harbor Nights');
  assert.deepEqual(
    seriesGroups[0].episodes.map((ep) => ep.id),
    ['ep1', 'ep2', 'ep3']
  );
  assert.deepEqual(
    standaloneItems.map((m) => m.id),
    ['movie1']
  );

  const ep2 = seriesGroups[0].episodes[1];
  const ctx = getSeriesPlaybackContext(ep2, items);
  assert.equal(ctx.isSeries, true);
  assert.equal(ctx.currentIndex, 1);
  assert.equal(ctx.prevEpisode?.id, 'ep1');
  assert.equal(ctx.nextEpisode?.id, 'ep3');
});

test('shouldUseNativeExoPlayer enables native ExoPlayer on Android non-DRM video and respects web toggle & DRM', () => {
  const mkvVideo = makeVideo({ id: 'mkv1', format: 'mkv', streamUrl: 'https://cdn.site.org/movie.mkv' });
  const drmVideo = makeVideo({
    id: 'drm1',
    format: 'dash',
    streamUrl: 'https://cdn.site.org/manifest.mpd',
    drm: { system: 'widevine', licenseUrl: 'https://lic.site.org/wv' },
  });
  const catalogPending = makeVideo({ id: 'cat1', sourceKind: 'catalog', playLinkAttached: false });

  assert.equal(shouldUseNativeExoPlayer(mkvVideo, true, 'auto'), true);
  assert.equal(shouldUseNativeExoPlayer(mkvVideo, true, 'native'), true);
  assert.equal(shouldUseNativeExoPlayer(mkvVideo, true, 'web'), false);
  assert.equal(shouldUseNativeExoPlayer(mkvVideo, false, 'auto'), false);
  assert.equal(shouldUseNativeExoPlayer(drmVideo, true, 'auto'), false);
  assert.equal(shouldUseNativeExoPlayer(catalogPending, true, 'auto'), false);
});

test('buildNativePlayerOptions and buildAndroidExternalPlayerIntentUrl validate URLs and build safe options', () => {
  const ep = makeVideo({
    title: 'Harbor Nights Episode 2',
    seriesTitle: 'Harbor Nights',
    episodeLabel: 'Episode 2',
    sourceUrl: 'https://site.org/watch/harbor-nights',
    streamUrl: 'https://cdn.site.org/harbor-2.mkv',
    siteCategory: 'Drama Series',
    resolution: '1080p',
    format: 'mkv',
  });

  const opts = buildNativePlayerOptions(ep, ep.streamUrl, 'CustomAgent/1.0');
  assert.ok(opts);
  assert.equal(opts.chromecast, false);
  assert.equal(opts.pipEnabled, true);
  assert.equal(opts.headers?.Referer, 'https://site.org/');
  assert.equal(opts.headers?.['User-Agent'], 'CustomAgent/1.0');
  assert.match(opts.title, /Harbor Nights/);

  assert.equal(buildNativePlayerOptions(ep, 'javascript:alert(1)'), null);

  const intent = buildAndroidExternalPlayerIntentUrl('https://cdn.site.org/video.mkv?token=abc', 'My Video');
  assert.ok(intent.startsWith('intent://cdn.site.org/video.mkv?token=abc#Intent;scheme=https;'));
  assert.equal(buildAndroidExternalPlayerIntentUrl('javascript:alert(1)', 'Bad'), '');

  assert.equal(isBrowserUnsupportedFormat('https://cdn.site.org/movie.mkv', 'mp4'), true);
  assert.equal(isBrowserUnsupportedMediaError(4, null, 'https://cdn.site.org/v.mp4', 'mp4'), true);
  assert.equal(isBrowserUnsupportedMediaError(undefined, 'Video format or stream source is not supported by this browser'), true);
});

test('categorizeMedia accurately classifies TV series, Anime, Live Sports, and avoids episode trailer misclassifications', () => {
  const ep = categorizeMedia('Ocean Mystery Episode 4', 'Season 1 full episode', 90, 'https://site.org/ep-4');
  assert.equal(ep, 'TV & Web Series');

  const anime = categorizeMedia('Sky Blade Sub Dub', 'New seasonal anime release', 1400, 'https://site.org/anime/sky-blade');
  assert.equal(anime, 'Anime & Animation');

  const sports = categorizeMedia('Champions Cricket Live Stream', 'Match highlights', 3600, 'https://site.org/live/cricket');
  assert.equal(sports, 'Live & Sports');

  const trailer = categorizeMedia('Summer Film Official Teaser', 'Coming soon to theaters', 95, 'https://site.org/trailer');
  assert.equal(trailer, 'Trailers & Teasers');
});

test('extractCatalogContentItems captures episode list items including numeric links while skipping pagination', () => {
  const html = `
    <section class="episodes-box">
      <h2>Harbor Nights Episodes</h2>
      <div class="episode-list">
        <a href="/watch/harbor-nights-ep-10">Episode 10</a>
        <a href="/watch/harbor-nights-ep-1">1</a>
        <a href="/watch/harbor-nights-ep-2">Episode 2</a>
      </div>
      <div class="pagination">
        <a href="/watch/harbor-nights/page/2/">2</a>
        <a href="/catalog?page=3">Next</a>
      </div>
    </section>
  `;

  const items = extractCatalogContentItems(html, 'https://site.org/series/harbor-nights');
  assert.equal(items.length, 3);
  const byEp = items.map((i) => i.episodeNumber).sort((a, b) => (a ?? 0) - (b ?? 0));
  assert.deepEqual(byEp, [1, 2, 10]);
  assert.ok(items.every((i) => !/page\/2|\?page=3/i.test(i.streamUrl)));
});

test('buildCategoryShelves deduplicates plural category synonyms and sorts episode shelves naturally', () => {
  const src = { ...createSavedSource('https://series.org/', 'series.org', 'SeriesHub'), id: 's1' };
  const cats: SiteCategory[] = [
    { id: 'c1', name: 'Web Series', slug: 'web-series', url: 'https://series.org/web-series', itemCount: 3, source: 'url', sourceId: src.id, sourceName: src.name },
    { id: 'c2', name: 'Series', slug: 'series', url: 'https://series.org/series', itemCount: 1, source: 'nav', sourceId: src.id, sourceName: src.name },
  ];
  const items: MediaItem[] = [
    makeVideo({ id: 'e10', title: 'Alpha Episode 10', streamUrl: 'https://series.org/e10.mp4', siteCategory: 'Web Series', sourceId: src.id }),
    makeVideo({ id: 'e2', title: 'Alpha Episode 2', streamUrl: 'https://series.org/e2.mp4', siteCategory: 'Series', sourceId: src.id }),
    makeVideo({ id: 'e1', title: 'Alpha Episode 1', streamUrl: 'https://series.org/e1.mp4', siteCategory: 'Web Series', sourceId: src.id }),
  ];

  const shelves = buildCategoryShelves(cats, items, 'all');
  assert.equal(shelves.length, 1);
  assert.deepEqual(
    shelves[0].items.map((i) => i.id),
    ['e1', 'e2', 'e10']
  );
});
