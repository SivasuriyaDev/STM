import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeSourceUrl } from '../utils/sourceManager.ts';
import {
  classifyCategoryShelf,
  extractCategoryFacets,
  filterCategoryShelves,
} from '../utils/categoryTaxonomy.ts';
import {
  classifyExtractedLink,
  extractMediaFromHtml,
  extractSiteCategories,
  inferCategoryFromUrl,
  normalizeCrawlUrl,
} from '../security/htmlSanitizer.ts';
import { CategoryShelf, MediaItem } from '../types/index.ts';

function makeItem(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: overrides.id || 'z1',
    title: overrides.title || 'Sample Video',
    description: overrides.description || '',
    sourceUrl: overrides.sourceUrl || 'https://www.zee5.com/',
    streamUrl: overrides.streamUrl || 'https://cdn.example.org/video.m3u8',
    mediaType: overrides.mediaType || 'video',
    format: overrides.format || 'hls',
    duration: overrides.duration ?? 1800,
    durationFormatted: overrides.durationFormatted || '30:00',
    thumbnail: overrides.thumbnail || '',
    category: overrides.category || 'Movies & Features',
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

function makeShelf(overrides: Partial<CategoryShelf>): CategoryShelf {
  return {
    key: overrides.key || 'zee::shelf',
    slug: overrides.slug || 'shelf',
    name: overrides.name || 'Shelf',
    url: overrides.url || 'https://www.zee5.com/',
    source: overrides.source || 'url',
    sourceId: overrides.sourceId || 'zee',
    sourceName: overrides.sourceName || 'Zee5',
    items: overrides.items || [],
    ...overrides,
  };
}

test('normalizeSourceUrl and normalizeCrawlUrl strip all ZEE5 ad and attribution tracking parameters', () => {
  const dirtyZee5Url =
    'https://www.zee5.com/?utm_adgroupid=127083300467&utm_adgroupid=127083300467&utm_adgroupname=social-trading&utm_campaignname=la-nm-de-de-search-autocopy&utm_language=de&utm_loc_physical_ms=9041673&utm_targetid=kwd-33121471%27%22&etm_action=about-prb&gclsrc=aw.ds&gad_source=1&gad_campaignid=22405199967&gbraid=0AAAAADEa-AqdXzFg4OibekMfF1zH2v6UA&gclid=Cj0KCQiA85jZBhCrARIsAE592k8qlyW2tbdN9vUC9th4bfBKefSZUR_3on38OpkP5GY5tXWTQdGTmLwaAob8EALw_wcB';

  const normalized = normalizeSourceUrl(dirtyZee5Url);
  assert.equal(normalized.valid, true);
  if (normalized.valid) {
    assert.equal(normalized.url, 'https://www.zee5.com/');
    assert.equal(normalized.hostname, 'zee5.com');
  }

  // Keep functional query params intact while stripping tracking params
  const withLang = normalizeCrawlUrl(
    'https://www.zee5.com/movies?lang=tamil&utm_campaignname=test&gad_source=1&gclid=abc&etm_action=view'
  );
  assert.equal(withLang, 'https://www.zee5.com/movies?lang=tamil');
});

test('ZEE5-style categories, FREE5, News, Live TV, Before TV, and detail URLs classify accurately', () => {
  const html = `
    <nav class="main-nav">
      <a href="/tv-shows">TV Shows</a>
      <a href="/web-series">Web Series</a>
      <a href="/movies">Movies</a>
      <a href="/free">Free</a>
      <a href="/free5">FREE5</a>
      <a href="/music">Music</a>
      <a href="/news">News</a>
      <a href="/live-tv">Live TV</a>
      <a href="/before-tv">Before TV</a>
      <a href="/global/channels">Channels</a>
      <a href="/languages/tamil">Tamil</a>
    </nav>
  `;
  const cats = extractSiteCategories(html, 'https://www.zee5.com/');
  const names = cats.map((c) => c.name);
  assert.ok(names.includes('Tamil'));

  // Detail & asset routes must classify as video-title, NEVER category-link ("Details")
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/movies/details/sample-movie/0-0-123456', {
      baseUrl: 'https://www.zee5.com/',
    }),
    'video-title'
  );
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/tv-shows/details/kumkum-bhagya/0-6-127/episode-1/0-1-999', {
      baseUrl: 'https://www.zee5.com/',
    }),
    'video-title'
  );
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/live-tv/zee-news/0-9-zeenews', {
      baseUrl: 'https://www.zee5.com/',
    }),
    'video-title'
  );
  assert.equal(
    inferCategoryFromUrl('https://www.zee5.com/movies/details/sample-movie/0-0-123456'),
    undefined
  );

  // Category hub routes classify as category-link
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/free5', { baseUrl: 'https://www.zee5.com/' }),
    'category-link'
  );
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/web-series', { baseUrl: 'https://www.zee5.com/' }),
    'category-link'
  );
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/before-tv', { baseUrl: 'https://www.zee5.com/' }),
    'category-link'
  );
  assert.equal(
    classifyExtractedLink('https://www.zee5.com/news', { baseUrl: 'https://www.zee5.com/' }),
    'category-link'
  );
});

test('categoryTaxonomy classifies ZEE5, FREE5, News, Before TV, and regional Zee channels accurately', () => {
  const free5 = classifyCategoryShelf(
    makeShelf({
      key: 'zee::free',
      name: 'FREE5',
      url: 'https://www.zee5.com/free5',
      items: [makeItem({ id: 'f1', title: 'Free Movie Night' })],
    })
  );
  assert.equal(free5.hub, 'free');

  const freeShows = classifyCategoryShelf(
    makeShelf({
      key: 'zee::free-shows',
      name: 'Free Shows',
      url: 'https://www.zee5.com/free',
      items: [makeItem({ id: 'f2', title: 'Daily Show Free' })],
    })
  );
  assert.equal(freeShows.hub, 'free');

  const zeeNews = classifyCategoryShelf(
    makeShelf({
      key: 'zee::news',
      name: 'Zee News Live TV',
      url: 'https://www.zee5.com/news',
      items: [makeItem({ id: 'n1', title: 'Evening Bulletin' })],
    })
  );
  assert.equal(zeeNews.hub, 'news');
  assert.equal(zeeNews.shelfKind, 'channel');

  const zeeTamil = classifyCategoryShelf(
    makeShelf({
      key: 'zee::tamil',
      name: 'Zee Tamil',
      url: 'https://www.zee5.com/channels/zee-tamil',
      items: [makeItem({ id: 't1', title: 'Karthigai Deepam Ep 10', episodeNumber: 10 })],
    })
  );
  assert.equal(zeeTamil.hub, 'shows');
  assert.equal(zeeTamil.language, 'Tamil');
  assert.equal(zeeTamil.shelfKind, 'channel');

  // Bare ZEE5 must NOT force a regional language
  const zeeOriginals = classifyCategoryShelf(
    makeShelf({
      key: 'zee::originals',
      name: 'ZEE5 Originals',
      url: 'https://www.zee5.com/originals',
      items: [makeItem({ id: 'o1', title: 'Mystery Web Series' })],
    })
  );
  assert.equal(zeeOriginals.hub, 'specials');
  assert.equal(zeeOriginals.shelfKind, 'hub');
  assert.equal(zeeOriginals.language, undefined);

  const beforeTv = classifyCategoryShelf(
    makeShelf({
      key: 'zee::before-tv',
      name: 'Before TV',
      url: 'https://www.zee5.com/before-tv',
      items: [makeItem({ id: 'b1', title: 'Tomorrow Episode', episodeNumber: 55 })],
    })
  );
  assert.equal(beforeTv.hub, 'shows');

  const facets = extractCategoryFacets([free5, zeeNews, zeeTamil, zeeOriginals, beforeTv]);
  assert.deepEqual(
    facets.hubs.map((h) => h.id),
    ['shows', 'free', 'specials', 'news']
  );
  assert.deepEqual(
    filterCategoryShelves([free5, zeeNews, zeeTamil], { hub: 'news' }).map((s) => s.key),
    ['zee::news']
  );
});

test('extractMediaFromHtml extracts streams, posters, episodes, rail categories, and catalog cards from Next.js __NEXT_DATA__ across multiple JSON scripts', () => {
  const nextData = {
    props: {
      pageProps: {
        buckets: [
          {
            title: 'Trending Tamil Shows',
            items: [
              {
                asset_title: 'Karthigai Deepam',
                show_name: 'Karthigai Deepam',
                episode_number: 42,
                season_number: 1,
                asset_subtype: 'episode',
                business_type: 'free',
                web_url: '/tv-shows/details/karthigai-deepam/0-6-900/ep-42/0-1-42',
                cover_image: { list: 'https://cdn.example.org/posters/kd-ep42.jpg' },
                audio_languages: ['Tamil'],
                genres: [{ value: 'Drama' }],
                duration: 1320,
                video_details: {
                  url: 'https://cdn.example.org/streams/kd-ep42/master.m3u8',
                  is_drm: false,
                },
              },
              {
                title: 'Ayali Season Finale',
                asset_subtype: 'web_series',
                web_url: '/web-series/details/ayali/0-6-777',
                list_image: 'https://cdn.example.org/posters/ayali.jpg',
                audio_languages: ['Tamil'],
                genres: ['Drama'],
                duration: 2400,
                is_drm: true,
                license_url: 'https://license.example.org/widevine',
              },
            ],
          },
        ],
      },
    },
  };

  const secondaryJson = {
    title: 'Weekend Trailer',
    hls_url: 'https://cdn.example.org/trailers/weekend.m3u8',
    poster_url: 'https://cdn.example.org/posters/weekend.jpg',
  };

  const html = `
    <!doctype html>
    <html>
      <head>
        <title>ZEE5 Demo</title>
        <meta property="og:image" content="https://cdn.example.org/site-generic-og.jpg" />
      </head>
      <body>
        <script id="__NEXT_DATA__" type="application/json">${JSON.stringify(nextData)}</script>
        <script type="application/json">${JSON.stringify(secondaryJson)}</script>
      </body>
    </html>
  `;

  const items = extractMediaFromHtml(html, 'https://www.zee5.com/', { includeCatalog: true });

  const streamedEp = items.find((i) => i.streamUrl.includes('kd-ep42/master.m3u8'));
  assert.ok(streamedEp, 'should extract nested video_details.url HLS stream');
  assert.equal(streamedEp.title, 'Karthigai Deepam');
  assert.equal(streamedEp.thumbnail, 'https://cdn.example.org/posters/kd-ep42.jpg');
  assert.equal(streamedEp.siteCategory, 'Trending Tamil Shows');
  assert.equal(streamedEp.episodeNumber, 42);
  assert.equal(streamedEp.seasonNumber, 1);
  assert.equal(streamedEp.seriesTitle, 'Karthigai Deepam');
  assert.equal(streamedEp.detailPageUrl, 'https://www.zee5.com/tv-shows/details/karthigai-deepam/0-6-900/ep-42/0-1-42');
  assert.ok(streamedEp.keywords?.includes('FREE'));
  assert.ok(streamedEp.keywords?.includes('Tamil'));
  assert.ok(streamedEp.keywords?.includes('Drama'));

  const catalogSeries = items.find((i) => i.title === 'Ayali Season Finale');
  assert.ok(catalogSeries, 'should extract SPA catalog entry when no inline stream URL exists');
  assert.equal(catalogSeries.sourceKind, 'catalog');
  assert.equal(catalogSeries.format, 'page');
  assert.equal(catalogSeries.streamUrl, 'https://www.zee5.com/web-series/details/ayali/0-6-777');
  assert.equal(catalogSeries.thumbnail, 'https://cdn.example.org/posters/ayali.jpg');
  assert.equal(catalogSeries.siteCategory, 'Trending Tamil Shows');

  const secondScriptItem = items.find((i) => i.streamUrl.includes('trailers/weekend.m3u8'));
  assert.ok(secondScriptItem, 'should continue extracting from subsequent application/json scripts');
  assert.equal(secondScriptItem.title, 'Weekend Trailer');
  assert.equal(secondScriptItem.thumbnail, 'https://cdn.example.org/posters/weekend.jpg');

  // Ensure catalog card without its own poster does NOT inherit generic site og:image
  const noThumbHtml = `
    <html>
      <head><meta property="og:image" content="https://cdn.example.org/site-generic-og.jpg" /></head>
      <body>
        <script id="__NEXT_DATA__" type="application/json">${JSON.stringify({
          title: 'Show Without Poster',
          asset_subtype: 'movie',
          web_url: '/movies/details/no-poster/0-0-555',
          duration: 5400,
        })}</script>
      </body>
    </html>
  `;
  const noThumbItems = extractMediaFromHtml(noThumbHtml, 'https://www.zee5.com/', { includeCatalog: true });
  assert.equal(noThumbItems.length, 1);
  assert.equal(noThumbItems[0].sourceKind, 'catalog');
  assert.equal(noThumbItems[0].thumbnail, '');
});
