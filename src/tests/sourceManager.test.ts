import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_SAVED_SOURCES,
  normalizeSourceUrl,
  deriveSourceLabel,
  canAddSource,
  createSavedSource,
  filterVideoOnlyItems,
  dedupeVideoItems,
  mergeStage3PlayLink,
  mergeStage3PageMetadata,
  planCatalogItemsToResolve,
  computeLibraryStats,
  planCategoryUrlsToAutoLoad,
  buildCategoryShelves,
  groupShelvesBySource,
} from '../utils/sourceManager.ts';
import { MediaItem, SiteCategory } from '../types/index.ts';

function makeVideo(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: overrides.id || 'v1',
    title: overrides.title || 'Sample Video',
    description: overrides.description || 'Desc',
    sourceUrl: overrides.sourceUrl || 'https://example.org/',
    streamUrl: overrides.streamUrl || 'https://cdn.example.org/video.mp4',
    mediaType: overrides.mediaType || 'video',
    format: overrides.format || 'mp4',
    duration: overrides.duration ?? 120,
    durationFormatted: overrides.durationFormatted || '2:00',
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

test('normalizeSourceUrl accepts public domains, blocks unsafe schemes and private hosts', () => {
  const ok = normalizeSourceUrl('peach.blender.org');
  assert.equal(ok.valid, true);
  if (ok.valid) {
    assert.equal(ok.url, 'https://peach.blender.org/');
    assert.equal(ok.hostname, 'peach.blender.org');
  }

  assert.equal(normalizeSourceUrl('javascript:alert(1)').valid, false);
  assert.equal(normalizeSourceUrl('http://localhost:3000').valid, false);
  assert.equal(normalizeSourceUrl('http://192.168.1.1/').valid, false);
  assert.equal(normalizeSourceUrl('https://user:pass@example.org/').valid, false);
  assert.equal(normalizeSourceUrl('').valid, false);
});

test('canAddSource enforces 3-website limit and blocks duplicate hosts', () => {
  assert.equal(MAX_SAVED_SOURCES, 3);
  const s1 = createSavedSource('https://site1.org/', 'site1.org');
  const s2 = createSavedSource('https://site2.org/', 'site2.org');
  const s3 = createSavedSource('https://site3.org/', 'site3.org');

  assert.equal(canAddSource([s1], 'https://www.site1.org/', 'site1.org').allowed, false);
  assert.equal(canAddSource([s1, s2], 'https://site3.org/', 'site3.org').allowed, true);
  assert.equal(canAddSource([s1, s2, s3], 'https://site4.org/', 'site4.org').allowed, false);
  assert.equal(deriveSourceLabel('peach.blender.org'), 'Peach');
  assert.equal(deriveSourceLabel('peach.blender.org', 'Blender Hub'), 'Blender Hub');
});

test('filterVideoOnlyItems and dedupeVideoItems keep only videos and prefer resolved direct streams over catalog cards', () => {
  const audio = makeVideo({ id: 'a1', mediaType: 'audio', streamUrl: 'https://cdn.example.org/song.mp3' });
  const catalog = makeVideo({
    id: 'c1',
    streamUrl: 'https://example.org/watch/film',
    sourceKind: 'catalog',
    thumbnail: 'https://cdn.example.org/poster.jpg',
    siteCategory: 'Action',
    sourceId: 'src-1',
  });
  const direct = makeVideo({
    id: 'd1',
    streamUrl: 'https://example.org/watch/film',
    sourceKind: 'stream',
    format: 'mp4',
  });

  const onlyVids = filterVideoOnlyItems([audio, catalog]);
  assert.equal(onlyVids.length, 1);
  assert.equal(onlyVids[0].id, 'c1');

  const merged = dedupeVideoItems([catalog, audio], [direct]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].sourceKind, 'stream');
  assert.equal(merged[0].thumbnail, 'https://cdn.example.org/poster.jpg');
  assert.equal(merged[0].siteCategory, 'Action');
  assert.equal(merged[0].sourceId, 'src-1');
});

test('planCategoryUrlsToAutoLoad skips already visited and section-only categories', () => {
  const cats: SiteCategory[] = [
    { id: '1', name: 'Production', slug: 'production', url: 'https://site.org/category/production/', itemCount: 5, source: 'url' },
    { id: '2', name: 'Events', slug: 'events', url: 'https://site.org/category/events/', itemCount: 0, source: 'url' },
    { id: '3', name: 'Trending', slug: 'trending', url: 'https://site.org/', itemCount: 2, source: 'section' },
    { id: '4', name: 'Gallery', slug: 'gallery', url: 'https://site.org/category/gallery/', itemCount: 0, source: 'nav' },
  ];
  const planned = planCategoryUrlsToAutoLoad(cats, ['https://www.site.org/category/production']);
  assert.deepEqual(
    planned.map((c) => c.name),
    ['Events', 'Gallery']
  );
});

test('buildCategoryShelves keeps same-named categories strictly separate per saved website and groupShelvesBySource organizes by site', () => {
  const s1 = { ...createSavedSource('https://a.org/', 'a.org', 'Site A'), id: 's1' };
  const s2 = { ...createSavedSource('https://b.org/', 'b.org', 'Site B'), id: 's2' };
  const cats: SiteCategory[] = [
    { id: 'c1', name: 'Production', slug: 'production', url: 'https://a.org/category/production/', itemCount: 1, source: 'url', sourceId: 's1', sourceName: 'Site A' },
    { id: 'c2', name: 'Production', slug: 'production', url: 'https://b.org/category/production/', itemCount: 1, source: 'url', sourceId: 's2', sourceName: 'Site B' },
  ];
  const items: MediaItem[] = [
    makeVideo({ id: '1', title: 'Alpha Reel', streamUrl: 'https://a.org/1.mp4', previewVideoUrl: 'https://a.org/1-preview.mp4', siteCategory: 'Production', sourceId: 's1', sourceName: 'Site A' }),
    makeVideo({ id: '2', title: 'Beta Clip', streamUrl: 'https://b.org/2.mp4', siteCategory: 'Production', sourceId: 's2', sourceName: 'Site B' }),
    makeVideo({ id: '3', title: 'Gamma Song', mediaType: 'audio', streamUrl: 'https://b.org/3.mp3', sourceId: 's2' }),
    makeVideo({ id: '4', title: 'Delta Doc', streamUrl: 'https://b.org/4.mp4', siteCategory: 'Documentaries', sourceId: 's2', sourceName: 'Site B' }),
  ];

  const allShelves = buildCategoryShelves(cats, items, 'all');
  assert.equal(allShelves.length, 3);
  const s1Prod = allShelves.find((s) => s.key === 's1::production');
  const s2Prod = allShelves.find((s) => s.key === 's2::production');
  assert.ok(s1Prod);
  assert.ok(s2Prod);
  assert.equal(s1Prod.items.length, 1);
  assert.equal(s1Prod.items[0].title, 'Alpha Reel');
  assert.equal(s2Prod.items.length, 1);
  assert.equal(s2Prod.items[0].title, 'Beta Clip');

  const groups = groupShelvesBySource([s1, s2], allShelves);
  assert.equal(groups.length, 2);
  assert.equal(groups[0].sourceName, 'Site A');
  assert.equal(groups[0].categoryCount, 1);
  assert.equal(groups[0].videoCount, 1);
  assert.equal(groups[1].sourceName, 'Site B');
  assert.equal(groups[1].categoryCount, 2);
  assert.equal(groups[1].videoCount, 2);

  const onlySite2 = buildCategoryShelves(cats, items, 's2');
  assert.equal(onlySite2.reduce((acc, s) => acc + s.items.length, 0), 2);
  assert.ok(onlySite2.every((s) => s.sourceId === 's2'));
});

test('dedupeVideoItems preserves previewVideoUrl when enriching an existing item', () => {
  const base = makeVideo({ id: 'v1', streamUrl: 'https://a.org/watch/1', sourceKind: 'catalog' });
  const enriched = makeVideo({
    id: 'v2',
    streamUrl: 'https://a.org/watch/1',
    sourceKind: 'catalog',
    previewVideoUrl: 'https://cdn.a.org/previews/1.mp4',
  });
  const merged = dedupeVideoItems([base], [enriched]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].previewVideoUrl, 'https://cdn.a.org/previews/1.mp4');
});

test('dedupeVideoItems and buildCategoryShelves preserve multiple exact playlist memberships and upgrade generic labels', () => {
  const s1 = { ...createSavedSource('https://ott.org/', 'ott.org', 'OTT Hub'), id: 's1' };
  const cats: SiteCategory[] = [
    { id: 'c1', name: 'Tamil Hits', slug: 'tamil-hits', url: 'https://ott.org/playlist/tamil-hits', itemCount: 1, source: 'url', sourceId: 's1', sourceName: 'OTT Hub' },
    { id: 'c2', name: 'Weekend Mix', slug: 'weekend-mix', url: 'https://ott.org/playlist/weekend-mix', itemCount: 1, source: 'url', sourceId: 's1', sourceName: 'OTT Hub' },
  ];
  const homepageItem = makeVideo({
    id: 'v1',
    title: 'Ocean Song',
    streamUrl: 'https://ott.org/watch/ocean',
    siteCategory: 'Latest',
    sourceId: 's1',
    sourceName: 'OTT Hub',
  });
  const playlist1Item = makeVideo({
    id: 'v2',
    title: 'Ocean Song',
    streamUrl: 'https://ott.org/watch/ocean',
    siteCategory: 'Tamil Hits',
    sourceId: 's1',
    sourceName: 'OTT Hub',
  });
  const playlist2Item = makeVideo({
    id: 'v3',
    title: 'Ocean Song',
    streamUrl: 'https://ott.org/watch/ocean',
    siteCategory: 'Weekend Mix',
    sourceId: 's1',
    sourceName: 'OTT Hub',
  });

  const merged = dedupeVideoItems([homepageItem], [playlist1Item, playlist2Item]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].siteCategory, 'Tamil Hits');
  assert.deepEqual(merged[0].siteCategories, ['Tamil Hits', 'Weekend Mix']);

  const shelves = buildCategoryShelves(cats, merged, 'all');
  const tamilShelf = shelves.find((s) => s.key === 's1::tamil-hits');
  const weekendShelf = shelves.find((s) => s.key === 's1::weekend-mix');
  assert.ok(tamilShelf && weekendShelf);
  assert.equal(tamilShelf.items.length, 1);
  assert.equal(weekendShelf.items.length, 1);
});

test('mergeStage3PlayLink and dedupeVideoItems attach playable MP4 URLs in-place via detailPageUrl without duplicating cards', () => {
  const catalogCard = makeVideo({
    id: 'cat-film-1',
    title: 'Mountain Documentary',
    streamUrl: 'https://site.org/watch/mountain-doc',
    detailPageUrl: 'https://site.org/watch/mountain-doc',
    sourceKind: 'catalog',
    thumbnail: 'https://cdn.site.org/mountain.jpg',
    previewVideoUrl: 'https://cdn.site.org/mountain-preview.mp4',
    siteCategory: 'Nature',
    siteCategories: ['Nature', '4K Wildlife'],
    sourceId: 's1',
    sourceName: 'Site One',
  });
  const bestStream = makeVideo({
    id: 'resolved-999',
    title: 'Mountain 1080p',
    streamUrl: 'https://cdn.site.org/mountain_1080p.mp4',
    sourceKind: 'download',
    playMode: 'direct',
    resolution: '1080p',
  });
  const altVariant = makeVideo({
    id: 'resolved-720',
    title: 'Mountain 720p',
    streamUrl: 'https://cdn.site.org/mountain_720p.mp4',
    sourceKind: 'download',
    playMode: 'direct',
    resolution: '720p',
  });

  const merged = mergeStage3PlayLink([catalogCard], catalogCard, bestStream, [bestStream, altVariant]);
  assert.equal(merged.attached, true);
  assert.equal(merged.updated.length, 1);

  const attached = merged.updated[0];
  assert.equal(attached.id, 'cat-film-1');
  assert.equal(attached.streamUrl, 'https://cdn.site.org/mountain_1080p.mp4');
  assert.equal(attached.detailPageUrl, 'https://site.org/watch/mountain-doc');
  assert.equal(attached.playLinkAttached, true);
  assert.equal(attached.sourceKind, 'download');
  assert.equal(attached.thumbnail, 'https://cdn.site.org/mountain.jpg');
  assert.equal(attached.previewVideoUrl, 'https://cdn.site.org/mountain-preview.mp4');
  assert.deepEqual(attached.siteCategories, ['Nature', '4K Wildlife']);
  assert.equal(attached.qualityVariants?.length, 2);

  // If no playable stream found, leave original catalog card untouched
  const failed = mergeStage3PlayLink([catalogCard], catalogCard, null, []);
  assert.equal(failed.attached, false);
  assert.equal(failed.updated.length, 1);
  assert.equal(failed.updated[0].sourceKind, 'catalog');
});

test('planCatalogItemsToResolve picks unresolved items round-robin across categories and computeLibraryStats tallies accurately', () => {
  const items: MediaItem[] = [
    makeVideo({ id: 'a1', sourceId: 's1', sourceKind: 'catalog', siteCategory: 'Action', streamUrl: 'https://site.org/w/a1', detailPageUrl: 'https://site.org/w/a1', thumbnail: 'https://site.org/t/a1.jpg' }),
    makeVideo({ id: 'a2', sourceId: 's1', sourceKind: 'catalog', siteCategory: 'Action', streamUrl: 'https://site.org/w/a2', detailPageUrl: 'https://site.org/w/a2', thumbnail: 'https://site.org/t/a2.jpg', previewVideoUrl: 'https://site.org/p/a2.mp4' }),
    makeVideo({ id: 'c1', sourceId: 's1', sourceKind: 'catalog', siteCategory: 'Comedy', streamUrl: 'https://site.org/w/c1', detailPageUrl: 'https://site.org/w/c1' }),
    makeVideo({ id: 'd1', sourceId: 's1', sourceKind: 'stream', playLinkAttached: true, siteCategory: 'Drama', streamUrl: 'https://cdn.site.org/d1.mp4', thumbnail: 'https://site.org/t/d1.jpg' }),
    makeVideo({ id: 'other', sourceId: 's2', sourceKind: 'catalog', siteCategory: 'Other', streamUrl: 'https://other.org/w/1' }),
  ];

  const planned = planCatalogItemsToResolve(items, 's1', 3);
  assert.deepEqual(
    planned.map((i) => i.id),
    ['a1', 'c1', 'a2']
  );

  const stats = computeLibraryStats(items, 's1');
  assert.equal(stats.totalTitles, 4);
  assert.equal(stats.withThumbnails, 3);
  assert.equal(stats.withPreviews, 2); // a2 (explicit previewVideoUrl) + d1 (direct mp4 stream)
  assert.equal(stats.playLinksAttached, 1);
  assert.equal(stats.catalogPending, 3);
});

test('mergeStage3PlayLink preserves unique card poster over generic fallback and mergeStage3PageMetadata attaches poster without stream', () => {
  const cardWithPoster = makeVideo({
    id: 'cat-card-thumb',
    title: 'Ocean Wonders',
    sourceKind: 'catalog',
    format: 'page',
    streamUrl: 'https://site.org/watch/ocean-wonders',
    detailPageUrl: 'https://site.org/watch/ocean-wonders',
    thumbnail: 'https://cdn.site.org/cards/ocean-wonders.jpg',
  });
  const streamWithGenericPoster = makeVideo({
    id: 'stream-1',
    sourceKind: 'download',
    format: 'mp4',
    streamUrl: 'https://cdn.site.org/ocean-wonders.mp4',
    thumbnail: 'https://cdn.site.org/site-default.jpg',
    playMode: 'direct',
  });

  const merged = mergeStage3PlayLink([cardWithPoster], cardWithPoster, streamWithGenericPoster, [streamWithGenericPoster]);
  assert.equal(merged.attached, true);
  assert.equal(merged.attachedItem?.thumbnail, 'https://cdn.site.org/cards/ocean-wonders.jpg');

  const cardWithoutPoster = makeVideo({
    id: 'cat-no-thumb',
    title: 'Alpine Dawn',
    description: '',
    sourceKind: 'catalog',
    format: 'page',
    streamUrl: 'https://site.org/watch/alpine-dawn',
    detailPageUrl: 'https://site.org/watch/alpine-dawn',
    thumbnail: '',
  });
  const metaResult = mergeStage3PageMetadata([cardWithoutPoster], cardWithoutPoster, {
    thumbnail: 'https://cdn.site.org/cards/alpine-dawn.jpg',
    previewVideoUrl: 'https://cdn.site.org/previews/alpine-dawn.mp4',
    description: 'High altitude sunrise expedition.',
  });
  assert.equal(metaResult.changed, true);
  assert.equal(metaResult.updated.length, 1);
  assert.equal(metaResult.updated[0].thumbnail, 'https://cdn.site.org/cards/alpine-dawn.jpg');
  assert.equal(metaResult.updated[0].previewVideoUrl, 'https://cdn.site.org/previews/alpine-dawn.mp4');
  assert.equal(metaResult.updated[0].description, 'High altitude sunrise expedition.');
});

test('dedupeVideoItems merges trailing-slash and www variants in-place without duplicating cards', () => {
  const existing = [
    makeVideo({
      id: 'v-slash',
      title: 'Mountain Film',
      sourceKind: 'catalog',
      streamUrl: 'https://www.site.org/watch/mountain/',
      detailPageUrl: 'https://www.site.org/watch/mountain/',
      thumbnail: '',
    }),
  ];
  const incoming = [
    makeVideo({
      id: 'v-noslash',
      title: 'Mountain Film',
      sourceKind: 'catalog',
      streamUrl: 'https://site.org/watch/mountain',
      detailPageUrl: 'https://site.org/watch/mountain',
      thumbnail: 'https://cdn.site.org/mountain.jpg',
    }),
  ];

  const deduped = dedupeVideoItems(existing, incoming);
  assert.equal(deduped.length, 1);
  assert.equal(deduped[0].thumbnail, 'https://cdn.site.org/mountain.jpg');
});

test('mergeStage3PlayLink attaches play links to distinct catalog detail pages even when resolved streamUrl matches', () => {
  const cardA = makeVideo({
    id: 'cat-a',
    title: 'Film Alpha',
    sourceKind: 'catalog',
    streamUrl: 'https://site.org/watch/alpha',
    detailPageUrl: 'https://site.org/watch/alpha',
    thumbnail: 'https://cdn.site.org/alpha.jpg',
  });
  const cardB = makeVideo({
    id: 'cat-b',
    title: 'Film Beta',
    sourceKind: 'catalog',
    streamUrl: 'https://site.org/watch/beta',
    detailPageUrl: 'https://site.org/watch/beta',
    thumbnail: 'https://cdn.site.org/beta.jpg',
  });
  const sharedEmbed = makeVideo({
    id: 'embed-shared',
    sourceKind: 'online-player',
    playMode: 'external',
    streamUrl: 'https://player.site.org/common-embed',
  });

  const step1 = mergeStage3PlayLink([cardA, cardB], cardA, sharedEmbed, []);
  const step2 = mergeStage3PlayLink(step1.updated, cardB, sharedEmbed, []);

  assert.equal(step2.updated.length, 2);
  assert.equal(step2.updated[0].playLinkAttached, true);
  assert.equal(step2.updated[1].playLinkAttached, true);
  assert.equal(step2.updated[0].thumbnail, 'https://cdn.site.org/alpha.jpg');
  assert.equal(step2.updated[1].thumbnail, 'https://cdn.site.org/beta.jpg');
});





