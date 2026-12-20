import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_SAVED_SOURCES,
  normalizeSourceUrl,
  isGitHubStreamingUrl,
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
  AUTO_UPDATE_STORAGE_KEY,
  AUTO_UPDATE_INTERVAL_STORAGE_KEY,
  DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES,
  MAX_AUTO_UPDATE_INTERVAL_MINUTES,
  AUTO_UPDATE_INTERVAL_PRESETS,
  DEFAULT_AUTO_UPDATE_INTERVAL_MS,
  sanitizeAutoUpdateIntervalMinutes,
  loadStoredAutoUpdateEnabled,
  loadStoredAutoUpdateIntervalMinutes,
  saveStoredAutoUpdateEnabled,
  saveStoredAutoUpdateIntervalMinutes,
  formatAutoUpdateIntervalLabel,
  findSourcesDueForAutoUpdate,
  shouldRunBackgroundAutoUpdate,
  formatRelativeSyncTime,
  DEFAULT_MAX_PAGES_PER_SYNC,
  DEFAULT_MAX_LINKS_TO_RESOLVE,
  MAX_CUSTOM_CRAWL_LIMIT,
  CRAWL_LIMITS_STORAGE_KEY,
  DEFAULT_CRAWL_LIMITS,
  sanitizeCrawlLimitsConfig,
  loadStoredCrawlLimits,
  saveStoredCrawlLimits,
} from '../utils/sourceManager.ts';
import { extractSiteCategories } from '../security/htmlSanitizer.ts';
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

test('canAddSource enforces 5-website limit and blocks duplicate hosts', () => {
  assert.equal(MAX_SAVED_SOURCES, 5);
  const s1 = createSavedSource('https://site1.org/', 'site1.org');
  const s2 = createSavedSource('https://site2.org/', 'site2.org');
  const s3 = createSavedSource('https://site3.org/', 'site3.org');
  const s4 = createSavedSource('https://site4.org/', 'site4.org');
  const s5 = createSavedSource('https://site5.org/', 'site5.org');

  assert.equal(canAddSource([s1], 'https://www.site1.org/', 'site1.org').allowed, false);
  assert.equal(canAddSource([s1, s2], 'https://site3.org/', 'site3.org').allowed, true);
  assert.equal(canAddSource([s1, s2, s3, s4], 'https://site5.org/', 'site5.org').allowed, true);
  assert.equal(canAddSource([s1, s2, s3, s4, s5], 'https://site6.org/', 'site6.org').allowed, false);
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

test('planCatalogItemsToResolve with includeRetryable includes html-page traps and non-walled embeds after catalog items', () => {
  const items: MediaItem[] = [
    makeVideo({
      id: 'cat-pending',
      sourceId: 's1',
      sourceKind: 'catalog',
      streamUrl: 'https://site.org/watch/1',
      detailPageUrl: 'https://site.org/watch/1',
    }),
    makeVideo({
      id: 'html-trap',
      sourceId: 's1',
      sourceKind: 'download',
      verificationStatus: 'html-page',
      streamUrl: 'https://site.org/dl/2',
      detailPageUrl: 'https://site.org/watch/2',
    }),
    makeVideo({
      id: 'yt-walled',
      sourceId: 's1',
      sourceKind: 'online-player',
      playMode: 'external',
      streamUrl: 'https://www.youtube.com/embed/abc',
      detailPageUrl: 'https://site.org/watch/3',
    }),
    makeVideo({
      id: 'verified-mp4',
      sourceId: 's1',
      sourceKind: 'download',
      verificationStatus: 'verified',
      streamUrl: 'https://cdn.site.org/ok.mp4',
      detailPageUrl: 'https://site.org/watch/4',
    }),
  ];

  const firstPass = planCatalogItemsToResolve(items, 's1', 10, false);
  assert.deepEqual(firstPass.map((i) => i.id), ['cat-pending']);

  const retryPass = planCatalogItemsToResolve(items, 's1', 10, true);
  assert.deepEqual(retryPass.map((i) => i.id), ['cat-pending', 'html-trap']);

  // Merging a verified MP4 over an existing html-page trap upgrades streamUrl & verificationStatus in-place
  const trapCard = items[1];
  const verifiedDirect = makeVideo({
    id: 'resolved-mp4',
    sourceKind: 'download',
    playMode: 'direct',
    verificationStatus: 'verified',
    downloadAvailable: true,
    streamUrl: 'https://cdn.site.org/past-redirects/video_1080p.mp4',
  });
  const upgraded = mergeStage3PlayLink(items, trapCard, verifiedDirect, [verifiedDirect]);
  assert.equal(upgraded.attached, true);
  const replaced = upgraded.updated.find((i) => i.id === 'html-trap');
  assert.equal(replaced?.streamUrl, 'https://cdn.site.org/past-redirects/video_1080p.mp4');
  assert.equal(replaced?.verificationStatus, 'verified');
});

test('findSourcesDueForAutoUpdate prioritizes unsynced and stalest sources while respecting cooldowns', () => {
  const now = Date.parse('2026-12-19T14:00:00.000Z');
  const fresh = {
    ...createSavedSource('https://fresh.org/', 'fresh.org'),
    id: 'fresh',
    status: 'ready' as const,
    lastSyncedAt: new Date(now - 2 * 60_000).toISOString(),
  };
  const staleOlder = {
    ...createSavedSource('https://old.org/', 'old.org'),
    id: 'old',
    status: 'ready' as const,
    lastSyncedAt: new Date(now - 45 * 60_000).toISOString(),
  };
  const neverSynced = {
    ...createSavedSource('https://new.org/', 'new.org'),
    id: 'never',
    status: 'idle' as const,
  };
  const syncingNow = {
    ...createSavedSource('https://busy.org/', 'busy.org'),
    id: 'busy',
    status: 'syncing' as const,
  };
  const erroredCoolingDown = {
    ...createSavedSource('https://err.org/', 'err.org'),
    id: 'err',
    status: 'error' as const,
  };

  const due = findSourcesDueForAutoUpdate(
    [fresh, staleOlder, neverSynced, syncingNow, erroredCoolingDown],
    now,
    DEFAULT_AUTO_UPDATE_INTERVAL_MS,
    { err: now - 60_000 }
  );

  assert.deepEqual(
    due.map((s) => s.id),
    ['never', 'old']
  );
});

test('shouldRunBackgroundAutoUpdate pauses during playback, lock screen, hidden tab, or active sync', () => {
  const base = {
    autoUpdateEnabled: true,
    isUnlocked: true,
    isSyncing: false,
    isPlayingVideo: false,
    documentHidden: false,
    sourceCount: 2,
  };
  assert.equal(shouldRunBackgroundAutoUpdate(base), true);
  assert.equal(shouldRunBackgroundAutoUpdate({ ...base, autoUpdateEnabled: false }), false);
  assert.equal(shouldRunBackgroundAutoUpdate({ ...base, isUnlocked: false }), false);
  assert.equal(shouldRunBackgroundAutoUpdate({ ...base, isSyncing: true }), false);
  assert.equal(shouldRunBackgroundAutoUpdate({ ...base, isPlayingVideo: true }), false);
  assert.equal(shouldRunBackgroundAutoUpdate({ ...base, documentHidden: true }), false);
  assert.equal(shouldRunBackgroundAutoUpdate({ ...base, sourceCount: 0 }), false);
});

test('auto-update storage preference and relative sync formatting behave predictably', () => {
  const store = new Map<string, string>();
  const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, String(v));
      },
    },
  });

  try {
    assert.equal(loadStoredAutoUpdateEnabled(), true);
    saveStoredAutoUpdateEnabled(false);
    assert.equal(store.get(AUTO_UPDATE_STORAGE_KEY), 'false');
    assert.equal(loadStoredAutoUpdateEnabled(), false);
    saveStoredAutoUpdateEnabled(true);
    assert.equal(loadStoredAutoUpdateEnabled(), true);
  } finally {
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: prevStorage,
    });
  }

  const now = Date.parse('2026-12-19T14:00:00.000Z');
  assert.equal(formatRelativeSyncTime(undefined, now), 'Not synced yet');
  assert.equal(formatRelativeSyncTime(new Date(now - 20_000).toISOString(), now), 'Just now');
  assert.equal(formatRelativeSyncTime(new Date(now - 7 * 60_000).toISOString(), now), '7m ago');
  assert.equal(formatRelativeSyncTime(new Date(now - 3 * 3600_000).toISOString(), now), '3h ago');
});

test('isGitHubStreamingUrl detects GitHub repos, raw files, and GitHub Pages playlists accurately', () => {
  assert.equal(isGitHubStreamingUrl('https://github.com/iptv-org/iptv'), true);
  assert.equal(isGitHubStreamingUrl('https://github.com/Free-TV/IPTV/tree/master/playlists'), true);
  assert.equal(isGitHubStreamingUrl('https://raw.githubusercontent.com/Free-TV/IPTV/master/playlists/playlist_india.m3u8'), true);
  assert.equal(isGitHubStreamingUrl('https://iptv-org.github.io/iptv/languages/tam.m3u'), true);
  assert.equal(isGitHubStreamingUrl('https://example.org/videos'), false);
  assert.equal(isGitHubStreamingUrl('https://iptv-org.github.io/iptv/index.html'), false);
  assert.equal(isGitHubStreamingUrl('https://evil.github.io.attacker.com/a.m3u'), false);
  assert.equal(isGitHubStreamingUrl('https://github.com/only-owner'), false);
});

test('DEFAULT_CRAWL_LIMITS expands pages to 150 and categories to unlimited, and sanitizeCrawlLimitsConfig validates manual inputs', () => {
  assert.equal(DEFAULT_MAX_PAGES_PER_SYNC, 150);
  assert.equal(DEFAULT_MAX_LINKS_TO_RESOLVE, 150);
  assert.deepEqual(DEFAULT_CRAWL_LIMITS, {
    maxPagesPerSync: 150,
    maxCategories: null,
    maxLinksToResolve: 150,
  });

  const normalized = sanitizeCrawlLimitsConfig({
    maxPagesPerSync: 99999,
    maxCategories: 'unlimited',
    maxLinksToResolve: 0,
  });
  assert.deepEqual(normalized, {
    maxPagesPerSync: MAX_CUSTOM_CRAWL_LIMIT,
    maxCategories: null,
    maxLinksToResolve: null,
  });

  const store = new Map<string, string>();
  const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, String(v));
      },
    },
  });

  try {
    assert.deepEqual(loadStoredCrawlLimits(), DEFAULT_CRAWL_LIMITS);
    saveStoredCrawlLimits({
      maxPagesPerSync: 320,
      maxCategories: 48,
      maxLinksToResolve: null,
    });
    assert.ok(store.has(CRAWL_LIMITS_STORAGE_KEY));
    assert.deepEqual(loadStoredCrawlLimits(), {
      maxPagesPerSync: 320,
      maxCategories: 48,
      maxLinksToResolve: null,
    });
  } finally {
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: prevStorage,
    });
  }
});

test('planCategoryUrlsToAutoLoad supports unlimited categories (>24) and manual caps', () => {
  const manyCats: SiteCategory[] = Array.from({ length: 35 }, (_, idx) => ({
    id: `cat-${idx + 1}`,
    name: `Category ${idx + 1}`,
    slug: `category-${idx + 1}`,
    url: `https://site.org/category/cat-${idx + 1}/`,
    itemCount: 0,
    source: 'url' as const,
  }));

  const unlimitedPlanned = planCategoryUrlsToAutoLoad(manyCats, [], null);
  assert.equal(unlimitedPlanned.length, 35);

  const defaultPlanned = planCategoryUrlsToAutoLoad(manyCats, []);
  assert.equal(defaultPlanned.length, 35);

  const cappedPlanned = planCategoryUrlsToAutoLoad(manyCats, [], 24);
  assert.equal(cappedPlanned.length, 24);
});

test('planCatalogItemsToResolve accepts null for unlimited play link resolution', () => {
  const catalogItems: MediaItem[] = Array.from({ length: 165 }, (_, idx) =>
    makeVideo({
      id: `cat-${idx + 1}`,
      sourceId: 's1',
      sourceKind: 'catalog',
      siteCategory: `Cat ${(idx % 5) + 1}`,
      streamUrl: `https://site.org/watch/film-${idx + 1}`,
      detailPageUrl: `https://site.org/watch/film-${idx + 1}`,
    })
  );

  assert.equal(planCatalogItemsToResolve(catalogItems, 's1').length, 150);
  assert.equal(planCatalogItemsToResolve(catalogItems, 's1', null).length, 165);
});

test('extractSiteCategories returns more than 60 categories when unlimited default (0) is used', () => {
  const links = Array.from(
    { length: 75 },
    (_, idx) => `<a href="/category/genre-${idx + 1}/">Genre ${idx + 1}</a>`
  ).join('\n');
  const html = `<html><body><nav>${links}</nav></body></html>`;

  const extracted = extractSiteCategories(html, 'https://site.org/');
  assert.equal(extracted.length, 75);
});

test('auto-update interval setting sanitizes, persists, formats labels, and drives due checks', () => {
  assert.equal(DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES, 15);
  assert.ok(AUTO_UPDATE_INTERVAL_PRESETS.includes(60));
  assert.equal(sanitizeAutoUpdateIntervalMinutes(0), 15);
  assert.equal(sanitizeAutoUpdateIntervalMinutes(-10), 15);
  assert.equal(sanitizeAutoUpdateIntervalMinutes('45'), 45);
  assert.equal(sanitizeAutoUpdateIntervalMinutes(9999), MAX_AUTO_UPDATE_INTERVAL_MINUTES);

  assert.equal(formatAutoUpdateIntervalLabel(5), '5 min');
  assert.equal(formatAutoUpdateIntervalLabel(60), '1 hr');
  assert.equal(formatAutoUpdateIntervalLabel(90), '1 hr 30 min');
  assert.equal(formatAutoUpdateIntervalLabel(1440), '24 hrs');

  const store = new Map<string, string>();
  const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, String(v));
      },
    },
  });

  try {
    assert.equal(loadStoredAutoUpdateIntervalMinutes(), 15);
    const saved = saveStoredAutoUpdateIntervalMinutes(120);
    assert.equal(saved, 120);
    assert.equal(store.get(AUTO_UPDATE_INTERVAL_STORAGE_KEY), '120');
    assert.equal(loadStoredAutoUpdateIntervalMinutes(), 120);
  } finally {
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: prevStorage,
    });
  }

  const now = Date.parse('2026-12-19T14:00:00.000Z');
  const tenMinsAgo = {
    ...createSavedSource('https://site.org/', 'site.org'),
    id: 's1',
    status: 'ready' as const,
    lastSyncedAt: new Date(now - 10 * 60_000).toISOString(),
  };

  // Not due under 15m interval, but due under custom 5m interval
  assert.equal(findSourcesDueForAutoUpdate([tenMinsAgo], now, 15 * 60_000).length, 0);
  assert.equal(findSourcesDueForAutoUpdate([tenMinsAgo], now, 5 * 60_000).length, 1);
});



