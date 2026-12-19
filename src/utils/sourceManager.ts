import { CategoryShelf, MediaItem, SavedWebsiteSource, SiteCategory, SourceShelfGroup } from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from './safeUrl.ts';
import { ensureItemEpisodeMetadata, sortEpisodesNaturally } from './episodeOrganizer.ts';

export const MAX_SAVED_SOURCES = 3;

export function toCategorySlug(name: string): string {
  return name
    .toLowerCase()
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

const CANONICAL_CATEGORY_SYNONYMS: Record<string, string> = {
  movie: 'movies',
  film: 'movies',
  films: 'movies',
  series: 'tv-web-series',
  'web-series': 'tv-web-series',
  'tv-series': 'tv-web-series',
  'tv-shows': 'tv-web-series',
  shows: 'tv-web-series',
  episodes: 'tv-web-series',
  episode: 'tv-web-series',
  documentary: 'documentaries',
  trailer: 'trailers',
  short: 'shorts',
  clip: 'shorts',
  clips: 'shorts',
};

export function toCanonicalCategoryKey(name: string): string {
  const slug = toCategorySlug(name);
  if (!slug) return '';
  return CANONICAL_CATEGORY_SYNONYMS[slug] || slug;
}

/**
 * Normalizes a user-pasted website URL strictly to http: or https:.
 * Rejects unsafe schemes, credentials, and localhost/private IPv4 literals client-side.
 */
export function normalizeSourceUrl(rawInput: string): { valid: true; url: string; hostname: string } | { valid: false; error: string } {
  const trimmed = (rawInput || '').trim();
  if (!trimmed) {
    return { valid: false, error: 'Please enter a website URL.' };
  }

  if (/^(?:javascript|vbscript|data|file|ftp|blob):/i.test(trimmed)) {
    return { valid: false, error: 'Only http:// and https:// website links are allowed.' };
  }

  const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(withProtocol);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'Only http:// and https:// website links are allowed.' };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, error: 'URLs with embedded credentials are not allowed.' };
    }
    const host = parsed.hostname.toLowerCase();
    if (!host || !host.includes('.') || host === 'localhost' || host.endsWith('.local')) {
      return { valid: false, error: 'Please enter a valid public website domain.' };
    }
    if (/^(?:127\.|10\.|192\.168\.|169\.254\.|0\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(host)) {
      return { valid: false, error: 'Private or local network addresses are blocked.' };
    }
    parsed.hash = '';
    const cleanHost = host.replace(/^www\./, '');
    return { valid: true, url: parsed.toString(), hostname: cleanHost };
  } catch {
    return { valid: false, error: 'Invalid website URL format.' };
  }
}

export function deriveSourceLabel(hostname: string, customName?: string): string {
  const cleanCustom = (customName || '').trim().slice(0, 32);
  if (cleanCustom) return cleanCustom;
  const bare = hostname.replace(/^www\./i, '').split('.')[0] || hostname;
  return bare.charAt(0).toUpperCase() + bare.slice(1);
}

export function canAddSource(
  existing: SavedWebsiteSource[],
  normalizedUrl: string,
  hostname: string
): { allowed: true } | { allowed: false; reason: string } {
  if (existing.length >= MAX_SAVED_SOURCES) {
    return { allowed: false, reason: `Maximum ${MAX_SAVED_SOURCES} websites can be saved. Remove one to add another.` };
  }
  const targetHost = hostname.toLowerCase().replace(/^www\./, '');
  const duplicate = existing.some(
    (s) => s.url === normalizedUrl || s.hostname.toLowerCase().replace(/^www\./, '') === targetHost
  );
  if (duplicate) {
    return { allowed: false, reason: 'This website is already saved in your library.' };
  }
  return { allowed: true };
}

export function createSavedSource(url: string, hostname: string, customName?: string): SavedWebsiteSource {
  const slug = hostname.replace(/[^a-z0-9]+/gi, '-').toLowerCase().slice(0, 24);
  return {
    id: `src-${slug}-${Date.now().toString(36).slice(-4)}`,
    name: deriveSourceLabel(hostname, customName),
    url,
    hostname,
    addedAt: new Date().toISOString(),
    status: 'idle',
    categoryCount: 0,
    videoCount: 0,
  };
}

export function filterVideoOnlyItems(items: MediaItem[]): MediaItem[] {
  return items.filter((item) => item && item.mediaType === 'video');
}

const GENERIC_SECTION_NAMES = new Set([
  'latest',
  'latest videos',
  'featured',
  'featured videos',
  'recent',
  'recent videos',
  'new',
  'home',
  'all',
  'all videos',
  'videos',
  'trending',
  'popular',
  'index',
  'uncategorized',
]);

function isGenericSectionLabel(label?: string): boolean {
  if (!label) return true;
  return GENERIC_SECTION_NAMES.has(label.trim().toLowerCase());
}

function mergeCategoryLabels(a?: string[], b?: string[], singleA?: string, singleB?: string): string[] | undefined {
  const seen = new Map<string, string>();
  const add = (val?: string) => {
    const clean = val?.trim();
    if (!clean) return;
    const key = toCanonicalCategoryKey(clean);
    if (key && !seen.has(key)) seen.set(key, clean);
  };
  for (const val of a || []) add(val);
  add(singleA);
  for (const val of b || []) add(val);
  add(singleB);
  const list = Array.from(seen.values());
  if (list.length === 0) return undefined;
  const specific = list.filter((label) => !isGenericSectionLabel(label));
  return specific.length > 0 ? specific : list;
}

function pickPreferredSiteCategory(prev?: string, incoming?: string): string | undefined {
  if (!prev) return incoming;
  if (!incoming) return prev;
  if (isGenericSectionLabel(prev) && !isGenericSectionLabel(incoming)) return incoming;
  return prev;
}

/**
 * Merges incoming video items into existing library, deduping by streamUrl (ignoring #hash)
 * AND matching resolved streams against existing catalog cards via detailPageUrl so Stage 3
 * attaches playable video links in-place without duplicating library entries.
 */
export function dedupeVideoItems(existing: MediaItem[], incoming: MediaItem[]): MediaItem[] {
  const result: MediaItem[] = [];
  const idxByStreamKey = new Map<string, number>();
  const idxByNormStream = new Map<string, number>();
  const idxByDetailUrl = new Map<string, number>();
  const makeKey = (url: string) => (url || '').split('#')[0].trim();
  const detailKeyOf = (item: MediaItem): string => {
    const raw = item.detailPageUrl || (item.sourceKind === 'catalog' ? item.streamUrl : '');
    return raw ? normalizeUrlKey(raw) : '';
  };
  const indexItemAt = (idx: number, item: MediaItem) => {
    const key = makeKey(item.streamUrl);
    const normStream = normalizeUrlKey(key);
    const dk = detailKeyOf(item);
    if (key && !idxByStreamKey.has(key)) idxByStreamKey.set(key, idx);
    if (normStream && !idxByNormStream.has(normStream)) idxByNormStream.set(normStream, idx);
    if (dk) idxByDetailUrl.set(dk, idx);
  };

  for (const rawItem of filterVideoOnlyItems(existing)) {
    const item = ensureItemEpisodeMetadata(rawItem);
    const key = makeKey(item.streamUrl);
    if (!key) continue;
    const idx = result.length;
    result.push(item);
    indexItemAt(idx, item);
  }

  for (const rawIncoming of filterVideoOnlyItems(incoming)) {
    const item = ensureItemEpisodeMetadata(rawIncoming);
    const key = makeKey(item.streamUrl);
    if (!key) continue;
    const normStream = normalizeUrlKey(key);
    const dk = detailKeyOf(item);

    let matchedIdx: number | undefined = dk ? idxByDetailUrl.get(dk) : undefined;
    if (matchedIdx === undefined) {
      const streamCandidate = idxByStreamKey.get(key) ?? (normStream ? idxByNormStream.get(normStream) : undefined);
      if (streamCandidate !== undefined) {
        const candidatePrev = result[streamCandidate];
        const prevDk = detailKeyOf(candidatePrev);
        if (!dk || !prevDk || dk === prevDk) {
          matchedIdx = streamCandidate;
        }
      }
    }

    const prev = matchedIdx !== undefined ? result[matchedIdx] : undefined;

    if (!prev || matchedIdx === undefined) {
      const idx = result.length;
      result.push(item);
      indexItemAt(idx, item);
    } else {
      const mergedCategories = mergeCategoryLabels(
        prev.siteCategories,
        item.siteCategories,
        prev.siteCategory,
        item.siteCategory
      );
      const preferredCategory = pickPreferredSiteCategory(prev.siteCategory, item.siteCategory);
      const preferredCategoryUrl =
        preferredCategory === item.siteCategory
          ? (item.siteCategoryUrl || prev.siteCategoryUrl)
          : (prev.siteCategoryUrl || item.siteCategoryUrl);

      // Keep richer metadata (thumbnail / previewVideoUrl / siteCategory / resolved direct mp4 over catalog card)
      const incomingUpgradesSource = prev.sourceKind === 'catalog' && item.sourceKind !== 'catalog';
      if (incomingUpgradesSource) {
        const upgradedDetailUrl = prev.detailPageUrl || item.detailPageUrl || (prev.sourceKind === 'catalog' ? prev.streamUrl : undefined);
        const upgradedItem: MediaItem = {
          ...prev,
          ...item,
          id: prev.id || item.id,
          detailPageUrl: upgradedDetailUrl,
          playLinkAttached: true,
          thumbnail: item.thumbnail || prev.thumbnail,
          backdrop: item.backdrop || prev.backdrop || item.thumbnail || prev.thumbnail,
          previewVideoUrl: item.previewVideoUrl || prev.previewVideoUrl,
          description: item.description || prev.description,
          siteCategory: preferredCategory,
          siteCategoryUrl: preferredCategoryUrl,
          siteCategories: mergedCategories,
          sourceId: item.sourceId || prev.sourceId,
          sourceName: item.sourceName || prev.sourceName,
          seriesKey: prev.seriesKey || item.seriesKey,
          seriesTitle: prev.seriesTitle || item.seriesTitle,
          seasonNumber: prev.seasonNumber ?? item.seasonNumber,
          episodeNumber: prev.episodeNumber ?? item.episodeNumber,
          episodeLabel: prev.episodeLabel || item.episodeLabel,
          qualityVariants: item.qualityVariants && item.qualityVariants.length > 0 ? item.qualityVariants : prev.qualityVariants,
        };
        result[matchedIdx] = upgradedItem;
        indexItemAt(matchedIdx, upgradedItem);
      } else {
        const prevCatCount = prev.siteCategories?.length ?? (prev.siteCategory ? 1 : 0);
        const nextCatCount = mergedCategories?.length ?? 0;
        const incomingHasMoreVariants =
          Boolean(item.qualityVariants && item.qualityVariants.length > (prev.qualityVariants?.length ?? 0));
        const needsEnrich =
          (!prev.thumbnail && Boolean(item.thumbnail)) ||
          (!prev.previewVideoUrl && Boolean(item.previewVideoUrl)) ||
          preferredCategory !== prev.siteCategory ||
          nextCatCount > prevCatCount ||
          (!prev.description && Boolean(item.description)) ||
          (!prev.seriesKey && Boolean(item.seriesKey)) ||
          (prev.episodeNumber === undefined && item.episodeNumber !== undefined) ||
          incomingHasMoreVariants ||
          (Boolean(item.drm) && !prev.drm) ||
          (Boolean(item.playLinkAttached) && !prev.playLinkAttached);

        if (needsEnrich) {
          const enriched: MediaItem = {
            ...prev,
            thumbnail: prev.thumbnail || item.thumbnail,
            backdrop: prev.backdrop || item.backdrop || prev.thumbnail || item.thumbnail,
            previewVideoUrl: prev.previewVideoUrl || item.previewVideoUrl,
            description: prev.description || item.description,
            siteCategory: preferredCategory,
            siteCategoryUrl: preferredCategoryUrl,
            siteCategories: mergedCategories,
            sourceId: prev.sourceId || item.sourceId,
            sourceName: prev.sourceName || item.sourceName,
            detailPageUrl: prev.detailPageUrl || item.detailPageUrl,
            seriesKey: prev.seriesKey || item.seriesKey,
            seriesTitle: prev.seriesTitle || item.seriesTitle,
            seasonNumber: prev.seasonNumber ?? item.seasonNumber,
            episodeNumber: prev.episodeNumber ?? item.episodeNumber,
            episodeLabel: prev.episodeLabel || item.episodeLabel,
            qualityVariants: incomingHasMoreVariants ? item.qualityVariants : prev.qualityVariants,
            drm: item.drm || prev.drm,
            playLinkAttached: Boolean(prev.playLinkAttached || item.playLinkAttached),
          };
          result[matchedIdx] = enriched;
          indexItemAt(matchedIdx, enriched);
        }
      }
    }
  }

  return result;
}

/**
 * Attaches a resolved playable video stream + quality variants onto an existing library catalog item in-place.
 */
export function mergeStage3PlayLink(
  existingLibrary: MediaItem[],
  catalogItem: MediaItem,
  bestItem: MediaItem | null,
  variants: MediaItem[] = []
): { updated: MediaItem[]; attachedItem: MediaItem | null; attached: boolean } {
  if (!bestItem || !getSafeMediaUrl(bestItem.streamUrl)) {
    return { updated: existingLibrary, attachedItem: null, attached: false };
  }

  const directVariants = variants.filter(
    (v) => v && v.mediaType === 'video' && v.playMode !== 'external' && Boolean(getSafeMediaUrl(v.streamUrl))
  );

  const preferredThumb = getSafeMediaUrl(catalogItem.thumbnail) || getSafeMediaUrl(bestItem.thumbnail);
  const preferredBackdrop =
    getSafeMediaUrl(catalogItem.backdrop) ||
    getSafeMediaUrl(bestItem.backdrop) ||
    preferredThumb;

  const hydrated: MediaItem = ensureItemEpisodeMetadata({
    ...bestItem,
    id: catalogItem.id,
    title: catalogItem.title && catalogItem.title.length >= 4 ? catalogItem.title : bestItem.title,
    thumbnail: preferredThumb || '',
    backdrop: preferredBackdrop || undefined,
    previewVideoUrl: catalogItem.previewVideoUrl || bestItem.previewVideoUrl,
    description: catalogItem.description || bestItem.description,
    category: catalogItem.episodeNumber !== undefined ? 'TV & Web Series' : (bestItem.category || catalogItem.category),
    siteCategory: catalogItem.siteCategory || bestItem.siteCategory,
    siteCategoryUrl: catalogItem.siteCategoryUrl || bestItem.siteCategoryUrl,
    siteCategories: catalogItem.siteCategories,
    sourceId: catalogItem.sourceId,
    sourceName: catalogItem.sourceName,
    detailPageUrl: catalogItem.detailPageUrl || catalogItem.streamUrl,
    playLinkAttached: true,
    seriesKey: catalogItem.seriesKey || bestItem.seriesKey,
    seriesTitle: catalogItem.seriesTitle || bestItem.seriesTitle,
    seasonNumber: catalogItem.seasonNumber ?? bestItem.seasonNumber,
    episodeNumber: catalogItem.episodeNumber ?? bestItem.episodeNumber,
    episodeLabel: catalogItem.episodeLabel || bestItem.episodeLabel,
    drm: bestItem.drm || catalogItem.drm,
    qualityVariants: directVariants.length > 0 ? directVariants : undefined,
  });

  return {
    updated: dedupeVideoItems(existingLibrary, [hydrated]),
    attachedItem: hydrated,
    attached: true,
  };
}

/**
 * Attaches visual metadata (poster thumbnail, hover preview video, description) fetched from a detail page
 * onto an existing catalog card in-place even when no direct MP4/embed stream was resolved yet.
 */
export function mergeStage3PageMetadata(
  existingLibrary: MediaItem[],
  catalogItem: MediaItem,
  meta: { thumbnail?: string; previewVideoUrl?: string; description?: string }
): { updated: MediaItem[]; updatedItem: MediaItem | null; changed: boolean } {
  const safeThumb = getSafeMediaUrl(meta.thumbnail);
  const safePreview = getSafeMediaUrl(meta.previewVideoUrl);
  const safeDesc = meta.description?.trim() || '';

  const nextThumb = getSafeMediaUrl(catalogItem.thumbnail) || safeThumb;
  const nextBackdrop = getSafeMediaUrl(catalogItem.backdrop) || nextThumb;
  const nextPreview = catalogItem.previewVideoUrl || safePreview;
  const nextDesc = catalogItem.description || safeDesc;

  const changed =
    (Boolean(nextThumb) && nextThumb !== getSafeMediaUrl(catalogItem.thumbnail)) ||
    (Boolean(nextPreview) && nextPreview !== catalogItem.previewVideoUrl) ||
    (Boolean(nextDesc) && nextDesc !== catalogItem.description);

  if (!changed) {
    return { updated: existingLibrary, updatedItem: null, changed: false };
  }

  const hydrated: MediaItem = ensureItemEpisodeMetadata({
    ...catalogItem,
    thumbnail: nextThumb || '',
    backdrop: nextBackdrop || undefined,
    previewVideoUrl: nextPreview || undefined,
    description: nextDesc || '',
  });

  return {
    updated: dedupeVideoItems(existingLibrary, [hydrated]),
    updatedItem: hydrated,
    changed: true,
  };
}

/**
 * Selects unresolved catalog items for a website distributed round-robin across all categories
 * so Stage 3 attaches playable video links evenly across the whole library.
 */
export function planCatalogItemsToResolve(
  items: MediaItem[],
  sourceId: string,
  maxToResolve = 30
): MediaItem[] {
  const candidates = filterVideoOnlyItems(items).filter(
    (item) =>
      item.sourceId === sourceId &&
      item.sourceKind === 'catalog' &&
      Boolean(getSafeMediaUrl(item.detailPageUrl || item.streamUrl))
  );
  if (candidates.length === 0 || maxToResolve <= 0) return [];

  const buckets = new Map<string, MediaItem[]>();
  for (const item of candidates) {
    const catKey = (item.siteCategories?.[0] || item.siteCategory || 'General').toLowerCase();
    const list = buckets.get(catKey);
    if (list) list.push(item);
    else buckets.set(catKey, [item]);
  }

  const queues = Array.from(buckets.values());
  const planned: MediaItem[] = [];
  const seenIds = new Set<string>();
  let round = 0;

  while (planned.length < maxToResolve) {
    let addedInRound = false;
    for (const q of queues) {
      if (planned.length >= maxToResolve) break;
      if (round < q.length) {
        const next = q[round];
        if (!seenIds.has(next.id)) {
          seenIds.add(next.id);
          planned.push(next);
        }
        addedInRound = true;
      }
    }
    if (!addedInRound) break;
    round++;
  }

  return planned;
}

export interface LibraryStats {
  totalTitles: number;
  withThumbnails: number;
  withPreviews: number;
  playLinksAttached: number;
  catalogPending: number;
}

/**
 * Computes transparent counts of titles, poster thumbnails, video previews, and attached play links.
 */
export function computeLibraryStats(items: MediaItem[], sourceId?: string): LibraryStats {
  const scoped = filterVideoOnlyItems(items).filter((item) => !sourceId || item.sourceId === sourceId);
  let withThumbnails = 0;
  let withPreviews = 0;
  let playLinksAttached = 0;
  let catalogPending = 0;

  for (const item of scoped) {
    if (getSafeMediaUrl(item.thumbnail)) withThumbnails++;
    if (getSafePreviewVideoUrl(item)) withPreviews++;
    if (item.sourceKind !== 'catalog' || item.playLinkAttached) {
      playLinksAttached++;
    } else {
      catalogPending++;
    }
  }

  return {
    totalTitles: scoped.length,
    withThumbnails,
    withPreviews,
    playLinksAttached,
    catalogPending,
  };
}

export function mergeDiscoveredCategories(
  existing: SiteCategory[],
  incoming: SiteCategory[]
): SiteCategory[] {
  const map = new Map<string, SiteCategory>();
  const keyOf = (c: SiteCategory) => `${(c.sourceId || 'global').toLowerCase()}::${c.slug.toLowerCase()}`;

  for (const cat of existing) {
    if (cat && cat.slug && cat.name) map.set(keyOf(cat), { ...cat });
  }
  for (const cat of incoming) {
    if (!cat || !cat.slug || !cat.name) continue;
    const k = keyOf(cat);
    const prev = map.get(k);
    if (!prev) {
      map.set(k, { ...cat });
    } else if (prev.source === 'section' && cat.source !== 'section' && cat.url) {
      map.set(k, { ...cat, itemCount: Math.max(prev.itemCount, cat.itemCount) });
    } else if (cat.itemCount > prev.itemCount) {
      map.set(k, { ...prev, itemCount: cat.itemCount });
    }
  }
  return Array.from(map.values()).sort((a, b) => {
    if (b.itemCount !== a.itemCount) return b.itemCount - a.itemCount;
    return a.name.localeCompare(b.name);
  });
}

function normalizeUrlKey(raw: string): string {
  try {
    const u = new URL(raw);
    u.hash = '';
    const path = u.pathname.replace(/\/+$/, '') || '/';
    return `${u.hostname.toLowerCase().replace(/^www\./, '')}${path}${u.search}`;
  } catch {
    return raw.trim().toLowerCase();
  }
}

/**
 * Selects discovered category & playlist URLs that haven't been crawled yet so all categories
 * load automatically into OTT rows, prioritizing explicit playlist/category URLs over generic nav links.
 */
export function planCategoryUrlsToAutoLoad(
  categories: SiteCategory[],
  alreadyVisitedUrls: string[],
  maxCategories = 18
): SiteCategory[] {
  const visited = new Set(alreadyVisitedUrls.map(normalizeUrlKey));
  const queued = new Set<string>();
  const ordered = [...categories].sort((a, b) => {
    const rank = (s: SiteCategory['source']) => (s === 'url' ? 0 : s === 'nav' ? 1 : 2);
    return rank(a.source) - rank(b.source);
  });
  const planned: SiteCategory[] = [];

  for (const cat of ordered) {
    if (planned.length >= maxCategories) break;
    if (!cat.url || cat.source === 'section') continue;
    if (!/^https?:\/\//i.test(cat.url)) continue;
    const key = normalizeUrlKey(cat.url);
    if (visited.has(key) || queued.has(key)) continue;
    queued.add(key);
    planned.push(cat);
  }

  return planned;
}

/**
 * Groups video-only items by discovered website category/playlist for Prime/Hotstar OTT rows.
 * Filters by active sourceId if specified; items without a siteCategory fall back to item.category.
 */
export function buildCategoryShelves(
  categories: SiteCategory[],
  items: MediaItem[],
  sourceFilterId = 'all',
  searchQuery = ''
): CategoryShelf[] {
  const q = searchQuery.trim().toLowerCase();
  const filteredVideos = filterVideoOnlyItems(items).filter((item) => {
    if (sourceFilterId !== 'all' && item.sourceId !== sourceFilterId) return false;
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      (item.siteCategory || '').toLowerCase().includes(q) ||
      (item.siteCategories || []).some((c) => c.toLowerCase().includes(q)) ||
      (item.category || '').toLowerCase().includes(q) ||
      (item.sourceName || '').toLowerCase().includes(q) ||
      (item.description || '').toLowerCase().includes(q)
    );
  });

  const shelves = new Map<string, CategoryShelf>();
  const shelfSeenIds = new Map<string, Set<string>>();
  const makeShelfKey = (sourceId: string | undefined, slug: string) =>
    `${(sourceId || 'default').toLowerCase()}::${slug}`;

  // Seed metadata from discovered categories (strictly scoped per website sourceId)
  for (const cat of categories) {
    if (sourceFilterId !== 'all' && cat.sourceId && cat.sourceId !== sourceFilterId) continue;
    const slug = toCanonicalCategoryKey(cat.name || cat.slug);
    if (!slug) continue;
    const key = makeShelfKey(cat.sourceId, slug);
    if (!shelves.has(key)) {
      shelves.set(key, {
        key,
        slug,
        name: cat.name,
        url: cat.url,
        source: cat.source,
        sourceId: cat.sourceId,
        sourceName: cat.sourceName,
        items: [],
      });
      shelfSeenIds.set(key, new Set());
    }
  }

  for (const rawItem of filteredVideos) {
    const item = ensureItemEpisodeMetadata(rawItem);
    const rawLabels =
      item.siteCategories && item.siteCategories.length > 0
        ? item.siteCategories
        : [item.siteCategory?.trim() || item.category || 'Featured Videos'];

    // Drop generic "Latest Videos" if the item also belongs to at least one specific playlist/category
    const nonGeneric = rawLabels.filter((lbl) => !isGenericSectionLabel(lbl));
    const labels = nonGeneric.length > 0 ? nonGeneric : rawLabels;

    for (const label of labels) {
      const slug = toCanonicalCategoryKey(label);
      if (!slug) continue;
      const key = makeShelfKey(item.sourceId, slug);
      let existing = shelves.get(key);
      if (!existing) {
        existing = {
          key,
          slug,
          name: label,
          url: item.siteCategoryUrl || '',
          source: item.siteCategory ? 'section' : 'nav',
          sourceId: item.sourceId,
          sourceName: item.sourceName,
          items: [],
        };
        shelves.set(key, existing);
        shelfSeenIds.set(key, new Set());
      }
      const seen = shelfSeenIds.get(key)!;
      const itemDedupeKey = item.streamUrl.split('#')[0] || item.id;
      if (!seen.has(itemDedupeKey)) {
        seen.add(itemDedupeKey);
        existing.items.push(item);
      }
    }
  }

  return Array.from(shelves.values())
    .filter((shelf) => shelf.items.length > 0)
    .map((shelf) => ({
      ...shelf,
      items: shelf.items.some((i) => i.episodeNumber !== undefined)
        ? sortEpisodesNaturally(shelf.items)
        : shelf.items,
    }))
    .sort((a, b) => {
      if (b.items.length !== a.items.length) return b.items.length - a.items.length;
      return a.name.localeCompare(b.name);
    });
}

/**
 * Groups strictly separated CategoryShelves under each saved website source,
 * preserving the user's saved website order (Website 1, Website 2, Website 3).
 */
export function groupShelvesBySource(
  sources: SavedWebsiteSource[],
  shelves: CategoryShelf[]
): SourceShelfGroup[] {
  const bySource = new Map<string, CategoryShelf[]>();

  for (const shelf of shelves) {
    const key = shelf.sourceId || 'default';
    const bucket = bySource.get(key);
    if (bucket) {
      bucket.push(shelf);
    } else {
      bySource.set(key, [shelf]);
    }
  }

  const groups: SourceShelfGroup[] = [];
  const emitted = new Set<string>();

  const pushGroup = (sourceId: string, sourceName: string, hostname: string | undefined, sourceShelves: CategoryShelf[]) => {
    if (sourceShelves.length === 0) return;
    const uniqueVideoIds = new Set<string>();
    for (const s of sourceShelves) {
      for (const item of s.items) uniqueVideoIds.add(item.id);
    }
    groups.push({
      sourceId,
      sourceName,
      hostname,
      videoCount: uniqueVideoIds.size,
      categoryCount: sourceShelves.length,
      shelves: sourceShelves,
    });
  };

  for (const src of sources) {
    const sourceShelves = bySource.get(src.id) || [];
    if (sourceShelves.length > 0) {
      emitted.add(src.id);
      pushGroup(src.id, src.name, src.hostname, sourceShelves);
    }
  }

  for (const [sourceId, sourceShelves] of bySource.entries()) {
    if (emitted.has(sourceId)) continue;
    const inferredName = sourceShelves.find((s) => s.sourceName)?.sourceName || (sourceId === 'default' ? 'Saved Library' : sourceId);
    pushGroup(sourceId, inferredName, undefined, sourceShelves);
  }

  return groups;
}

