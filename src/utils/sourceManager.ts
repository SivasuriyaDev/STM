import { CategoryShelf, MediaItem, SavedWebsiteSource, SiteCategory, SourceShelfGroup } from '../types/index.ts';

export const MAX_SAVED_SOURCES = 3;

export function toCategorySlug(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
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

/**
 * Merges incoming video items into existing library, deduping by streamUrl (ignoring #hash).
 */
export function dedupeVideoItems(existing: MediaItem[], incoming: MediaItem[]): MediaItem[] {
  const byKey = new Map<string, MediaItem>();
  const makeKey = (url: string) => (url || '').split('#')[0].trim();

  for (const item of filterVideoOnlyItems(existing)) {
    const key = makeKey(item.streamUrl);
    if (key) byKey.set(key, item);
  }
  for (const item of filterVideoOnlyItems(incoming)) {
    const key = makeKey(item.streamUrl);
    if (!key) continue;
    const prev = byKey.get(key);
    if (!prev) {
      byKey.set(key, item);
    } else {
      // Keep richer metadata (thumbnail / previewVideoUrl / siteCategory / resolved direct mp4 over catalog card)
      const incomingUpgradesSource = prev.sourceKind === 'catalog' && item.sourceKind !== 'catalog';
      if (incomingUpgradesSource) {
        byKey.set(key, {
          ...prev,
          ...item,
          thumbnail: item.thumbnail || prev.thumbnail,
          backdrop: item.backdrop || prev.backdrop || item.thumbnail || prev.thumbnail,
          previewVideoUrl: item.previewVideoUrl || prev.previewVideoUrl,
          description: item.description || prev.description,
          siteCategory: item.siteCategory || prev.siteCategory,
          siteCategoryUrl: item.siteCategoryUrl || prev.siteCategoryUrl,
          sourceId: item.sourceId || prev.sourceId,
          sourceName: item.sourceName || prev.sourceName,
        });
      } else {
        const needsEnrich =
          (!prev.thumbnail && Boolean(item.thumbnail)) ||
          (!prev.previewVideoUrl && Boolean(item.previewVideoUrl)) ||
          (!prev.siteCategory && Boolean(item.siteCategory)) ||
          (!prev.description && Boolean(item.description));
        if (needsEnrich) {
          byKey.set(key, {
            ...prev,
            thumbnail: prev.thumbnail || item.thumbnail,
            backdrop: prev.backdrop || item.backdrop || prev.thumbnail || item.thumbnail,
            previewVideoUrl: prev.previewVideoUrl || item.previewVideoUrl,
            description: prev.description || item.description,
            siteCategory: prev.siteCategory || item.siteCategory,
            siteCategoryUrl: prev.siteCategoryUrl || item.siteCategoryUrl,
            sourceId: prev.sourceId || item.sourceId,
            sourceName: prev.sourceName || item.sourceName,
          });
        }
      }
    }
  }

  return Array.from(byKey.values());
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
 * Selects every discovered category URL that hasn't been crawled yet so all categories
 * can be loaded automatically into OTT rows.
 */
export function planCategoryUrlsToAutoLoad(
  categories: SiteCategory[],
  alreadyVisitedUrls: string[],
  maxCategories = 10
): SiteCategory[] {
  const visited = new Set(alreadyVisitedUrls.map(normalizeUrlKey));
  const queued = new Set<string>();
  const planned: SiteCategory[] = [];

  for (const cat of categories) {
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
 * Groups video-only items by discovered website category for Prime/Hotstar OTT rows.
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
      (item.category || '').toLowerCase().includes(q) ||
      (item.sourceName || '').toLowerCase().includes(q) ||
      (item.description || '').toLowerCase().includes(q)
    );
  });

  const shelves = new Map<string, CategoryShelf>();
  const makeShelfKey = (sourceId: string | undefined, slug: string) =>
    `${(sourceId || 'default').toLowerCase()}::${slug}`;

  // Seed metadata from discovered categories (strictly scoped per website sourceId)
  for (const cat of categories) {
    if (sourceFilterId !== 'all' && cat.sourceId && cat.sourceId !== sourceFilterId) continue;
    const slug = toCategorySlug(cat.name || cat.slug);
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
    }
  }

  for (const item of filteredVideos) {
    const label = item.siteCategory?.trim() || item.category || 'Featured Videos';
    const slug = toCategorySlug(label);
    if (!slug) continue;
    const key = makeShelfKey(item.sourceId, slug);
    const existing = shelves.get(key);
    if (existing) {
      existing.items.push(item);
    } else {
      shelves.set(key, {
        key,
        slug,
        name: label,
        url: item.siteCategoryUrl || '',
        source: item.siteCategory ? 'section' : 'nav',
        sourceId: item.sourceId,
        sourceName: item.sourceName,
        items: [item],
      });
    }
  }

  return Array.from(shelves.values())
    .filter((shelf) => shelf.items.length > 0)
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

