import { MediaItem, ScraperConfig } from '../types/index.ts';

export const SCRAPER_CONFIG_STORAGE_KEY = 'securestream_github_scraper_config_v1';

export function sanitizeStoredScraperConfig(raw: unknown): ScraperConfig | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.name !== 'string' || !obj.name.trim()) return null;
  if (!obj.selectors || typeof obj.selectors !== 'object' || Array.isArray(obj.selectors)) {
    return null;
  }

  const sel = obj.selectors as Record<string, unknown>;
  const strOrUndef = (v: unknown, max = 256): string | undefined =>
    typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : undefined;

  const allowedDomains = Array.isArray(obj.allowedDomains)
    ? obj.allowedDomains
        .filter((d): d is string => typeof d === 'string' && /^[a-zA-Z0-9.-]{1,253}$/.test(d.trim()))
        .map((d) => d.trim().toLowerCase())
        .slice(0, 50)
    : undefined;

  const categoryRules = Array.isArray(obj.categoryRules)
    ? obj.categoryRules
        .filter(
          (r): r is { keyword: string; category: MediaItem['category'] } =>
            Boolean(
              r &&
                typeof r === 'object' &&
                typeof (r as Record<string, unknown>).keyword === 'string' &&
                (r as Record<string, unknown>).keyword &&
                typeof (r as Record<string, unknown>).category === 'string'
            )
        )
        .slice(0, 50)
        .map((r) => ({
          keyword: r.keyword.trim().slice(0, 64),
          category: r.category,
        }))
        .filter((r) => r.keyword.length > 0)
    : undefined;

  const ext =
    obj.extractors && typeof obj.extractors === 'object' && !Array.isArray(obj.extractors)
      ? (obj.extractors as Record<string, unknown>)
      : {};

  return {
    name: obj.name.trim().slice(0, 80),
    version: strOrUndef(obj.version, 32) || '1.0.0',
    description: typeof obj.description === 'string' ? obj.description.trim().slice(0, 500) : '',
    allowedDomains: allowedDomains && allowedDomains.length > 0 ? allowedDomains : undefined,
    selectors: {
      videoSelector: strOrUndef(sel.videoSelector),
      audioSelector: strOrUndef(sel.audioSelector),
      titleSelector: strOrUndef(sel.titleSelector),
      descriptionSelector: strOrUndef(sel.descriptionSelector),
      thumbnailSelector: strOrUndef(sel.thumbnailSelector),
      durationSelector: strOrUndef(sel.durationSelector),
    },
    extractors: {
      srcAttribute: strOrUndef(ext.srcAttribute, 32) || 'src',
      posterAttribute: strOrUndef(ext.posterAttribute, 32) || 'poster',
    },
    categoryRules: categoryRules && categoryRules.length > 0 ? categoryRules : undefined,
    rateLimit:
      typeof obj.rateLimit === 'number' && Number.isFinite(obj.rateLimit)
        ? Math.max(1, Math.min(60, Math.round(obj.rateLimit)))
        : 30,
    timeoutMs:
      typeof obj.timeoutMs === 'number' && Number.isFinite(obj.timeoutMs)
        ? Math.max(1000, Math.min(10000, Math.round(obj.timeoutMs)))
        : 6000,
    checksum: typeof obj.checksum === 'string' && /^[a-f0-9]{64}$/i.test(obj.checksum) ? obj.checksum : undefined,
  };
}

export function loadStoredScraperConfig(): ScraperConfig | null {
  try {
    const raw = localStorage.getItem(SCRAPER_CONFIG_STORAGE_KEY);
    if (!raw) return null;
    return sanitizeStoredScraperConfig(JSON.parse(raw));
  } catch {
    return null;
  }
}

export function saveStoredScraperConfig(config: ScraperConfig | null): void {
  try {
    if (!config) {
      localStorage.removeItem(SCRAPER_CONFIG_STORAGE_KEY);
      return;
    }
    const clean = sanitizeStoredScraperConfig(config);
    if (!clean) {
      localStorage.removeItem(SCRAPER_CONFIG_STORAGE_KEY);
      return;
    }
    localStorage.setItem(SCRAPER_CONFIG_STORAGE_KEY, JSON.stringify(clean));
  } catch {
    // Ignore storage errors
  }
}

export function getEffectiveScraperTimeoutMs(config?: ScraperConfig | null, fallback = 5500): number {
  const raw = config?.timeoutMs;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return Math.max(1500, Math.min(10000, Math.round(raw)));
  }
  return fallback;
}

export function isSourceAllowedByConfig(url: string, config?: ScraperConfig | null): boolean {
  const allowed = config?.allowedDomains;
  if (!allowed || allowed.length === 0) return true;
  try {
    const host = new URL(url).hostname.toLowerCase().replace(/^www\./, '');
    return allowed.some((entry) => {
      const clean = entry.toLowerCase().replace(/^www\./, '').replace(/^\.+/, '');
      return host === clean || host.endsWith(`.${clean}`);
    });
  } catch {
    return false;
  }
}

/**
 * Applies keyword-based categoryRules from a validated GitHub ScraperConfig to extracted MediaItems.
 */
export function applyCategoryRulesToItems(items: MediaItem[], config?: ScraperConfig | null): MediaItem[] {
  const rules = config?.categoryRules;
  if (!rules || rules.length === 0 || items.length === 0) return items;

  const normalizedRules = rules
    .map((r) => ({ keyword: r.keyword.trim().toLowerCase(), category: r.category }))
    .filter((r) => r.keyword.length > 0);
  if (normalizedRules.length === 0) return items;

  let anyChanged = false;
  const next = items.map((item) => {
    const haystack = [
      item.title,
      item.description,
      item.siteCategory,
      ...(item.siteCategories || []),
      ...(item.tags || []),
      item.streamUrl,
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();

    for (const rule of normalizedRules) {
      if (haystack.includes(rule.keyword)) {
        if (item.category !== rule.category) {
          anyChanged = true;
          return { ...item, category: rule.category };
        }
        return item;
      }
    }
    return item;
  });

  return anyChanged ? next : items;
}
