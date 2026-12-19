import type { MediaItem } from '../types/index.ts';

export interface ParsedEpisodeInfo {
  isEpisode: boolean;
  seriesKey?: string;
  seriesTitle?: string;
  seasonNumber?: number;
  episodeNumber?: number;
  episodeLabel?: string;
}

export interface SeriesGroup {
  seriesKey: string;
  seriesTitle: string;
  sourceId?: string;
  sourceName?: string;
  siteCategory?: string;
  thumbnail: string;
  previewVideoUrl?: string;
  episodes: MediaItem[];
  episodeCount: number;
  playReadyCount: number;
}

export interface SeriesPlaybackContext {
  isSeries: boolean;
  seriesTitle: string;
  episodes: MediaItem[];
  currentIndex: number;
  prevEpisode: MediaItem | null;
  nextEpisode: MediaItem | null;
}

const SEASON_EPISODE_RE = /\bS(?:eason)?\s*0*(\d{1,2})\s*[.\-_xX:\s]*E(?:p(?:isode)?)?\s*0*(\d{1,4})\b/i;
const X_SEASON_EPISODE_RE = /(?:^|[^a-z0-9])0*(\d{1,2})[xX]0*(\d{1,4})(?:[^a-z0-9]|$)/;
const EXPLICIT_EPISODE_RE = /\b(?:episode|episodes|ep\.?|epsiode|part|pt\.?|chapter|ch\.?|epi\.?)\s*#?\s*0*(\d{1,4})\b/i;
const COMPACT_E_PREFIX_RE = /(?:^|[\s\-_|([])E0*(\d{1,4})(?:\b|$)/i;
const TRAILING_EP_NUM_RE = /^(.*?)\s*(?:[-–—:|#]+|\bep\.?)\s*0*(\d{1,4})(?:\s*(?:of\s*\d+|4k|2160p|1080p|720p|480p|hd|fhd|uhd|sub|dub|eng|tam|hin|hindi|tamil|malayalam|telugu|\.[a-z0-9]{2,4}))*\s*$/i;
const BARE_NUMBER_RE = /^0*(\d{1,4})$/;

const URL_SEASON_EP_RE = /(?:^|[\/_\-.?&=])s(?:eason)?[-_]?0*(\d{1,2})[-_.]?e(?:p(?:isode)?)?[-_]?0*(\d{1,4})(?:[\/_\-.?&#]|$)/i;
const URL_SEASON_PATH_RE = /\/season[-_]?0*(\d{1,2})\/(?:episode|ep|e)[-_]?0*(\d{1,4})(?:[\/.?#]|$)/i;
const URL_EPISODE_RE = /(?:\/(?:episode|ep|part|chapter)[-_.]?0*(\d{1,4})(?:[\/.?#-]|$)|[?&](?:ep|episode|e|part)=0*(\d{1,4})(?:&|$))/i;
const URL_SERIES_SLUG_RE = /\/(?:series|show|shows|tv|tv-shows|drama|anime|web-series|seasons?|watch|title|movie)\/([a-z0-9][a-z0-9_-]{1,80})(?:\/|$)/i;

const EPISODE_CONTEXT_HINT_RE = /\b(?:episode|episodes|ep-list|episode-list|season|seasons|series|show|anime|chapter|chapters|part|parts|playlist)\b/i;
const QUALITY_SUFFIX_STRIP_RE = /\b(?:2160p|4k|uhd|1440p|1080p|720p|480p|360p|240p|fhd|hd|sd|bluray|web-dl|webrip|hdtv|x264|x265|hevc|aac|esub|multi|dual\s*audio)\b/gi;
const PAGINATION_FALSE_POSITIVE_RE = /(?:[?&](?:page|paged|pg|p)=\d+|\/(?:page|pg|pages)[/-]?\d+(?:\/|$))/i;

export function slugifySeriesKey(input: string): string {
  return (input || '')
    .toLowerCase()
    .replace(/&/g, ' and ')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 72);
}

function cleanSeriesTitleCandidate(raw: string): string {
  return (raw || '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\.[a-z0-9]{2,4}$/i, '')
    .replace(SEASON_EPISODE_RE, ' ')
    .replace(X_SEASON_EPISODE_RE, ' ')
    .replace(EXPLICIT_EPISODE_RE, ' ')
    .replace(QUALITY_SUFFIX_STRIP_RE, ' ')
    .replace(/\b(?:season|series)\s*0*\d{1,2}\b/gi, ' ')
    .replace(/\(\s*\)|\[\s*\]/g, ' ')
    .replace(/^[\s\-–—:|/]+|[\s\-–—:|/]+$/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function deriveSeriesNameFromUrl(url: string): string {
  if (!url) return '';
  try {
    const parsed = new URL(url, 'https://placeholder.invalid');
    const slugMatch = URL_SERIES_SLUG_RE.exec(parsed.pathname);
    if (slugMatch && slugMatch[1]) {
      const cleaned = slugMatch[1]
        .replace(/[-_](?:season|s)\d+.*$/i, '')
        .replace(/[-_](?:episode|ep|e)\d+.*$/i, '')
        .replace(/[-_]+/g, ' ')
        .trim();
      if (cleaned.length >= 2 && !/^\d+$/.test(cleaned)) {
        return cleaned.replace(/\b\w/g, (c) => c.toUpperCase());
      }
    }
    const parts = parsed.pathname.split('/').filter(Boolean);
    for (let i = parts.length - 1; i >= 0; i--) {
      const p = parts[i];
      if (!p || /^(?:watch|video|videos|play|episode|episodes|season|s\d+|ep?\d+|\d+)$/i.test(p)) continue;
      const cleaned = cleanSeriesTitleCandidate(p.replace(/[-_]+/g, ' '));
      if (cleaned.length >= 2 && !/^\d+$/.test(cleaned)) {
        return cleaned.replace(/\b\w/g, (c) => c.toUpperCase());
      }
    }
  } catch {
    // Ignore malformed URL
  }
  return '';
}

export function formatEpisodeBadgeLabel(seasonNumber?: number, episodeNumber?: number): string | undefined {
  if (typeof episodeNumber === 'number' && Number.isFinite(episodeNumber) && episodeNumber >= 0) {
    if (typeof seasonNumber === 'number' && Number.isFinite(seasonNumber) && seasonNumber > 0) {
      return `S${seasonNumber} · Ep ${episodeNumber}`;
    }
    return `Episode ${episodeNumber}`;
  }
  if (typeof seasonNumber === 'number' && Number.isFinite(seasonNumber) && seasonNumber > 0) {
    return `Season ${seasonNumber}`;
  }
  return undefined;
}

/**
 * Extracts normalized series identity, season number, and episode number from a title, URL, and surrounding section/container context.
 */
export function parseEpisodeMetadata(
  title: string,
  url = '',
  contextText = ''
): ParsedEpisodeInfo {
  const safeTitle = (title || '').trim();
  const safeUrl = (url || '').trim();
  const safeContext = (contextText || '').trim();

  if (safeUrl && PAGINATION_FALSE_POSITIVE_RE.test(safeUrl) && !URL_EPISODE_RE.test(safeUrl) && !URL_SEASON_EP_RE.test(safeUrl)) {
    return { isEpisode: false };
  }

  let seasonNumber: number | undefined;
  let episodeNumber: number | undefined;
  let rawSeriesPart = '';

  const seTitle = SEASON_EPISODE_RE.exec(safeTitle);
  const xTitle = !seTitle ? X_SEASON_EPISODE_RE.exec(safeTitle) : null;
  const expTitle = !seTitle && !xTitle ? EXPLICIT_EPISODE_RE.exec(safeTitle) : null;
  const compTitle = !seTitle && !xTitle && !expTitle ? COMPACT_E_PREFIX_RE.exec(safeTitle) : null;

  if (seTitle) {
    seasonNumber = parseInt(seTitle[1], 10);
    episodeNumber = parseInt(seTitle[2], 10);
    rawSeriesPart = safeTitle.slice(0, seTitle.index);
  } else if (xTitle) {
    seasonNumber = parseInt(xTitle[1], 10);
    episodeNumber = parseInt(xTitle[2], 10);
    rawSeriesPart = safeTitle.slice(0, xTitle.index);
  } else if (expTitle) {
    episodeNumber = parseInt(expTitle[1], 10);
    rawSeriesPart = safeTitle.slice(0, expTitle.index);
    const seasonInTitle = /\bseason\s*0*(\d{1,2})\b/i.exec(safeTitle) || /\bseason\s*0*(\d{1,2})\b/i.exec(safeContext);
    if (seasonInTitle) seasonNumber = parseInt(seasonInTitle[1], 10);
  } else if (compTitle && (EPISODE_CONTEXT_HINT_RE.test(safeContext) || URL_EPISODE_RE.test(safeUrl) || safeTitle.slice(0, compTitle.index).trim().length >= 3)) {
    episodeNumber = parseInt(compTitle[1], 10);
    rawSeriesPart = safeTitle.slice(0, compTitle.index);
  }

  // Fallback to URL patterns for season/episode
  if (episodeNumber === undefined && safeUrl) {
    const uSeasonPath = URL_SEASON_PATH_RE.exec(safeUrl);
    const uSeasonEp = !uSeasonPath ? URL_SEASON_EP_RE.exec(safeUrl) : null;
    const uEp = !uSeasonPath && !uSeasonEp ? URL_EPISODE_RE.exec(safeUrl) : null;

    if (uSeasonPath) {
      seasonNumber = seasonNumber ?? parseInt(uSeasonPath[1], 10);
      episodeNumber = parseInt(uSeasonPath[2], 10);
    } else if (uSeasonEp) {
      seasonNumber = seasonNumber ?? parseInt(uSeasonEp[1], 10);
      episodeNumber = parseInt(uSeasonEp[2], 10);
    } else if (uEp) {
      episodeNumber = parseInt(uEp[1] || uEp[2], 10);
    }
  }

  // Handle numeric episode grid links ("1", "02", "12") or "Show Name - 03" ONLY when context/URL signals episodes
  if (episodeNumber === undefined) {
    const hasEpContext = EPISODE_CONTEXT_HINT_RE.test(safeContext) || EPISODE_CONTEXT_HINT_RE.test(safeUrl);
    const bareMatch = BARE_NUMBER_RE.exec(safeTitle);
    if (bareMatch && hasEpContext) {
      const parsed = parseInt(bareMatch[1], 10);
      if (parsed > 0 && parsed <= 2000) {
        episodeNumber = parsed;
      }
    } else if (hasEpContext) {
      const trailingMatch = TRAILING_EP_NUM_RE.exec(safeTitle);
      if (trailingMatch) {
        const parsed = parseInt(trailingMatch[2], 10);
        // Reject likely release years like 1995-2035 unless explicit ep keyword
        if (parsed > 0 && parsed < 1900) {
          episodeNumber = parsed;
          rawSeriesPart = trailingMatch[1];
        }
      }
    }
  }

  if (episodeNumber === undefined && seasonNumber === undefined) {
    return { isEpisode: false };
  }

  let seriesTitle = cleanSeriesTitleCandidate(rawSeriesPart || safeTitle);
  if (!seriesTitle || /^(?:episode|ep|part|chapter|season|watch|stream|video|full)$/i.test(seriesTitle) || /^\d+$/.test(seriesTitle)) {
    const fromContext = cleanSeriesTitleCandidate(safeContext.replace(EPISODE_CONTEXT_HINT_RE, ' '));
    const fromUrl = deriveSeriesNameFromUrl(safeUrl);
    seriesTitle = fromContext.length >= 2 ? fromContext : fromUrl || 'Series';
  }

  const seriesKey = slugifySeriesKey(seriesTitle);
  return {
    isEpisode: true,
    seriesKey: seriesKey || undefined,
    seriesTitle: seriesTitle || undefined,
    seasonNumber,
    episodeNumber,
    episodeLabel: formatEpisodeBadgeLabel(seasonNumber, episodeNumber),
  };
}

/**
 * Ensures an item has derived episode/series metadata populated even if loaded from legacy storage.
 */
export function ensureItemEpisodeMetadata(item: MediaItem): MediaItem {
  if (item.episodeNumber !== undefined && item.seriesKey && item.seriesTitle) {
    return item.episodeLabel
      ? item
      : { ...item, episodeLabel: formatEpisodeBadgeLabel(item.seasonNumber, item.episodeNumber) };
  }
  const parsed = parseEpisodeMetadata(
    item.title,
    item.detailPageUrl || item.streamUrl,
    item.siteCategory || item.description || ''
  );
  if (!parsed.isEpisode) return item;
  return {
    ...item,
    seriesKey: item.seriesKey || parsed.seriesKey,
    seriesTitle: item.seriesTitle || parsed.seriesTitle,
    seasonNumber: item.seasonNumber ?? parsed.seasonNumber,
    episodeNumber: item.episodeNumber ?? parsed.episodeNumber,
    episodeLabel: item.episodeLabel || parsed.episodeLabel,
  };
}

/**
 * Natural episode ordering: Season ascending -> Episode ascending (1, 2, ..., 10) -> numeric title collation.
 */
export function sortEpisodesNaturally(items: MediaItem[]): MediaItem[] {
  return [...items].sort((a, b) => {
    const epA = ensureItemEpisodeMetadata(a);
    const epB = ensureItemEpisodeMetadata(b);

    const hasNumA = typeof epA.episodeNumber === 'number';
    const hasNumB = typeof epB.episodeNumber === 'number';

    if (hasNumA && hasNumB) {
      const sA = epA.seasonNumber ?? 1;
      const sB = epB.seasonNumber ?? 1;
      if (sA !== sB) return sA - sB;
      if (epA.episodeNumber !== epB.episodeNumber) {
        return (epA.episodeNumber ?? 0) - (epB.episodeNumber ?? 0);
      }
    } else if (hasNumA !== hasNumB) {
      return hasNumA ? -1 : 1;
    }

    return epA.title.localeCompare(epB.title, undefined, { numeric: true, sensitivity: 'base' });
  });
}

/**
 * Groups multi-episode items by normalized seriesKey (+ sourceId) with episodes cleanly arranged Episode 1, Episode 2...
 */
export function groupSeriesAndEpisodes(items: MediaItem[]): {
  seriesGroups: SeriesGroup[];
  standaloneItems: MediaItem[];
} {
  const buckets = new Map<string, { items: MediaItem[]; seriesTitle: string; seriesKey: string }>();
  const rawList = items.map(ensureItemEpisodeMetadata);

  for (const item of rawList) {
    if (item.seriesKey && item.episodeNumber !== undefined) {
      const compositeKey = `${(item.sourceId || 'default').toLowerCase()}::${item.seriesKey}`;
      const existing = buckets.get(compositeKey);
      if (existing) {
        existing.items.push(item);
      } else {
        buckets.set(compositeKey, {
          items: [item],
          seriesKey: item.seriesKey,
          seriesTitle: item.seriesTitle || item.title,
        });
      }
    }
  }

  const seriesGroups: SeriesGroup[] = [];
  const groupedItemIds = new Set<string>();

  for (const bucket of buckets.values()) {
    if (bucket.items.length < 2) continue;
    const sorted = sortEpisodesNaturally(bucket.items);
    for (const ep of sorted) groupedItemIds.add(ep.id);

    const thumbItem = sorted.find((i) => Boolean(i.thumbnail));
    const previewItem = sorted.find((i) => Boolean(i.previewVideoUrl));
    const playReadyCount = sorted.filter((i) => i.sourceKind !== 'catalog' || Boolean(i.playLinkAttached)).length;

    seriesGroups.push({
      seriesKey: bucket.seriesKey,
      seriesTitle: bucket.seriesTitle,
      sourceId: sorted[0]?.sourceId,
      sourceName: sorted[0]?.sourceName,
      siteCategory: sorted[0]?.siteCategory,
      thumbnail: thumbItem?.thumbnail || '',
      previewVideoUrl: previewItem?.previewVideoUrl,
      episodes: sorted,
      episodeCount: sorted.length,
      playReadyCount,
    });
  }

  seriesGroups.sort((a, b) => {
    if (b.episodeCount !== a.episodeCount) return b.episodeCount - a.episodeCount;
    return a.seriesTitle.localeCompare(b.seriesTitle);
  });

  const standaloneItems = rawList.filter((item) => !groupedItemIds.has(item.id));
  return { seriesGroups, standaloneItems };
}

/**
 * Computes ordered episode queue + Prev/Next episode navigation for the currently playing item.
 */
export function getSeriesPlaybackContext(
  media: MediaItem | null | undefined,
  playlist: MediaItem[]
): SeriesPlaybackContext {
  if (!media) {
    return {
      isSeries: false,
      seriesTitle: '',
      episodes: [],
      currentIndex: -1,
      prevEpisode: null,
      nextEpisode: null,
    };
  }

  const enrichedMedia = ensureItemEpisodeMetadata(media);
  const enrichedPlaylist = playlist.map(ensureItemEpisodeMetadata);

  if (enrichedMedia.seriesKey) {
    const matchingSeries = enrichedPlaylist.filter(
      (item) =>
        item.seriesKey === enrichedMedia.seriesKey &&
        (!enrichedMedia.sourceId || !item.sourceId || item.sourceId === enrichedMedia.sourceId)
    );
    const uniqueById = new Map<string, MediaItem>();
    for (const ep of matchingSeries) uniqueById.set(ep.id, ep);
    if (!uniqueById.has(enrichedMedia.id)) uniqueById.set(enrichedMedia.id, enrichedMedia);

    const sortedEpisodes = sortEpisodesNaturally(Array.from(uniqueById.values()));
    if (sortedEpisodes.length >= 2) {
      const currentIndex = sortedEpisodes.findIndex(
        (ep) => ep.id === enrichedMedia.id || ep.streamUrl === enrichedMedia.streamUrl
      );
      return {
        isSeries: true,
        seriesTitle: enrichedMedia.seriesTitle || enrichedMedia.title,
        episodes: sortedEpisodes,
        currentIndex,
        prevEpisode: currentIndex > 0 ? sortedEpisodes[currentIndex - 1] : null,
        nextEpisode: currentIndex >= 0 && currentIndex + 1 < sortedEpisodes.length ? sortedEpisodes[currentIndex + 1] : null,
      };
    }
  }

  const fallbackIndex = enrichedPlaylist.findIndex((item) => item.id === enrichedMedia.id);
  return {
    isSeries: false,
    seriesTitle: enrichedMedia.title,
    episodes: enrichedPlaylist,
    currentIndex: fallbackIndex,
    prevEpisode: fallbackIndex > 0 ? enrichedPlaylist[fallbackIndex - 1] : null,
    nextEpisode: fallbackIndex >= 0 && fallbackIndex + 1 < enrichedPlaylist.length ? enrichedPlaylist[fallbackIndex + 1] : null,
  };
}
