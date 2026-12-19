import type { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl } from './safeUrl.ts';

export interface PlayableCandidate {
  url: string;
  format: string;
  label?: string;
}

const HLS_URL_RE = /\.m3u8(?:[?#&]|$)/i;
const BLOCKED_PROXY_MIME_RE = /(?:text\/html|application\/xhtml|image\/svg\+xml|javascript|ecmascript|text\/css|application\/json|application\/pdf)/i;
const ALLOWED_PROXY_MIME_RE = /^(?:video\/|audio\/|application\/vnd\.apple\.mpegurl|application\/x-mpegurl|application\/dash\+xml|application\/mp4|application\/octet-stream|binary\/octet-stream)/i;

export function isHlsStreamUrl(url?: string, format?: string): boolean {
  if (format && format.toLowerCase() === 'hls') return true;
  if (!url) return false;
  return HLS_URL_RE.test(url);
}

export function isUnplayablePageItem(
  media: Pick<MediaItem, 'format' | 'sourceKind' | 'playLinkAttached'> | null | undefined
): boolean {
  if (!media) return true;
  if (media.format === 'page') return true;
  return media.sourceKind === 'catalog' && !media.playLinkAttached;
}

export function isExternalEmbedItem(
  media: Pick<MediaItem, 'format' | 'playMode' | 'sourceKind'> | null | undefined
): boolean {
  if (!media) return false;
  return media.playMode === 'external' || media.format === 'player';
}

export function inferSafeMediaContentType(url: string, rawContentType = ''): string {
  const cleanUrl = (url || '').split(/[?#]/)[0].toLowerCase();
  const baseCt = (rawContentType || '').split(';')[0].trim().toLowerCase();

  if (cleanUrl.endsWith('.m3u8') || baseCt.includes('mpegurl')) {
    return 'application/vnd.apple.mpegurl';
  }
  if (cleanUrl.endsWith('.mpd') || baseCt.includes('dash+xml')) {
    return 'application/dash+xml';
  }
  if (cleanUrl.endsWith('.ts') && (!baseCt || baseCt === 'application/octet-stream' || baseCt === 'text/plain')) {
    return 'video/mp2t';
  }
  if (cleanUrl.endsWith('.webm')) return 'video/webm';
  if (cleanUrl.endsWith('.mov')) return 'video/quicktime';
  if (cleanUrl.endsWith('.ogv')) return 'video/ogg';
  if (cleanUrl.endsWith('.m4s')) return 'video/iso.segment';
  if (cleanUrl.endsWith('.mp3')) return 'audio/mpeg';
  if (cleanUrl.endsWith('.m4a')) return 'audio/mp4';
  if (cleanUrl.endsWith('.aac')) return 'audio/aac';
  if (cleanUrl.endsWith('.ogg') || cleanUrl.endsWith('.opus')) return 'audio/ogg';
  if (cleanUrl.endsWith('.wav')) return 'audio/wav';
  if (baseCt.startsWith('video/') || baseCt.startsWith('audio/')) {
    return baseCt;
  }
  return 'video/mp4';
}

export function isAllowedMediaProxyContentType(
  rawContentType = '',
  targetUrl = ''
): { allowed: boolean; normalizedType: string } {
  const baseCt = (rawContentType || '').split(';')[0].trim().toLowerCase();
  if (baseCt && BLOCKED_PROXY_MIME_RE.test(baseCt)) {
    return { allowed: false, normalizedType: baseCt };
  }

  const cleanUrl = (targetUrl || '').split(/[?#]/)[0].toLowerCase();
  const hasMediaExt = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|ts|m4s|mp3|m4a|wav|aac|flac|opus)(?:[?#]|$)/i.test(
    cleanUrl
  );

  // Some misconfigured HLS/video CDNs return text/plain for .m3u8 playlists or empty content-type for video
  if (!baseCt || ALLOWED_PROXY_MIME_RE.test(baseCt) || (baseCt === 'text/plain' && (cleanUrl.endsWith('.m3u8') || hasMediaExt))) {
    if (!baseCt && !hasMediaExt) {
      return { allowed: false, normalizedType: 'unknown' };
    }
    if (baseCt === 'application/octet-stream' && !hasMediaExt && !/\.(?:mp4|m3u8|webm|ts)/i.test(targetUrl)) {
      return { allowed: true, normalizedType: 'video/mp4' };
    }
    return { allowed: true, normalizedType: inferSafeMediaContentType(targetUrl, baseCt) };
  }

  return { allowed: false, normalizedType: baseCt };
}

/**
 * Collects unique, safe, directly playable candidate URLs in priority order
 * so the player can seamlessly fail over across alternate resolutions or mirrors.
 */
export function collectPlayableFallbackCandidates(
  media: MediaItem | null | undefined,
  preferredUrl?: string,
  playlist: MediaItem[] = []
): PlayableCandidate[] {
  if (!media || isUnplayablePageItem(media) || isExternalEmbedItem(media)) {
    return [];
  }

  const out: PlayableCandidate[] = [];
  const seen = new Set<string>();

  const pushCandidate = (url: string | undefined, format: string | undefined, label?: string) => {
    const safe = getSafeMediaUrl(url);
    if (!safe) return;
    if ((format || '').toLowerCase() === 'page' || (format || '').toLowerCase() === 'player') return;
    const key = safe.split('#')[0];
    if (seen.has(key)) return;
    seen.add(key);
    out.push({
      url: safe,
      format: (format || (isHlsStreamUrl(safe) ? 'hls' : 'mp4')).toLowerCase(),
      label,
    });
  };

  if (preferredUrl) {
    pushCandidate(preferredUrl, isHlsStreamUrl(preferredUrl, media.format) ? 'hls' : media.format, media.qualityLabel || media.resolution);
  }

  pushCandidate(media.streamUrl, media.format, media.qualityLabel || media.resolution);

  if (Array.isArray(media.qualityVariants)) {
    for (const variant of media.qualityVariants) {
      if (!variant || variant.mediaType !== media.mediaType || variant.playMode === 'external') continue;
      pushCandidate(variant.streamUrl, variant.format, variant.qualityLabel || variant.resolution);
    }
  }

  const stripRes = (s: string) =>
    s
      .toLowerCase()
      .replace(/\b(?:4k|uhd|2160p|2k|qhd|1440p|fhd|1080p|720p|480p|360p|hd|sd)\b/g, '')
      .trim();
  const baseTitle = stripRes(media.title || '');
  if (baseTitle.length >= 4) {
    for (const item of playlist) {
      if (
        !item ||
        item.id === media.id ||
        item.mediaType !== media.mediaType ||
        isUnplayablePageItem(item) ||
        isExternalEmbedItem(item)
      ) {
        continue;
      }
      if (stripRes(item.title || '') === baseTitle) {
        pushCandidate(item.streamUrl, item.format, item.qualityLabel || item.resolution);
      }
    }
  }

  return out;
}

/**
 * Rewrites URI lines and tag URI="..." attributes inside an M3U8 playlist
 * to absolute safe HTTP(S) proxy URLs so CORS-blocked HLS manifests and segments play cleanly.
 */
export function rewriteHlsManifestForProxy(
  manifestText: string,
  manifestUrl: string,
  refOriginUrl: string,
  buildProxyHref: (targetUrl: string, refUrl: string) => string
): string {
  if (!manifestText || typeof manifestText !== 'string') return manifestText;

  const toProxied = (rawUri: string): string => {
    const trimmed = rawUri.trim();
    if (!trimmed) return rawUri;
    try {
      const resolved = new URL(trimmed, manifestUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
        return rawUri;
      }
      return buildProxyHref(resolved.toString(), refOriginUrl);
    } catch {
      return rawUri;
    }
  };

  return manifestText
    .split(/\r?\n/)
    .map((line) => {
      const trimmed = line.trim();
      if (!trimmed) return line;
      if (trimmed.startsWith('#')) {
        // Rewrite URI="..." inside #EXT-X-KEY, #EXT-X-MAP, #EXT-X-MEDIA, #EXT-X-I-FRAME-STREAM-INF, etc.
        return line.replace(/URI="([^"]+)"/gi, (_m, uri: string) => `URI="${toProxied(uri)}"`);
      }
      return toProxied(trimmed);
    })
    .join('\n');
}
