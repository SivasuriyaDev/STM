import type { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl } from './safeUrl.ts';

export interface PlayableCandidate {
  url: string;
  format: string;
  label?: string;
}

export type PlaybackEngineKind = 'html5' | 'hls' | 'dash' | 'mpegts' | 'transcode';

export type SniffedMediaKind =
  | 'hls'
  | 'dash'
  | 'mp4'
  | 'webm'
  | 'mkv'
  | 'flv'
  | 'mpegts'
  | 'avi'
  | 'ogg'
  | 'wmv'
  | 'html'
  | 'unknown';

export interface SniffedStreamResult {
  kind: SniffedMediaKind;
  mimeType: string;
}

const HLS_URL_RE = /\.m3u8(?:[?#&]|$)/i;
const MPEGTS_OR_FLV_URL_RE = /\.(?:flv|ts|m2ts|mts)(?:[?#&]|$)/i;
const LEGACY_CONTAINER_URL_RE = /\.(?:mkv|avi|wmv|mpeg|mpg|vob|3gp|rmvb|asf|divx)(?:[?#&]|$)/i;
const BLOCKED_PROXY_MIME_RE = /(?:text\/html|application\/xhtml|image\/svg\+xml|javascript|ecmascript|text\/css|application\/json|application\/pdf)/i;
const ALLOWED_PROXY_MIME_RE = /^(?:video\/|audio\/|application\/vnd\.apple\.mpegurl|application\/x-mpegurl|application\/dash\+xml|application\/mp4|application\/octet-stream|binary\/octet-stream)/i;

const EXTENDED_MEDIA_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|ts|m2ts|mts|m4s|flv|avi|wmv|mpeg|mpg|vob|3gp|rmvb|asf|divx|mp3|m4a|wav|aac|flac|opus)(?:[?#]|$)/i;

const MPEGTS_OR_FLV_FORMATS = new Set(['flv', 'ts', 'm2ts', 'mts', 'mpegts']);
const LEGACY_CONTAINER_FORMATS = new Set(['mkv', 'avi', 'wmv', 'mpeg', 'mpg', 'vob', '3gp', 'rmvb', 'asf', 'divx']);

export function isHlsStreamUrl(url?: string, format?: string): boolean {
  if (format && format.toLowerCase() === 'hls') return true;
  if (!url) return false;
  return HLS_URL_RE.test(url);
}

export function isMpegTsOrFlvStreamUrl(url?: string, format?: string): boolean {
  const fmt = (format || '').trim().toLowerCase();
  if (fmt && MPEGTS_OR_FLV_FORMATS.has(fmt)) return true;
  if (!url) return false;
  // Ignore HLS segments if caller explicitly marked format as hls
  if (fmt === 'hls' || HLS_URL_RE.test(url)) return false;
  return MPEGTS_OR_FLV_URL_RE.test(url.split(/[?#]/)[0]);
}

export function isLegacyContainerUrl(url?: string, format?: string): boolean {
  const fmt = (format || '').trim().toLowerCase();
  if (fmt && LEGACY_CONTAINER_FORMATS.has(fmt)) return true;
  if (!url) return false;
  return LEGACY_CONTAINER_URL_RE.test(url.split(/[?#]/)[0]);
}

/**
 * Pure magic-byte sniffer for raw video/manifest streams.
 * Detects disguised HLS/DASH playlists, FLV, MPEG-TS, MP4/MOV, WebM, MKV, AVI, OGG, WMV,
 * and rejects HTML error pages served with misleading Content-Type headers.
 */
export function sniffMediaStreamFormat(rawBytes: Uint8Array): SniffedStreamResult {
  if (!rawBytes || rawBytes.length === 0) {
    return { kind: 'unknown', mimeType: '' };
  }

  // Decode safe ASCII prefix for text-based manifests & HTML detection
  const prefixLen = Math.min(rawBytes.length, 512);
  let asciiPrefix = '';
  for (let i = 0; i < prefixLen; i++) {
    asciiPrefix += String.fromCharCode(rawBytes[i]);
  }
  const trimmedText = asciiPrefix.replace(/^\uFEFF/, '').trimStart();
  const lowerPrefix = trimmedText.slice(0, 256).toLowerCase();

  // Text manifests
  if (trimmedText.startsWith('#EXTM3U')) {
    return { kind: 'hls', mimeType: 'application/vnd.apple.mpegurl' };
  }
  if (lowerPrefix.startsWith('<mpd') || (lowerPrefix.startsWith('<?xml') && trimmedText.toLowerCase().includes('<mpd'))) {
    return { kind: 'dash', mimeType: 'application/dash+xml' };
  }

  // HTML / JSON / SVG pages masquerading as video streams
  if (
    lowerPrefix.startsWith('<!doctype html') ||
    lowerPrefix.startsWith('<html') ||
    lowerPrefix.startsWith('<head') ||
    lowerPrefix.startsWith('<body') ||
    lowerPrefix.startsWith('<script') ||
    lowerPrefix.startsWith('<svg')
  ) {
    return { kind: 'html', mimeType: 'text/html' };
  }

  // FLV: "FLV\x01"
  if (
    rawBytes.length >= 4 &&
    rawBytes[0] === 0x46 &&
    rawBytes[1] === 0x4c &&
    rawBytes[2] === 0x56 &&
    rawBytes[3] === 0x01
  ) {
    return { kind: 'flv', mimeType: 'video/x-flv' };
  }

  // ISO BMFF (MP4 / M4V / MOV / 3GP): "ftyp" at byte offset 4
  if (
    rawBytes.length >= 8 &&
    rawBytes[4] === 0x66 &&
    rawBytes[5] === 0x74 &&
    rawBytes[6] === 0x79 &&
    rawBytes[7] === 0x70
  ) {
    const brand =
      rawBytes.length >= 12
        ? String.fromCharCode(rawBytes[8], rawBytes[9], rawBytes[10], rawBytes[11]).toLowerCase()
        : '';
    if (brand.startsWith('qt')) {
      return { kind: 'mp4', mimeType: 'video/quicktime' };
    }
    return { kind: 'mp4', mimeType: 'video/mp4' };
  }

  // EBML (WebM / Matroska MKV): 0x1A 0x45 0xDF 0xA3
  if (
    rawBytes.length >= 4 &&
    rawBytes[0] === 0x1a &&
    rawBytes[1] === 0x45 &&
    rawBytes[2] === 0xdf &&
    rawBytes[3] === 0xa3
  ) {
    const headerScan = asciiPrefix.slice(0, 128).toLowerCase();
    if (headerScan.includes('webm')) {
      return { kind: 'webm', mimeType: 'video/webm' };
    }
    return { kind: 'mkv', mimeType: 'video/x-matroska' };
  }

  // AVI: "RIFF" + size + "AVI "
  if (
    rawBytes.length >= 12 &&
    rawBytes[0] === 0x52 &&
    rawBytes[1] === 0x49 &&
    rawBytes[2] === 0x46 &&
    rawBytes[3] === 0x46 &&
    rawBytes[8] === 0x41 &&
    rawBytes[9] === 0x56 &&
    rawBytes[10] === 0x49 &&
    rawBytes[11] === 0x20
  ) {
    return { kind: 'avi', mimeType: 'video/x-msvideo' };
  }

  // Ogg / OGV: "OggS"
  if (
    rawBytes.length >= 4 &&
    rawBytes[0] === 0x4f &&
    rawBytes[1] === 0x67 &&
    rawBytes[2] === 0x67 &&
    rawBytes[3] === 0x53
  ) {
    return { kind: 'ogg', mimeType: 'video/ogg' };
  }

  // ASF / WMV GUID: 30 26 B2 75 8E 66 CF 11
  if (
    rawBytes.length >= 8 &&
    rawBytes[0] === 0x30 &&
    rawBytes[1] === 0x26 &&
    rawBytes[2] === 0xb2 &&
    rawBytes[3] === 0x75 &&
    rawBytes[4] === 0x8e &&
    rawBytes[5] === 0x66 &&
    rawBytes[6] === 0xcf &&
    rawBytes[7] === 0x11
  ) {
    return { kind: 'wmv', mimeType: 'video/x-ms-wmv' };
  }

  // MPEG-TS: sync byte 0x47 every 188 bytes (or 192 bytes for M2TS)
  if (rawBytes[0] === 0x47) {
    if (
      (rawBytes.length >= 377 && rawBytes[188] === 0x47 && rawBytes[376] === 0x47) ||
      (rawBytes.length >= 189 && rawBytes.length < 377 && rawBytes[188] === 0x47)
    ) {
      return { kind: 'mpegts', mimeType: 'video/mp2t' };
    }
  }
  if (rawBytes.length >= 389 && rawBytes[4] === 0x47 && rawBytes[196] === 0x47 && rawBytes[388] === 0x47) {
    return { kind: 'mpegts', mimeType: 'video/mp2t' };
  }

  return { kind: 'unknown', mimeType: '' };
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
  if (
    (cleanUrl.endsWith('.ts') || cleanUrl.endsWith('.m2ts') || cleanUrl.endsWith('.mts')) &&
    (!baseCt || baseCt === 'application/octet-stream' || baseCt === 'binary/octet-stream' || baseCt === 'text/plain')
  ) {
    return 'video/mp2t';
  }
  if (cleanUrl.endsWith('.webm')) return 'video/webm';
  if (cleanUrl.endsWith('.mkv')) return 'video/x-matroska';
  if (cleanUrl.endsWith('.mov')) return 'video/quicktime';
  if (cleanUrl.endsWith('.flv')) return 'video/x-flv';
  if (cleanUrl.endsWith('.avi') || cleanUrl.endsWith('.divx')) return 'video/x-msvideo';
  if (cleanUrl.endsWith('.wmv') || cleanUrl.endsWith('.asf')) return 'video/x-ms-wmv';
  if (cleanUrl.endsWith('.3gp')) return 'video/3gpp';
  if (cleanUrl.endsWith('.mpeg') || cleanUrl.endsWith('.mpg') || cleanUrl.endsWith('.vob')) return 'video/mpeg';
  if (cleanUrl.endsWith('.ogv')) return 'video/ogg';
  if (cleanUrl.endsWith('.m4s')) return 'video/iso.segment';
  if (cleanUrl.endsWith('.mp3')) return 'audio/mpeg';
  if (cleanUrl.endsWith('.m4a')) return 'audio/mp4';
  if (cleanUrl.endsWith('.aac')) return 'audio/aac';
  if (cleanUrl.endsWith('.ogg') || cleanUrl.endsWith('.opus')) return 'audio/ogg';
  if (cleanUrl.endsWith('.wav')) return 'audio/wav';
  if (cleanUrl.endsWith('.flac')) return 'audio/flac';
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
  const hasMediaExt = EXTENDED_MEDIA_EXT_RE.test(cleanUrl);

  // Some misconfigured HLS/video CDNs return text/plain for .m3u8 playlists or empty content-type for video
  if (
    !baseCt ||
    ALLOWED_PROXY_MIME_RE.test(baseCt) ||
    (baseCt === 'text/plain' && (cleanUrl.endsWith('.m3u8') || cleanUrl.endsWith('.mpd') || hasMediaExt))
  ) {
    if (!baseCt && !hasMediaExt) {
      return { allowed: false, normalizedType: 'unknown' };
    }
    if (
      (baseCt === 'application/octet-stream' || baseCt === 'binary/octet-stream') &&
      !hasMediaExt &&
      !EXTENDED_MEDIA_EXT_RE.test(targetUrl)
    ) {
      return { allowed: true, normalizedType: 'video/mp4' };
    }
    return { allowed: true, normalizedType: inferSafeMediaContentType(targetUrl, baseCt) };
  }

  return { allowed: false, normalizedType: baseCt };
}

export interface RecoveryPlannerInput {
  activeEngine: PlaybackEngineKind;
  useProxy: boolean;
  hasDrm: boolean;
  isHlsOrDash: boolean;
  canUseProxy: boolean;
  canUseTranscode: boolean;
  canUseHls: boolean;
  canUseMpegTs: boolean;
  triedEngines: ReadonlySet<PlaybackEngineKind>;
  candidateIdx: number;
  totalCandidates: number;
  errCode?: number;
}

export type RecoveryPlannerAction =
  | { kind: 'proxy' }
  | { kind: 'engine'; engine: PlaybackEngineKind; useProxy?: boolean }
  | { kind: 'next-candidate' }
  | { kind: 'error' };

/**
 * Deterministic multi-engine fallback planner when a stream fails before or during playback:
 * 1) Proxy (fixes CORS/Referer/hotlink/Range/Content-Type and sniffs magic bytes)
 * 2) Alternate MSE engines (HLS for extensionless playlists, MPEG-TS/FLV for broadcast streams)
 * 3) Server-side FFmpeg compatibility transcode (MKV/AVI/WMV/HEVC/AC3/DTS/ProRes -> H.264/AAC fMP4)
 * 4) Next mirror/resolution candidate
 * 5) Honest error state
 */
export function selectFallbackRecoveryStep(input: RecoveryPlannerInput): RecoveryPlannerAction {
  const {
    activeEngine,
    useProxy,
    hasDrm,
    isHlsOrDash,
    canUseProxy,
    canUseTranscode,
    canUseHls,
    canUseMpegTs,
    triedEngines,
    candidateIdx,
    totalCandidates,
    errCode,
  } = input;

  // Never transcode DRM-protected streams
  const allowTranscode = canUseTranscode && !hasDrm && !isHlsOrDash && activeEngine !== 'transcode';

  // Step 1: Try proxy first (also unlocks Referer headers & sniffing)
  if (!useProxy && canUseProxy && activeEngine !== 'transcode') {
    return { kind: 'proxy' };
  }

  // Step 2: Try HLS engine if direct HTML5 hit format/decode error (extensionless .m3u8)
  if (
    activeEngine === 'html5' &&
    canUseHls &&
    !triedEngines.has('hls') &&
    (errCode === 4 || errCode === 3)
  ) {
    return { kind: 'engine', engine: 'hls', useProxy: canUseProxy };
  }

  // Step 3: Try MPEG-TS/FLV engine if direct/HLS failed with format error
  if (
    (activeEngine === 'html5' || activeEngine === 'hls') &&
    canUseMpegTs &&
    !triedEngines.has('mpegts') &&
    (errCode === 4 || errCode === 3)
  ) {
    return { kind: 'engine', engine: 'mpegts', useProxy: canUseProxy };
  }

  // Step 4: Try server-side FFmpeg compatibility transcode (handles MKV/AVI/WMV/HEVC/AC3/DTS/etc.)
  if (allowTranscode && !triedEngines.has('transcode')) {
    return { kind: 'engine', engine: 'transcode', useProxy: false };
  }

  // Step 5: Advance to alternate mirror / quality variant
  if (candidateIdx + 1 < totalCandidates) {
    return { kind: 'next-candidate' };
  }

  return { kind: 'error' };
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
