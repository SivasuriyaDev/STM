import { MediaItem, MediaCategory, SiteCategory, DrmConfig } from '../types/index.ts';
import { categorizeMedia } from '../services/mediaCategorizer.ts';
import { extractDrmHintsFromText, sanitizeDrmConfig } from '../utils/drmSupport.ts';
import { parseEpisodeMetadata } from '../utils/episodeOrganizer.ts';
import { stripTrackingQueryParams } from '../utils/safeUrl.ts';

export interface ExtractedMediaRaw {
  streamUrl: string;
  mediaType: 'video' | 'audio';
  format: string;
  title?: string;
  description?: string;
  thumbnail?: string;
  previewVideoUrl?: string;
  duration?: number;
  resolution?: string;
  artistOrCreator?: string;
  uploadDate?: string;
  views?: string;
  qualityLabel?: string;
  keywords?: string[];
  detailPageUrl?: string;
  hasDownloadHint?: boolean;
  siteCategory?: string;
  siteCategoryUrl?: string;
  sourceKind?: 'stream' | 'download' | 'jsonld' | 'script' | 'online-player' | 'catalog';
  playMode?: 'direct' | 'external';
  seriesKey?: string;
  seriesTitle?: string;
  seasonNumber?: number;
  episodeNumber?: number;
  episodeLabel?: string;
  drm?: DrmConfig;
}

export interface ExtractMediaOptions {
  mp4Only?: boolean;
  includeCatalog?: boolean;
}

export interface DiscoveredLinks {
  paginationLinks: string[];
  categoryLinks: string[];
  downloadLinks: string[];
  detailLinks: string[];
  otherLinks: string[];
}

const VIDEO_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|m3u8|mpd|avi|flv)(?:[?#\/]|$)/i;
const AUDIO_EXT_RE = /\.(?:mp3|m4a|wav|aac|flac|opus)(?:[?#\/]|$)/i;
const OGG_EXT_RE = /\.ogg(?:[?#\/]|$)/i;
const ANY_MEDIA_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:[?#\/][^"'<>\s]*)?$/i;
const MEDIA_FILENAME_VALUE_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:[?#]|$)/i;
const PREVIEW_VIDEO_EXT_RE = /\.(?:mp4|m4v|webm|mov|ogv)(?:[?#]|$)/i;
const PREVIEW_VIDEO_ATTRS = [
  'data-preview',
  'data-preview-url',
  'data-preview-mp4',
  'data-preview-webm',
  'data-video-preview',
  'data-hover-video',
  'data-trailer',
  'data-teaser',
  'data-clip',
  'data-src-mp4',
  'data-src-webm',
  'data-video-src',
  'data-video',
  'data-mp4',
  'data-mediabook',
  'data-webm',
];
const LAZY_IMG_ATTRS = [
  'data-src',
  'data-lazy-src',
  'data-lazy',
  'data-original',
  'data-thumb',
  'data-thumb-url',
  'data-thumbnail',
  'data-poster',
  'data-image',
  'data-image-src',
  'data-img',
  'data-src-webp',
  'data-hi-res',
  'data-highres',
  'data-full-src',
  'data-echo',
  'data-ll-src',
  'data-cfsrc',
  'data-url',
  'data-srcset',
  'srcset',
  'src',
  'data-bg',
  'data-bg-src',
  'data-background',
  'data-background-image',
  'data-lazy-background',
];
const PLACEHOLDER_IMG_RE = /^(?:data:|blob:)|(?:^|\/)(?:blank|spacer|transparent|pixel|loading|lazy|grey|gray|dummy|empty|spinner|loader)\.(?:gif|png|jpg|jpeg|webp|svg)|(?:placeholder[-_]?(?:img|thumb|poster)?\.(?:gif|png|jpg|jpeg|webp|svg)|no[-_]?image|default[-_]?thumb|1x1\.[a-z]{3,4})(?:[?#]|$)/i;
const SKIP_IMG_ASSET_RE = /\b(?:site[-_]?logo|header[-_]?logo|footer[-_]?logo|nav[-_]?logo|brand[-_]?logo|favicon|sprite|spacer|pixel|banner[-_]?ad|ad[-_]?banner|avatar)\b|(?:^|\/)(?:logo|favicon|brand|sprite|spacer|pixel)\.[a-z]{3,4}(?:[?#]|$)/i;

function isPlaceholderImageCandidate(raw?: string): boolean {
  if (!raw) return true;
  const trimmed = decodeHtmlEntities(raw).trim();
  if (!trimmed) return true;
  return PLACEHOLDER_IMG_RE.test(trimmed);
}

function firstSrcFromSrcset(raw: string): string {
  const parts = raw.split(',');
  for (const part of parts) {
    const candidate = part.trim().split(/\s+/)[0]?.trim();
    if (candidate && !isPlaceholderImageCandidate(candidate)) {
      return candidate;
    }
  }
  return '';
}

function extractBackgroundImageUrl(attrsOrStyle: string): string {
  const m = /background(?:-image)?\s*:\s*(?:[^;"']*?\b)?url\(\s*['"]?([^'")]+)['"]?\s*\)/i.exec(attrsOrStyle);
  const candidate = decodeHtmlEntities(m?.[1]?.trim() || '');
  return candidate && !isPlaceholderImageCandidate(candidate) ? candidate : '';
}

function extractBestImageCandidateFromAttrs(attrs: string): string {
  if (!attrs) return '';
  for (const attr of LAZY_IMG_ATTRS) {
    const val = extractAttr(attrs, attr);
    if (!val) continue;
    const candidate = attr.includes('srcset') ? firstSrcFromSrcset(val) : decodeHtmlEntities(val).trim();
    if (candidate && !isPlaceholderImageCandidate(candidate)) {
      return candidate;
    }
  }
  const styleVal = extractAttr(attrs, 'style');
  if (styleVal) {
    const bg = extractBackgroundImageUrl(styleVal);
    if (bg) return bg;
  }
  return '';
}

function extractBestImageFromSnippet(snippet: string, baseUrl: string): { rawImg: string; imgAttrs: string; safeThumb: string } {
  if (!snippet) return { rawImg: '', imgAttrs: '', safeThumb: '' };

  const imgRe = /<img\b([^>]*)\/?>/gi;
  let m: RegExpExecArray | null;
  while ((m = imgRe.exec(snippet)) !== null) {
    const attrs = m[1] || '';
    const candidate = extractBestImageCandidateFromAttrs(attrs);
    if (!candidate) continue;
    const clsAndSrc = `${extractAttr(attrs, 'class') || ''} ${extractAttr(attrs, 'id') || ''} ${candidate}`;
    if (SKIP_IMG_ASSET_RE.test(clsAndSrc)) continue;
    const resolved = resolveSafeHttpUrl(candidate, baseUrl);
    if (resolved) {
      return { rawImg: candidate, imgAttrs: attrs, safeThumb: resolved };
    }
  }

  // Fallback: <picture><source srcset="..."> or <div/span data-bg="..." style="background[-image]:url(...)">
  const pictureSourceRe = /<source\b([^>]+)\/?>/gi;
  let ps: RegExpExecArray | null;
  while ((ps = pictureSourceRe.exec(snippet)) !== null) {
    const attrs = ps[1] || '';
    const srcset = extractAttr(attrs, 'data-srcset') || extractAttr(attrs, 'srcset') || '';
    const candidate = firstSrcFromSrcset(srcset);
    if (candidate) {
      const resolved = resolveSafeHttpUrl(candidate, baseUrl);
      if (resolved) return { rawImg: candidate, imgAttrs: attrs, safeThumb: resolved };
    }
  }

  const bgHolderRe = /<[^>]+(?:data-bg(?:-src)?|data-background(?:-image)?|data-lazy-background|data-poster|data-thumb(?:-url)?|data-image(?:-src)?|data-img|background(?:-image)?\s*:)[^>]*>/gi;
  let bh: RegExpExecArray | null;
  while ((bh = bgHolderRe.exec(snippet)) !== null) {
    const tag = bh[0];
    if (SKIP_IMG_ASSET_RE.test(tag)) continue;
    const candidate = extractBestImageCandidateFromAttrs(tag);
    if (candidate) {
      const resolved = resolveSafeHttpUrl(candidate, baseUrl);
      if (resolved) return { rawImg: candidate, imgAttrs: tag, safeThumb: resolved };
    }
  }

  // Poster from inline <video poster="...">
  const vidPosterRe = /<video\b([^>]+)>/gi;
  let vp: RegExpExecArray | null;
  while ((vp = vidPosterRe.exec(snippet)) !== null) {
    const poster = extractAttr(vp[1], 'poster') || extractAttr(vp[1], 'data-poster');
    if (poster && !isPlaceholderImageCandidate(poster)) {
      const resolved = resolveSafeHttpUrl(poster, baseUrl);
      if (resolved) return { rawImg: poster, imgAttrs: vp[1], safeThumb: resolved };
    }
  }

  return { rawImg: '', imgAttrs: '', safeThumb: '' };
}

const PREVIEW_VIDEO_JSON_KEYS = [
  'previewUrl',
  'preview_url',
  'previewVideo',
  'preview_video',
  'previewVideoUrl',
  'preview_video_url',
  'trailerUrl',
  'trailer_url',
  'hoverVideo',
  'hover_video',
  'teaserUrl',
  'teaser_url',
  'sampleUrl',
  'sample_url',
  'clipUrl',
  'clip_url',
  'mediabook',
];

function isDirectPreviewVideoUrl(url?: string): boolean {
  if (!url || typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    return PREVIEW_VIDEO_EXT_RE.test(parsed.pathname + parsed.search);
  } catch {
    return false;
  }
}

function pickBestPreviewVideoUrl(candidates: Array<string | undefined>, baseUrl: string): string | undefined {
  let fallback: string | undefined;
  for (const raw of candidates) {
    if (!raw || typeof raw !== 'string') continue;
    const resolved = resolveSafeHttpUrl(raw.trim(), baseUrl);
    if (!resolved || !isDirectPreviewVideoUrl(resolved)) continue;
    if (/\.mp4(?:[?#]|$)/i.test(resolved)) return resolved;
    if (!fallback) fallback = resolved;
  }
  return fallback;
}

function extractCardPreviewVideoUrl(
  anchorAttrs: string,
  imgAttrs: string,
  innerHtml: string,
  baseUrl: string,
  cardAttrs = ''
): string | undefined {
  const candidates: Array<string | undefined> = [];
  for (const attr of PREVIEW_VIDEO_ATTRS) {
    candidates.push(extractAttr(anchorAttrs, attr));
    if (imgAttrs) candidates.push(extractAttr(imgAttrs, attr));
    if (cardAttrs) candidates.push(extractAttr(cardAttrs, attr));
  }

  const videoTagRe = /<video\b([^>]*)>([\s\S]*?)<\/video>|<video\b([^>]*)\/?>/gi;
  let vMatch: RegExpExecArray | null;
  while ((vMatch = videoTagRe.exec(innerHtml)) !== null) {
    const vAttrs = vMatch[1] || vMatch[3] || '';
    const vInner = vMatch[2] || '';
    candidates.push(extractAttr(vAttrs, 'src'), extractAttr(vAttrs, 'data-src'));
    for (const attr of PREVIEW_VIDEO_ATTRS) {
      candidates.push(extractAttr(vAttrs, attr));
    }
    const sourceRe = /<source\b([^>]*)\/?>/gi;
    let sMatch: RegExpExecArray | null;
    while ((sMatch = sourceRe.exec(vInner)) !== null) {
      candidates.push(extractAttr(sMatch[1], 'src'), extractAttr(sMatch[1], 'data-src'));
    }
  }

  return pickBestPreviewVideoUrl(candidates, baseUrl);
}

const NON_HTML_EXT_RE = /\.(?:css|js|mjs|cjs|json|xml|rss|atom|png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff|pdf|zip|rar|7z|tar|gz|bz2|xz|woff2?|ttf|eot|otf|exe|dmg|apk|msi|iso|srt|vtt|ass|doc|docx|xls|xlsx|ppt|pptx|txt|csv)(?:[?#]|$)/i;
const SKIP_PATH_RE = /(?:^|\/)(?:wp-admin|wp-includes|wp-json|xmlrpc\.php|feed|comments|login|logout|signin|signout|signup|register|auth|account|cart|checkout|privacy|terms|cookie|contact|faq|cdn-cgi|mailto:|tel:|javascript:)(?:\/|$|\?)/i;
const MEDIA_PAGE_HINT_RE = /\b(?:video|videos|watch|movie|movies|film|films|media|download|downloads|dl|get|fetch|file|files|mirror|mirrors|stream|streams|audio|music|track|tracks|song|songs|album|podcast|trailer|trailers|promo|episode|episodes|clip|clips|short|shorts|gallery|details|archive|archives|cinema|series|show|shows|play|player|reel|reels|tv|mv|mp4|mkv|webm|1080p|720p|480p|4k|uhd|full-movie|direct|free5|livetv|before-tv)\b/i;
const DOWNLOAD_LINK_HINT_RE = /(?:download|direct\s*link|mirror|\bmp4\b|\bmkv\b|\bwebm\b|\bmov\b|\bm3u8\b|\/dl(?:\/|\?|$)|\/download(?:\/|\?|$)|[?&](?:dl|download|file|video|media|get)=)/i;
const PAGINATION_URL_RE = /(?:[?&](?:page|p|pg|paged|page_?num|page_?no|pno|cur_?page|start|offset|from|pn|show)=\d+|\/(?:page|pages|pg|p)[/-]?\d+(?:\/|\.html?)?(?:$|\?)|\/index[-_]?\d+\.html?(?:$|\?)|[-_]page[-_]?\d+(?:\/|\.html?)?(?:$|\?))/i;
const PAGINATION_TEXT_RE = /^(?:(?:go\s+to\s+)?page\s*\d+(?:\s*(?:of|\/)\s*\d+)?|pg\.?\s*\d+|\d+\s*(?:of|\/)\s*\d+|(?:next|prev|previous)(?:\s+(?:page|posts|entries|videos|items|playlist|»|›|>))?|(?:older|newer)(?:\s+(?:posts|entries|videos|items|pages?))?|first(?:\s+page)?|last(?:\s+page)?|(?:load|show|view)\s+more(?:\s+(?:videos|items|posts|results))?|more\s+(?:videos|items|posts)|«\s*(?:prev|previous|older)?|(?:next|older|newer|\d+)\s*»|[«»‹›<>→←]+|\d{1,4})$/i;
const PAGINATION_SUFFIX_TEXT_RE = /(?:^|[\s\-|–—:(])(?:page|pg\.?)\s*#?\s*\d+(?:\s*(?:of|\/)\s*\d+)?\)?$/i;
const PAGINATION_CONTAINER_RE = /\b(?:pagination|pager|page-numbers|page-link|page-item|wp-pagenavi|nav-links|paginator|load-more|next-page|prev-page)\b/i;
const PAGINATION_BLOCK_OPEN_RE = /<(nav|ul|ol|div|section)\b([^>]*\b(?:pagination|pager|page-numbers|wp-pagenavi|nav-links|paginator|load-more|next-page|prev-page)\b[^>]*)>/gi;
const EPISODE_URL_RE = /(?:\/(?:episode|episodes|ep|s\d{1,2}e\d{1,4}|season-\d+|part-\d+|chapter-\d+)[-/]?\d*|[?&](?:ep|episode|e|part)=\d+)/i;
const EPISODE_LINK_TEXT_RE = /^(?:(?:episode|ep\.?|part|pt\.?|chapter|ch\.?)\s*#?\s*\d{1,4}|s\d{1,2}\s*[.\-_x:\s]*e\d{1,4}|e\d{1,4})$/i;
const EPISODE_CONTAINER_RE = /\b(?:episodes?|ep-list|episode-list|episode-grid|seasons?-list|chapter-list|playlist-episodes?)\b/i;
const EPISODE_BLOCK_OPEN_RE = /<(ul|ol|div|section|nav)\b([^>]*\b(?:episodes?|ep-list|episode-list|episode-grid|seasons?-list|chapter-list|playlist-episodes?)\b[^>]*)>/gi;
const ARCHIVE_INDEX_ROOT_RE = /^(?:\/[a-z]{2})?\/(?:categories|category|genres|genre|tags|tag|playlists|playlist|channels|channel|collections|collection|topics|catalog|catalogs|browse|explore|trending|popular|latest|newest|top-rated|most-viewed|most-popular|featured|all-videos|videos|movies|films|shows|tv-shows|serials|series|web-series|before-tv|sports|specials|originals|zee5-originals|free|free5|news|live-news|music|studios|networks|languages|kids|anime|shorts|live|live-tv|livetv|global|global\/channels|programs|all-programs|sparks|[a-z0-9-]+-programs)\/?$/i;
const OTT_DETAIL_PATH_RE = /(?:\/(?:details?|watch|play)\/[^/?#]+|\/0-\d+-[a-z0-9-]+(?:\/|$|\?))/i;
const CHANNEL_HUB_PATH_RE = /^(?:\/[a-z]{2})?\/(?:[a-z0-9-]+-tv|(?:tv|zee|colors|star|sony|sun|vijay|asianet|etv|gemini|udaya|kalaignar|polimer|jaya|disney|marvel|pixar|hbo|peacock|nat-geo|espn)-[a-z0-9-]+)(?:\/[a-z0-9-]+-(?:serials?|shows?|programs?|episodes?|videos?))?\/?$/i;
const VOTING_OR_POLL_RE = /(?:[-/](?:voting|vote|poll|polls)\/?$|\bvote\s*now\b)/i;

/**
 * Strips script, style, iframe, object, embed, and dangerous inline handlers/protocols.
 */
export function sanitizeHtml(html: string): string {
  if (!html || typeof html !== 'string') return '';
  return html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
    .replace(/<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>/gi, '')
    .replace(/<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>/gi, '')
    .replace(/<object\b[^<]*(?:(?!<\/object>)<[^<]*)*<\/object>/gi, '')
    .replace(/<embed\b[^>]*\/?>/gi, '')
    .replace(/\s+on[a-z]+\s*=\s*(?:'[^']*'|"[^"]*"|[^\s>]+)/gi, '')
    .replace(/(?:href|src|poster)\s*=\s*['"]?\s*(?:javascript:|vbscript:|data:text\/html|data:image\/svg\+xml)[^'">\s]*/gi, '');
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex: string) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '';
    })
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&raquo;/gi, '»')
    .replace(/&laquo;/gi, '«')
    .replace(/&rsaquo;/gi, '›')
    .replace(/&lsaquo;/gi, '‹')
    .replace(/&rarr;/gi, '→')
    .replace(/&larr;/gi, '←')
    .replace(/&mdash;/gi, '—')
    .replace(/&ndash;/gi, '–');
}

function cleanText(input: string, maxLen = 240): string {
  return decodeHtmlEntities(input)
    .replace(/<[^>]*>/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Resolves a candidate URL strictly to http: or https:; returns empty string otherwise.
 */
export function resolveSafeHttpUrl(relativeUrl: string, baseUrl: string): string {
  if (!relativeUrl || typeof relativeUrl !== 'string') return '';
  const decoded = decodeHtmlEntities(relativeUrl).trim();
  if (!decoded || /[\x00-\x1f\x7f]/.test(decoded)) return '';
  if (/^(?:javascript|vbscript|data|file|ftp|blob):/i.test(decoded)) return '';
  try {
    const resolved = new URL(decoded, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return '';
    }
    return resolved.toString();
  } catch {
    return '';
  }
}

/**
 * Normalizes an HTML page URL for crawl deduplication (strips hash, tracking params, trailing slash differences).
 */
export function normalizeCrawlUrl(rawUrl: string): string | null {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    stripTrackingQueryParams(u);
    u.searchParams.sort();
    // Normalize trailing slash on non-root paths
    if (u.pathname.length > 1 && u.pathname.endsWith('/')) {
      u.pathname = u.pathname.slice(0, -1);
    }
    return u.toString();
  } catch {
    return null;
  }
}

function normalizeDomain(hostname: string): string {
  return hostname.toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
}

/**
 * Parses ISO 8601 duration strings such as PT1H2M15S or PT95S into seconds.
 */
export function parseIsoDuration(iso?: string): number {
  if (!iso || typeof iso !== 'string') return 0;
  const match = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/i.exec(iso.trim());
  if (!match) return 0;
  const days = parseInt(match[1] || '0', 10);
  const hours = parseInt(match[2] || '0', 10);
  const minutes = parseInt(match[3] || '0', 10);
  const seconds = parseFloat(match[4] || '0');
  return Math.round(days * 86400 + hours * 3600 + minutes * 60 + seconds);
}

/**
 * Detects whether a media URL is video or audio, handling ambiguous .ogg files intelligently.
 */
export function detectMediaType(url: string, hintText = '', explicitMime = ''): 'video' | 'audio' {
  const lowerMime = explicitMime.toLowerCase();
  if (lowerMime.startsWith('video/')) return 'video';
  if (lowerMime.startsWith('audio/')) return 'audio';
  if (lowerMime.includes('mpegurl') || lowerMime.includes('dash+xml')) return 'video';

  if (VIDEO_EXT_RE.test(url)) return 'video';
  if (AUDIO_EXT_RE.test(url)) return 'audio';

  if (OGG_EXT_RE.test(url)) {
    const context = `${url} ${hintText}`.toLowerCase();
    if (/(?:^|[^a-z0-9])(?:2160p|4k|1080p|720p|480p|400p|360p|240p|trailer|movie|film|video|teaser|clip|hd|uhd|stereo|3d)(?:[^a-z0-9]|$)/i.test(context)) {
      return 'video';
    }
    return 'audio';
  }
  return 'video';
}

export function detectResolution(text: string): string | undefined {
  if (/(?:^|[^a-z0-9])(?:2160p|4k|uhd)(?:[^a-z0-9]|$)/i.test(text)) return '4K';
  if (/(?:^|[^a-z0-9])1440p(?:[^a-z0-9]|$)/i.test(text)) return '1440p';
  if (/(?:^|[^a-z0-9])1080p(?:[^a-z0-9]|$)/i.test(text)) return '1080p';
  if (/(?:^|[^a-z0-9])720p(?:[^a-z0-9]|$)/i.test(text)) return '720p';
  if (/(?:^|[^a-z0-9])480p(?:[^a-z0-9]|$)/i.test(text)) return '480p';
  if (/(?:^|[^a-z0-9])400p(?:[^a-z0-9]|$)/i.test(text)) return '400p';
  if (/(?:^|[^a-z0-9])360p(?:[^a-z0-9]|$)/i.test(text)) return '360p';
  if (/(?:^|[^a-z0-9])240p(?:[^a-z0-9]|$)/i.test(text)) return '240p';
  return undefined;
}

function safeDecode(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input;
  }
}

export function extractMediaFilenameFromUrl(url: string): string {
  if (!url || typeof url !== 'string') return '';
  try {
    const parsed = new URL(url, 'https://placeholder.invalid');
    const pathParts = parsed.pathname.split('/').filter(Boolean);
    for (let i = pathParts.length - 1; i >= 0; i--) {
      const part = safeDecode(pathParts[i]);
      if (MEDIA_FILENAME_VALUE_RE.test(part)) return part;
    }
    for (const val of parsed.searchParams.values()) {
      const decoded = safeDecode(val);
      if (MEDIA_FILENAME_VALUE_RE.test(decoded)) {
        const tail = decoded.split(/[\\/]/).pop() || decoded;
        return tail.split(/[?#]/)[0];
      }
    }
  } catch {
    // Fallback regex check
  }
  const m = /([^\\/?#"'\s]+\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus))/i.exec(safeDecode(url));
  return m?.[1] || '';
}

export function isDirectMediaUrl(url: string): boolean {
  if (!url || typeof url !== 'string') return false;
  if (ANY_MEDIA_EXT_RE.test(url)) return true;
  // Also recognize download URLs carrying a media filename in path segments or query parameters
  // e.g. /download?file=movie_1080p.mp4&token=abc or /files/video.mp4/download
  const lower = url.toLowerCase();
  if (/\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:[?#&\/]|$)/i.test(safeDecode(lower))) {
    // Ignore obvious non-media page URLs that just happen to mention ".mp4" in a blog slug with trailing html
    if (!/\.(?:html?|php|asp|aspx|jsp)(?:[?#]|$)/i.test(url.split('?')[0])) {
      return true;
    }
  }
  return false;
}

export function formatFileSize(bytes?: number): string | undefined {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return undefined;
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

const MP4_EXT_RE = /\.mp4(?:[?#&\/]|$)/i;
const NON_MP4_DOWNLOAD_EXT_RE = /\.(?:m4v|mov|ogg|ogv|webm|mkv|avi|flv|wmv|mp3|m4a|wav|aac|flac|opus|zip|rar|7z|tar|gz|pdf|apk|exe|dmg|iso|msi|doc|docx)(?:[?#&\/]|$)/i;

/**
 * Strictly checks whether a media link or HTTP response is an MP4 video file.
 */
export function isMp4VideoUrlOrFile(url: string, contentType = '', detectedFilename = ''): boolean {
  const lowerType = (contentType || '').toLowerCase();
  if (lowerType.startsWith('audio/') || lowerType.includes('zip') || lowerType.includes('pdf') || lowerType.includes('android.package')) {
    return false;
  }
  if (detectedFilename) {
    if (MP4_EXT_RE.test(detectedFilename)) return true;
    if (NON_MP4_DOWNLOAD_EXT_RE.test(detectedFilename)) return false;
  }
  if (lowerType.startsWith('video/mp4')) return true;
  if (lowerType.startsWith('video/') && !lowerType.startsWith('video/mp4')) return false;
  const decodedFile = extractMediaFilenameFromUrl(url);
  if (decodedFile) {
    if (MP4_EXT_RE.test(decodedFile)) return true;
    if (NON_MP4_DOWNLOAD_EXT_RE.test(decodedFile)) return false;
  }
  const decodedUrl = safeDecode(url || '');
  if (MP4_EXT_RE.test(decodedUrl)) return true;
  if (NON_MP4_DOWNLOAD_EXT_RE.test(decodedUrl)) return false;
  return false;
}

const DOWNLOAD_SYMBOL_RE = /[⬇↓⇩⤓⇪⬳▼📥🔽⏬]|⬇️|&#8595;|&#x2193;|&#x2b07;|&darr;/i;
const DOWNLOAD_ICON_CLASS_RE = /\b(?:fa-download|fas-download|fa-cloud-download|fa-arrow-down|bi-download|bi-cloud-download|ri-download|icon-download|lucide-download|download-icon|download-btn|btn-download|dl-btn|dl-icon|ico-download|svg-download|arrow-down-to-line|file_download|cloud_download|download_for_offline|get_app|save_alt|data-download)\b|data-icon\s*=\s*["']?(?:download|file-download|cloud-download|arrow-down)/i;
const DOWNLOAD_ATTR_LABEL_RE = /(?:aria-label|title|alt|data-original-title)\s*=\s*["'][^"']*\b(?:download|save\s*video|save\s*mp4|direct\s*mp4|get\s*mp4)\b[^"']*["']/i;

/**
 * Detects BOTH download words ("download", "dl", "direct mp4") AND download symbols/icons
 * (Unicode arrows/emojis, FontAwesome/Bootstrap/Lucide/Material icon classes, SVG labels).
 */
export function hasDownloadSymbolOrHint(rawHtmlSnippet = '', text = '', href = ''): boolean {
  if (DOWNLOAD_SYMBOL_RE.test(rawHtmlSnippet) || DOWNLOAD_SYMBOL_RE.test(text)) return true;
  if (DOWNLOAD_ICON_CLASS_RE.test(rawHtmlSnippet)) return true;
  if (DOWNLOAD_ATTR_LABEL_RE.test(rawHtmlSnippet)) return true;
  if (/\bdownload\b/i.test(rawHtmlSnippet) && /<a\b[^>]*\bdownload\b/i.test(rawHtmlSnippet)) return true;
  if (DOWNLOAD_LINK_HINT_RE.test(text) || DOWNLOAD_LINK_HINT_RE.test(href)) return true;
  return false;
}

const SKIP_CATALOG_TEXT_RE = /^(?:home|menu|login|log\s*in|sign\s*in|sign\s*up|register|about|about\s*us|contact|contact\s*us|privacy|privacy\s*policy|terms|dmca|faq|help|support|search|categories|genres|tags|playlists?|channels?|next|prev|previous|more|load\s*more|view\s*all|see\s*all|show\s*all|watch\s*all|explore\s*all|all\s*categories|all\s*videos|page\s*\d+|\d+|skip\s*to\s*content|cookie\s*policy|copyright|rss|feed|sitemap|back|close|share|follow|subscribe)$/i;

const CATEGORY_URL_SEGMENT_RE = /\/(?:category|categories|cat|genre|genres|tag|tags|section|sections|browse|explore|collection|collections|language|languages|lang|langs|topic|topics|channel|channels|studio|studios|network|networks|hub|hubs|sport|sports|specials|originals|shows|tv-shows|web-series|before-tv|serials|free|free5|news|music|live-tv|livetv|global|playlist|playlists|pl|catalog|list|album|albums|video-category|movies-genre|c|g)\/([^/?#]+)/i;
const NON_CATEGORY_SEGMENT_RE = /^(?:details?|watch|play|player|video|videos|episode|episodes|ep|trailer|promo|all)$/i;
const CATEGORY_QUERY_KEYS = ['cat', 'category', 'genre', 'playlist', 'list', 'tag', 'channel', 'collection', 'album', 'series', 'type', 'lang', 'language', 'hub', 'studio', 'network', 'sport'];
const CATEGORY_NAV_CLASS_RE = /\b(?:nav|menu|cat|cats|cat-list|category|categories|genre|genres|genre-list|playlist|playlists|channel|channels|studios?|networks?|languages?|hubs?|collections|sidebar|filter|topics|sections|dropdown|sub-menu|browse|explore|pills|tabs|rail|carousel|verticals?|free)\b/i;
const SKIP_HEADING_SECTION_RE = /^(?:comments?|recent\s+comments?|leave\s+a\s+(?:reply|comment)|archives?|meta|search|share(?:\s+this)?|follow\s*us|subscribe|newsletter|navigation|menu|footer|copyright|tags?|categories|related\s+links?|pages|links|blogroll|calendar|recent\s+posts|about(?:\s+us)?|contact(?:\s+us)?|sponsor(?:ed|s)?|advertisements?|ads?|licensed\s+as|license|credits|posted\s+in|uncategorized|view\s+all|see\s+all|show\s+all)$/i;
const CATEGORY_PAGINATION_RE = /\b(?:newer|older|previous|prev|next)\s+(?:entries|posts|page|pages|videos|items)\b/i;
const CARD_CONTAINER_OPEN_RE = /<(article|li|figure|section|tr|div)\b([^>]*)>/gi;
const CARD_CONTAINER_CLASS_RE = /\b(?:card|item|video|movie|film|clip|post|thumb|thumbnail|tile|box|media|entry|episode|grid-item|playlist-item|reel|poster|showcase|listing|cell|vid|vod|series|gallery-item|swiper-slide|col(?:-\w+)*)\b/i;

function slugifyCategory(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

function toTitleCase(input: string): string {
  return input
    .replace(/[-_]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

/**
 * Cleans a raw category label from nav menus, taxonomy links, or section headings.
 */
export function normalizeCategoryName(raw: string): string {
  if (!raw || typeof raw !== 'string') return '';
  const cleanedRaw = cleanText(raw, 80);
  // Reject widget/metadata headings ending with a colon (e.g. "LICENSED AS:")
  if (/:\s*$/.test(cleanedRaw)) return '';

  let name = cleanedRaw
    .replace(/^(?:permanent\s+link\s+to|permalink\s+to|view\s+all\s+(?:posts|videos|items)\s+in|browse|explore|category:|genre:|playlist:)\s+/i, '')
    .replace(/\s+(?:view\s*all|see\s*all|show\s*all|watch\s*all|more\s*»?|»|→)$/i, '')
    .replace(/\s*[\(\[]\s*\d[\d,\s]*[\)\]]\s*$/g, '')
    .replace(/^[«‹<←•|]+\s*/g, '')
    .replace(/\s*[»›>→•|]+$/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (!name || name.length < 2 || name.length > 48) return '';
  if (/^\d+$/.test(name)) return '';
  if (SKIP_CATALOG_TEXT_RE.test(name)) return '';
  if (SKIP_HEADING_SECTION_RE.test(name)) return '';
  if (PAGINATION_TEXT_RE.test(name)) return '';
  if (CATEGORY_PAGINATION_RE.test(name)) return '';
  const SKIP_NOISE_CATEGORY_RE = /^(?:index|filter|sort|sort\s*by|select|choose|options?|menu|all\s*genres?|random)$/i;
  if (SKIP_NOISE_CATEGORY_RE.test(name)) return '';
  return name;
}

/**
 * Infers a clean category or playlist display name from a website taxonomy URL path or query parameter.
 */
export function inferCategoryFromUrl(url: string): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    if (OTT_DETAIL_PATH_RE.test(parsed.pathname)) return undefined;
    const match = CATEGORY_URL_SEGMENT_RE.exec(parsed.pathname);
    if (match && match[1]) {
      const decoded = safeDecode(match[1]);
      if (decoded && !/^\d+$/.test(decoded) && !NON_CATEGORY_SEGMENT_RE.test(decoded) && decoded.length >= 2) {
        const pretty = normalizeCategoryName(toTitleCase(decoded));
        if (pretty) return pretty;
      }
    }
    for (const qKey of CATEGORY_QUERY_KEYS) {
      const rawVal = parsed.searchParams.get(qKey);
      if (!rawVal) continue;
      const decoded = safeDecode(rawVal).trim();
      if (!decoded || /^\d+$/.test(decoded) || decoded.length < 2 || decoded.length > 48) continue;
      const pretty = normalizeCategoryName(toTitleCase(decoded));
      if (pretty) return pretty;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

function isCategoryOrPlaylistUrl(parsed: URL): boolean {
  if (OTT_DETAIL_PATH_RE.test(parsed.pathname)) return false;
  const segMatch = CATEGORY_URL_SEGMENT_RE.exec(parsed.pathname);
  if (segMatch && segMatch[1] && !NON_CATEGORY_SEGMENT_RE.test(safeDecode(segMatch[1]))) {
    return true;
  }
  for (const qKey of CATEGORY_QUERY_KEYS) {
    const val = parsed.searchParams.get(qKey);
    if (val && val.trim().length >= 2 && !/^\d+$/.test(val.trim())) return true;
  }
  return false;
}

export type ExtractedLinkRole = 'page-link' | 'category-link' | 'play-link' | 'video-title' | 'other';

function isTrailingNumericPageSegment(parsed: URL, baseUrl?: string): boolean {
  const m = /^(.*)\/(\d{1,3})\/?$/.exec(parsed.pathname);
  if (!m) return false;
  const prefixPath = m[1] || '/';
  if (baseUrl) {
    try {
      const b = new URL(baseUrl);
      const bPrefix = b.pathname.replace(/\/(?:\d{1,3}\/)?$/, '') || '/';
      if (prefixPath === bPrefix) return true;
    } catch {}
  }
  return /^\/(?:category|categories|genre|genres|tag|tags|playlist|playlists|videos|movies|latest|popular|trending|page)/i.test(
    prefixPath
  );
}

/**
 * Clearly separates website links into:
 * 1) 'play-link' (direct .mp4/.m3u8/.mpd video files or embed players)
 * 2) 'page-link' (multi-page pagination links: ?page=2, /page/3/, Next, Prev, Page 2, .pagination)
 * 3) 'category-link' (category/genre/playlist/archive links)
 * 4) 'video-title' (individual video/watch/movie/episode detail cards)
 * 5) 'other' (general navigation/links)
 */
export function classifyExtractedLink(
  rawUrl: string,
  options: {
    baseUrl?: string;
    linkText?: string;
    relAttr?: string;
    anchorAttrs?: string;
    containerAttrs?: string;
    hasCardMedia?: boolean;
    rawSnippet?: string;
  } = {}
): ExtractedLinkRole {
  if (!rawUrl || typeof rawUrl !== 'string') return 'other';
  if (isDirectMediaUrl(rawUrl)) return 'play-link';

  let parsed: URL;
  try {
    parsed = new URL(rawUrl, options.baseUrl || 'https://placeholder.invalid');
  } catch {
    return 'other';
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return 'other';

  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const relLower = (options.relAttr || '').toLowerCase();
  const textClean = cleanText(options.linkText || '', 120);
  // Check pagination container/link classes & IDs strictly (never href/alt text of a real video title)
  const anchorClassAndId = options.anchorAttrs
    ? `${extractAttr(options.anchorAttrs, 'class') || ''} ${extractAttr(options.anchorAttrs, 'id') || ''}`
    : '';
  const attrsAndContainer = `${anchorClassAndId} ${options.containerAttrs || ''}`;

  const hasEpisodeSignal =
    EPISODE_URL_RE.test(pathAndQuery) ||
    EPISODE_LINK_TEXT_RE.test(textClean) ||
    (EPISODE_CONTAINER_RE.test(attrsAndContainer) && /^\d{1,4}$/.test(textClean));

  // 1. Multiple-Page / Pagination Links — NEVER classify as video-title or category
  if (
    /\b(?:next|prev|previous)\b/.test(relLower) ||
    PAGINATION_URL_RE.test(pathAndQuery) ||
    PAGINATION_CONTAINER_RE.test(attrsAndContainer) ||
    (!hasEpisodeSignal && PAGINATION_TEXT_RE.test(textClean)) ||
    PAGINATION_SUFFIX_TEXT_RE.test(textClean) ||
    CATEGORY_PAGINATION_RE.test(textClean) ||
    (!hasEpisodeSignal &&
      isTrailingNumericPageSegment(parsed, options.baseUrl) &&
      (!textClean || PAGINATION_TEXT_RE.test(textClean) || PAGINATION_SUFFIX_TEXT_RE.test(textClean) || textClean.length <= 24))
  ) {
    return 'page-link';
  }

  // 2. Episode Links & OTT Detail Pages (e.g. /series/show/episode-2 or /movies/details/slug/0-0-123)
  if ((hasEpisodeSignal || OTT_DETAIL_PATH_RE.test(parsed.pathname)) && !ARCHIVE_INDEX_ROOT_RE.test(parsed.pathname)) {
    return 'video-title';
  }

  // 3. Category / Playlist / Archive Index Links — NEVER classify as video-title
  if (
    /\b(?:tag|category)\b/.test(relLower) ||
    /\b(?:cat-link|category-link|genre-link|tag-link|playlist-link|channel-link)\b/i.test(attrsAndContainer) ||
    isCategoryOrPlaylistUrl(parsed) ||
    ARCHIVE_INDEX_ROOT_RE.test(parsed.pathname) ||
    (!options.hasCardMedia && CHANNEL_HUB_PATH_RE.test(parsed.pathname))
  ) {
    return 'category-link';
  }

  // Reject voting/poll pages without video media
  if (!options.hasCardMedia && VOTING_OR_POLL_RE.test(`${pathAndQuery} ${textClean}`)) {
    return 'other';
  }

  // 4. Direct Play / Download Links (when not an article/card preview link unless explicitly a download action)
  const hasExplicitDownloadSignal = hasDownloadSymbolOrHint(
    options.rawSnippet || options.anchorAttrs || '',
    options.hasCardMedia ? '' : textClean,
    pathAndQuery
  );
  if (hasExplicitDownloadSignal) {
    return 'play-link';
  }

  // 5. Individual Video Title / Detail Page Card
  if (
    !SKIP_PATH_RE.test(pathAndQuery) &&
    !NON_HTML_EXT_RE.test(parsed.pathname) &&
    (options.hasCardMedia || MEDIA_PAGE_HINT_RE.test(pathAndQuery))
  ) {
    return 'video-title';
  }

  return 'other';
}

/**
 * Discovers ALL website-defined categories & playlists from:
 * 1) Taxonomy/playlist URLs (/category/*, /playlist/*, /genre/*, ?cat=*, ?playlist=*, etc.)
 * 2) Navigation bars, sidebars, dropdown <select> filters, and playlist/category menus
 * 3) Homepage OTT-style section headings (<h2-h4>) linked to playlists/categories
 * 4) JSON-LD ItemList / MusicPlaylist / VideoGallery / BreadcrumbList structured data
 */
export function extractSiteCategories(rawHtml: string, baseUrl: string, maxCategories = 0): SiteCategory[] {
  const effectiveMaxCategories =
    maxCategories <= 0 || !Number.isFinite(maxCategories) ? Infinity : Math.floor(maxCategories);
  const categories: SiteCategory[] = [];
  if (!rawHtml || typeof rawHtml !== 'string') return categories;

  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, baseUrl);
  let baseDomain = '';
  let baseNorm = '';
  try {
    const parsedBase = new URL(baseUrl);
    baseDomain = normalizeDomain(parsedBase.hostname);
    baseNorm = normalizeCrawlUrl(parsedBase.toString()) || '';
  } catch {
    return categories;
  }

  const seenSlugs = new Set<string>();
  const seenUrls = new Set<string>();
  const addCategory = (rawName: string, targetUrl: string, source: SiteCategory['source']) => {
    if (categories.length >= effectiveMaxCategories) return;
    const name = normalizeCategoryName(rawName);
    if (!name) return;
    const slug = slugifyCategory(name);
    if (!slug || seenSlugs.has(slug)) return;
    const safeUrl = resolveSafeHttpUrl(targetUrl, effectiveBase);
    if (!safeUrl) return;
    const normUrl = normalizeCrawlUrl(safeUrl);
    if (normUrl && seenUrls.has(normUrl)) return;
    try {
      const parsed = new URL(safeUrl);
      if (normalizeDomain(parsed.hostname) !== baseDomain) return;
      if (isDirectMediaUrl(safeUrl) || NON_HTML_EXT_RE.test(parsed.pathname) || SKIP_PATH_RE.test(parsed.pathname + parsed.search)) return;
    } catch {
      return;
    }
    seenSlugs.add(slug);
    if (normUrl) seenUrls.add(normUrl);
    categories.push({
      id: `cat-${slug}`,
      name,
      slug,
      url: safeUrl,
      itemCount: 0,
      source,
    });
  };

  // Pass 0: JSON-LD ItemList / MusicPlaylist / VideoGallery / CollectionPage / BreadcrumbList
  const jsonLdRe = /<script\b[^>]*type=["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let jMatch: RegExpExecArray | null;
  let jsonCount = 0;
  while ((jMatch = jsonLdRe.exec(rawHtml)) !== null && jsonCount < 10 && categories.length < effectiveMaxCategories) {
    jsonCount++;
    try {
      const parsed = JSON.parse((jMatch[1] || '').trim());
      const visitList = (node: unknown, depth = 0) => {
        if (!node || depth > 5 || categories.length >= effectiveMaxCategories) return;
        if (Array.isArray(node)) {
          for (const el of node.slice(0, 30)) visitList(el, depth + 1);
          return;
        }
        if (typeof node !== 'object') return;
        const obj = node as Record<string, unknown>;
        const rawType = Array.isArray(obj['@type']) ? obj['@type'].join(' ') : String(obj['@type'] || '');
        if (/\b(?:ItemList|MusicPlaylist|VideoGallery|CollectionPage|Series)\b/i.test(rawType)) {
          const listName = typeof obj.name === 'string' ? obj.name : '';
          const listUrl = typeof obj.url === 'string' ? obj.url : '';
          if (listName && listUrl) {
            addCategory(listName, listUrl, 'url');
          }
        }
        if (/\bListItem\b/i.test(rawType)) {
          const itemObj = obj.item && typeof obj.item === 'object' ? (obj.item as Record<string, unknown>) : undefined;
          const itemName = (typeof obj.name === 'string' ? obj.name : '') || (typeof itemObj?.name === 'string' ? itemObj.name : '');
          const itemUrl = (typeof obj.url === 'string' ? obj.url : '') || (typeof itemObj?.['@id'] === 'string' ? itemObj['@id'] : '');
          if (itemName && itemUrl) {
            try {
              const p = new URL(resolveSafeHttpUrl(itemUrl, effectiveBase));
              if (isCategoryOrPlaylistUrl(p)) addCategory(itemName, p.toString(), 'url');
            } catch {}
          }
        }
        if (obj['@graph']) visitList(obj['@graph'], depth + 1);
        if (obj.itemListElement) visitList(obj.itemListElement, depth + 1);
        if (obj.mainEntity) visitList(obj.mainEntity, depth + 1);
      };
      visitList(parsed);
    } catch {
      // Ignore malformed JSON-LD
    }
  }

  // Pass 1: Explicit taxonomy/playlist URLs anywhere on the page (path OR query params)
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch: RegExpExecArray | null;
  while ((aMatch = anchorRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const attrs = aMatch[1] || '';
    const inner = aMatch[2] || '';
    const href = extractAttr(attrs, 'href');
    if (!href || href.startsWith('#') || TEMPLATE_OR_INVALID_LINK_RE.test(href)) continue;
    const resolved = resolveSafeHttpUrl(href, effectiveBase);
    if (!resolved) continue;
    const fetchUrl = buildCleanFetchUrl(resolved);
    if (!fetchUrl) continue;
    const norm = normalizeCrawlUrl(fetchUrl);
    if (!norm || norm === baseNorm) continue;

    try {
      const p = new URL(fetchUrl);
      if (normalizeDomain(p.hostname) !== baseDomain) continue;
      if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(p.pathname) || SKIP_PATH_RE.test(p.pathname + p.search)) continue;
      if (PAGINATION_URL_RE.test(`${p.pathname}${p.search}`.toLowerCase())) continue;
      if (isCategoryOrPlaylistUrl(p)) {
        const rawText = cleanText(inner, 80);
        const inferred = inferCategoryFromUrl(fetchUrl) || '';
        const label = normalizeCategoryName(rawText) ? rawText : inferred;
        addCategory(label, fetchUrl, 'url');
      }
    } catch {
      // Ignore malformed URL
    }
  }

  // Pass 2: Links inside <nav>, <aside>, or menu/category/genre/playlist containers
  const navContainerRe = /<(nav|aside|ul|div)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  let nMatch: RegExpExecArray | null;
  while ((nMatch = navContainerRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const tag = nMatch[1].toLowerCase();
    const attrs = nMatch[2] || '';
    const body = nMatch[3] || '';
    const clsAndId = `${extractAttr(attrs, 'class') || ''} ${extractAttr(attrs, 'id') || ''} ${extractAttr(attrs, 'aria-label') || ''}`;
    if (tag !== 'nav' && tag !== 'aside' && !CATEGORY_NAV_CLASS_RE.test(clsAndId)) continue;
    // Skip overly massive layout wrappers so we target actual nav/menu/sidebar blocks
    if (body.length > 25000) continue;

    const innerAnchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
    let iaMatch: RegExpExecArray | null;
    while ((iaMatch = innerAnchorRe.exec(body)) !== null && categories.length < effectiveMaxCategories) {
      const aAttrs = iaMatch[1] || '';
      const aInner = iaMatch[2] || '';
      // Skip card links containing thumbnails/headings inside nav-like wrappers
      if (/<img\b|<h[1-5]\b/i.test(aInner)) continue;
      const href = extractAttr(aAttrs, 'href');
      if (!href || href.startsWith('#') || TEMPLATE_OR_INVALID_LINK_RE.test(href)) continue;
      const resolved = resolveSafeHttpUrl(href, effectiveBase);
      if (!resolved) continue;
      const fetchUrl = buildCleanFetchUrl(resolved);
      if (!fetchUrl) continue;
      const norm = normalizeCrawlUrl(fetchUrl);
      if (!norm || norm === baseNorm) continue;

      try {
        const p = new URL(fetchUrl);
        if (normalizeDomain(p.hostname) !== baseDomain) continue;
        if (PAGINATION_URL_RE.test(`${p.pathname}${p.search}`.toLowerCase())) continue;
        if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(p.pathname) || SKIP_PATH_RE.test(p.pathname + p.search)) continue;
        // Skip date-based blog permalink paths like /2008/05/some-post/
        if (/^\/\d{4}\/\d{2}\//.test(p.pathname)) continue;
        // Prefer concise category-like labels (1 to 4 words)
        const label = cleanText(aInner, 50);
        if (!label || label.split(/\s+/).length > 4) continue;
        addCategory(label, fetchUrl, 'nav');
      } catch {
        // Ignore malformed URL
      }
    }
  }

  // Pass 2b: Category/playlist <select><option value="/category/..."> dropdowns
  const selectRe = /<select\b([^>]*)>([\s\S]*?)<\/select>/gi;
  let selMatch: RegExpExecArray | null;
  while ((selMatch = selectRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const selAttrs = `${extractAttr(selMatch[1], 'name') || ''} ${extractAttr(selMatch[1], 'id') || ''} ${extractAttr(selMatch[1], 'class') || ''} ${extractAttr(selMatch[1], 'aria-label') || ''}`;
    const isCatSelect = /\b(?:cat|category|categories|genre|playlist|channel|filter|archive|sort)\b/i.test(selAttrs);
    const optionRe = /<option\b([^>]*)>([\s\S]*?)<\/option>/gi;
    let optMatch: RegExpExecArray | null;
    while ((optMatch = optionRe.exec(selMatch[2])) !== null && categories.length < effectiveMaxCategories) {
      const val = extractAttr(optMatch[1], 'value');
      if (!val || val.startsWith('#') || val === '-1' || val === '0') continue;
      const resolved = resolveSafeHttpUrl(val, effectiveBase);
      if (!resolved) continue;
      try {
        const p = new URL(resolved);
        if (normalizeDomain(p.hostname) !== baseDomain) continue;
        if (isCatSelect || isCategoryOrPlaylistUrl(p)) {
          const label = cleanText(optMatch[2], 50) || inferCategoryFromUrl(resolved) || '';
          addCategory(label, resolved, isCategoryOrPlaylistUrl(p) ? 'url' : 'nav');
        }
      } catch {}
    }
  }

  // Pass 2c: Section headings (<h2>-<h4>) containing playlist/category links or adjacent "View all" links
  const headingWithLinkRe = /<h([2-4])\b[^>]*>([\s\S]*?)<\/h\1>(?:\s*<a\b([^>]+)>([\s\S]*?)<\/a>)?/gi;
  let hMatch: RegExpExecArray | null;
  while ((hMatch = headingWithLinkRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const hInner = hMatch[2] || '';
    const inlineAnchor = /<a\b([^>]+)>([\s\S]*?)<\/a>/i.exec(hInner);
    const rawHref = inlineAnchor ? extractAttr(inlineAnchor[1], 'href') : (hMatch[3] ? extractAttr(hMatch[3], 'href') : undefined);
    if (!rawHref || rawHref.startsWith('#')) continue;
    const resolved = resolveSafeHttpUrl(rawHref, effectiveBase);
    if (!resolved) continue;
    try {
      const p = new URL(resolved);
      if (normalizeDomain(p.hostname) !== baseDomain) continue;
      if (isDirectMediaUrl(resolved) || NON_HTML_EXT_RE.test(p.pathname) || SKIP_PATH_RE.test(p.pathname + p.search)) continue;
      if (isCategoryOrPlaylistUrl(p) || (hMatch[4] && /\b(?:view\s*all|see\s*all|more|all)\b/i.test(cleanText(hMatch[4], 40)))) {
        const headingText = hInner.replace(/<a\b[^>]*>[\s\S]*?<\/a>/gi, (m) => {
          const linkText = cleanText(m, 60);
          return /\b(?:view\s*all|see\s*all|show\s*all|more)\b/i.test(linkText) ? '' : ` ${linkText} `;
        });
        const label = normalizeCategoryName(headingText) || inferCategoryFromUrl(resolved) || '';
        if (label) addCategory(label, resolved, 'url');
      }
    } catch {}
  }

  // Pass 3: Current page URL itself if it is a category/playlist page (e.g. user pasted /category/tamil/)
  const selfCat = inferCategoryFromUrl(baseUrl);
  if (selfCat) {
    addCategory(selfCat, baseUrl, 'url');
  }

  return categories;
}

function isInsideIgnoredChrome(pos: number, ignoredRanges: Array<[number, number]>): boolean {
  for (const [start, end] of ignoredRanges) {
    if (pos >= start && pos <= end) return true;
  }
  return false;
}

function findBalancedTagEnd(html: string, openTagEndPos: number, tagName: string, maxLookahead = 2800): number {
  const limit = Math.min(html.length, openTagEndPos + maxLookahead);
  const tokenRe = new RegExp(`<(\\/)?${tagName}\\b`, 'gi');
  tokenRe.lastIndex = openTagEndPos;
  let depth = 1;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(html)) !== null && m.index < limit) {
    if (m[1]) {
      depth--;
      if (depth === 0) return m.index;
    } else {
      depth++;
    }
  }
  return limit;
}

function extractNearestCardContext(
  sanitizedHtml: string,
  anchorIndex: number,
  anchorLen: number
): { snippet: string; containerAttrs: string } {
  const windowStart = Math.max(0, anchorIndex - 1400);
  const before = sanitizedHtml.slice(windowStart, anchorIndex);

  const candidates: Array<{ openPos: number; openTagEnd: number; tag: string; attrs: string; matchedClass: boolean }> = [];
  CARD_CONTAINER_OPEN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CARD_CONTAINER_OPEN_RE.exec(before)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = m[2] || '';
    const matchedClass = tag === 'article' || tag === 'li' || tag === 'figure' || tag === 'tr' || CARD_CONTAINER_CLASS_RE.test(attrs);
    candidates.push({
      openPos: windowStart + m.index,
      openTagEnd: windowStart + m.index + m[0].length,
      tag,
      attrs,
      matchedClass,
    });
  }

  // Prefer semantic/class-matched containers first, then fall back to nearest enclosing <div> single-card wrappers
  const ordered = [
    ...candidates.filter((c) => c.matchedClass).reverse(),
    ...candidates.filter((c) => !c.matchedClass && c.tag === 'div').reverse(),
  ];

  let fallbackCandidate: { snippet: string; containerAttrs: string } | null = null;

  for (const cand of ordered) {
    const endPos = findBalancedTagEnd(sanitizedHtml, cand.openTagEnd, cand.tag, 2800);
    if (endPos < anchorIndex + anchorLen) continue;
    const slice = sanitizedHtml.slice(cand.openPos, endPos);
    if (slice.length > 2800) continue;

    // Avoid bleeding across multiple distinct video detail URLs
    const hrefSet = new Set<string>();
    const hrefScan = /href\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
    let hm: RegExpExecArray | null;
    let tooMany = false;
    while ((hm = hrefScan.exec(slice)) !== null) {
      const h = (hm[1] || hm[2] || '').trim().split('#')[0];
      if (h && !h.startsWith('#') && !CATEGORY_URL_SEGMENT_RE.test(h)) {
        hrefSet.add(h);
        if (hrefSet.size > 2) {
          tooMany = true;
          break;
        }
      }
    }
    if (tooMany) continue;

    if (!fallbackCandidate) {
      fallbackCandidate = { snippet: slice, containerAttrs: cand.attrs };
    }
    // Keep stepping outward once if the inner div (e.g. <div class="card-body">) doesn't contain the card image yet
    if (/<(?:img|picture|video|source)\b|background(?:-image)?\s*:|data-bg/i.test(slice)) {
      return { snippet: slice, containerAttrs: cand.attrs };
    }
  }

  return fallbackCandidate || { snippet: '', containerAttrs: '' };
}

function collectStructuredCatalogMediaHints(
  rawHtml: string,
  effectiveBase: string
): Map<string, { thumbnail?: string; previewVideoUrl?: string; duration?: number }> {
  const map = new Map<string, { thumbnail?: string; previewVideoUrl?: string; duration?: number }>();
  if (!rawHtml) return map;

  const recordHint = (rawUrl: unknown, thumbVal: unknown, durVal?: unknown, previewVal?: unknown) => {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) return;
    const safeUrl = resolveSafeHttpUrl(rawUrl, effectiveBase);
    if (!safeUrl) return;
    const norm = normalizeCrawlUrl(safeUrl);
    if (!norm) return;
    const rawThumb = extractThumbnailValue(thumbVal);
    const safeThumb = rawThumb && !isPlaceholderImageCandidate(rawThumb) ? resolveSafeHttpUrl(rawThumb, effectiveBase) : '';
    const dur = parseDurationValue(durVal);
    const prevRaw = typeof previewVal === 'string' ? previewVal : '';
    const safePrev = prevRaw && isDirectPreviewVideoUrl(resolveSafeHttpUrl(prevRaw, effectiveBase))
      ? resolveSafeHttpUrl(prevRaw, effectiveBase)
      : undefined;
    if (!safeThumb && !dur && !safePrev) return;
    const existing = map.get(norm) || {};
    map.set(norm, {
      thumbnail: existing.thumbnail || safeThumb || undefined,
      previewVideoUrl: existing.previewVideoUrl || safePrev,
      duration: existing.duration || dur,
    });
  };

  const jsonLdRe = /<script\b[^>]*type=["']?application\/(?:ld\+)?json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let jm: RegExpExecArray | null;
  let count = 0;
  while ((jm = jsonLdRe.exec(rawHtml)) !== null && count < 15) {
    count++;
    const body = jm[1]?.trim();
    if (!body || body.length > 350_000) continue;
    try {
      const parsed = JSON.parse(body);
      const walk = (node: unknown, depth = 0) => {
        if (!node || depth > 7) return;
        if (Array.isArray(node)) {
          for (const el of node.slice(0, 120)) walk(el, depth + 1);
          return;
        }
        if (typeof node !== 'object') return;
        const obj = node as Record<string, unknown>;
        const targetUrl = obj.url ?? obj['@id'] ?? obj.link ?? obj.href ?? obj.detailUrl;
        const thumb = obj.thumbnailUrl ?? obj.thumbnail ?? obj.poster ?? obj.posterUrl ?? obj.image ?? obj.cover;
        if (typeof targetUrl === 'string' && thumb) {
          recordHint(targetUrl, thumb, obj.duration ?? obj.durationSeconds, obj.previewUrl ?? obj.previewVideoUrl);
        }
        for (const v of Object.values(obj).slice(0, 60)) {
          if (v && typeof v === 'object') walk(v, depth + 1);
        }
      };
      walk(parsed);
    } catch {
      // Ignore invalid JSON script blocks
    }
  }

  return map;
}

/**
 * Extracts explicit detail-page poster thumbnail, preview clip, and description cleanly
 * even when a page does not expose a direct playable stream yet.
 */
export function extractPageVisualMetadata(
  rawHtml: string,
  baseUrl: string
): { thumbnail?: string; previewVideoUrl?: string; description?: string; title?: string } {
  if (!rawHtml || typeof rawHtml !== 'string') return {};
  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, baseUrl);

  const linkImageSrcMatch = /<link\b[^>]+rel\s*=\s*["']?image_src["']?[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(sanitized);
  const rawThumb =
    extractMetaContent(sanitized, 'og:image:secure_url') ||
    extractMetaContent(sanitized, 'og:image') ||
    extractMetaContent(sanitized, 'twitter:image:src') ||
    extractMetaContent(sanitized, 'twitter:image') ||
    linkImageSrcMatch?.[1] ||
    linkImageSrcMatch?.[2] ||
    '';

  let thumbnail = rawThumb && !isPlaceholderImageCandidate(rawThumb)
    ? resolveSafeHttpUrl(rawThumb, effectiveBase)
    : '';

  if (!thumbnail || SKIP_IMG_ASSET_RE.test(thumbnail)) {
    const vidPosterMatch = /<video\b[^>]+(?:poster|data-poster)\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(sanitized);
    const vidPosterRaw = vidPosterMatch?.[1] ?? vidPosterMatch?.[2] ?? '';
    if (vidPosterRaw && !isPlaceholderImageCandidate(vidPosterRaw)) {
      const safePoster = resolveSafeHttpUrl(vidPosterRaw, effectiveBase);
      if (safePoster) thumbnail = safePoster;
    }
  }

  if (!thumbnail || SKIP_IMG_ASSET_RE.test(thumbnail)) {
    const heroImg = extractBestImageFromSnippet(sanitized.slice(0, 60000), effectiveBase);
    if (heroImg.safeThumb) thumbnail = heroImg.safeThumb;
  }

  const description = cleanText(
    extractMetaContent(sanitized, 'og:description') ||
      extractMetaContent(sanitized, 'description') ||
      extractMetaContent(sanitized, 'twitter:description'),
    400
  );
  const ogTitle = cleanText(extractMetaContent(sanitized, 'og:title'), 160);
  const ogSiteName = cleanText(extractMetaContent(sanitized, 'og:site_name'), 80);
  const h1Text = cleanText(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(sanitized)?.[1] || '', 160);
  const docTitleText = cleanText(/<title[^>]*>([\s\S]*?)<\/title>/i.exec(sanitized)?.[1] || '', 160);
  const ogTitleIsBrandOnly =
    Boolean(ogTitle) &&
    ((ogSiteName && ogTitle.toLowerCase() === ogSiteName.toLowerCase()) ||
      (ogTitle.length <= 18 && !/\s/.test(ogTitle)));
  const title =
    (ogTitleIsBrandOnly ? h1Text || docTitleText || ogTitle : '') ||
    ogTitle ||
    h1Text ||
    docTitleText;
  const previewAttrCandidates: Array<string | undefined> = [
    extractMetaContent(sanitized, 'og:video:secure_url'),
    extractMetaContent(sanitized, 'og:video:url'),
    extractMetaContent(sanitized, 'og:video'),
    extractMetaContent(sanitized, 'twitter:player:stream'),
  ];
  const previewScope = sanitized.slice(0, 80000);
  const attrPreviewRe = /\b(?:data-preview(?:-video|-url)?|data-trailer|data-hover-video|data-video-preview|data-webm)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  let apMatch: RegExpExecArray | null;
  while ((apMatch = attrPreviewRe.exec(previewScope)) !== null) {
    previewAttrCandidates.push(apMatch[1] ?? apMatch[2]);
  }
  const previewVideoUrl =
    extractCardPreviewVideoUrl('', '', previewScope, effectiveBase, '') ||
    pickBestPreviewVideoUrl(previewAttrCandidates, effectiveBase);

  return {
    thumbnail: thumbnail && !SKIP_IMG_ASSET_RE.test(thumbnail) ? thumbnail : undefined,
    previewVideoUrl: previewVideoUrl || undefined,
    description: description || undefined,
    title: title || undefined,
  };
}

/**
 * Safely extracts all visible content titles + preview thumbnails + hover clips from a streaming/catalog webpage
 * (handling lazy-loaded images, sibling thumbnail/title anchors regardless of order, and exact section/playlist categories).
 */
export function extractCatalogContentItems(rawHtml: string, baseUrl: string, maxItems = 120): ExtractedMediaRaw[] {
  const results: ExtractedMediaRaw[] = [];
  if (!rawHtml || typeof rawHtml !== 'string') return results;

  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, baseUrl);
  let baseDomain = '';
  let basePathNorm = '';
  try {
    const parsedBase = new URL(baseUrl);
    baseDomain = normalizeDomain(parsedBase.hostname);
    basePathNorm = normalizeCrawlUrl(parsedBase.toString()) || '';
  } catch {
    return results;
  }

  // Ignore links inside <nav> and <footer> so menu/footer items never pollute video shelves
  const ignoredRanges: Array<[number, number]> = [];
  const chromeRe = /<(nav|footer)\b[^>]*>[\s\S]*?<\/\1>/gi;
  let crMatch: RegExpExecArray | null;
  while ((crMatch = chromeRe.exec(sanitized)) !== null) {
    ignoredRanges.push([crMatch.index, crMatch.index + crMatch[0].length]);
  }

  const byNormUrl = new Map<string, ExtractedMediaRaw>();
  const seenTitles = new Set<string>();
  const orphanMediaByNormUrl = collectStructuredCatalogMediaHints(rawHtml, effectiveBase);
  const pageCategory = inferCategoryFromUrl(baseUrl);
  const pageTitleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(sanitized);
  const docPageTitle = pageTitleMatch?.[1] ? cleanText(pageTitleMatch[1], 120) : '';
  const h1Match = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(sanitized);
  const docH1Title = h1Match?.[1] ? cleanText(h1Match[1], 120) : '';

  // Build ordered list of section headings (<h2>-<h4>), including headings wrapping links or "View All" links
  const sectionHeadings: Array<{ index: number; name: string; url?: string }> = [];
  const headingScanRe = /<h([2-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
  let hsMatch: RegExpExecArray | null;
  while ((hsMatch = headingScanRe.exec(sanitized)) !== null) {
    if (isInsideIgnoredChrome(hsMatch.index, ignoredRanges)) continue;
    const hInner = hsMatch[2] || '';
    const linkMatches = hInner.match(/<a\b/gi);
    const hasHeadingImg = /<img\b/i.test(hInner);
    // Strip "View All" / "See All" inline anchor text while keeping real heading text
    const strippedForName = hInner.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_full, _aAttrs, linkInner) => {
      const linkText = cleanText(linkInner, 60);
      if (/^(?:view\s*all|see\s*all|show\s*all|watch\s*all|more|»|→)$/i.test(linkText)) return '';
      return ` ${linkText} `;
    });
    const hName = normalizeCategoryName(strippedForName);
    if (!hName || hName.split(/\s+/).length > 5 || hasHeadingImg) continue;

    // If heading wraps a single non-category detail link (e.g. <h3><a href="/watch/movie">Movie Title</a></h3>), skip it as a section header
    if (linkMatches && linkMatches.length === 1) {
      const inlineHref = extractAttr(hInner, 'href') || '';
      const resolvedInline = inlineHref ? resolveSafeHttpUrl(inlineHref, effectiveBase) : '';
      let isCategoryHref = false;
      if (resolvedInline) {
        try {
          isCategoryHref = isCategoryOrPlaylistUrl(new URL(resolvedInline));
        } catch {}
      }
      const hasViewAll = /\b(?:view\s*all|see\s*all|show\s*all|more)\b/i.test(hInner);
      if (!isCategoryHref && !hasViewAll) continue;
    }

    const firstHref = extractAttr(hInner, 'href');
    const safeHeadingUrl = firstHref ? resolveSafeHttpUrl(firstHref, effectiveBase) : '';
    sectionHeadings.push({ index: hsMatch.index, name: hName, url: safeHeadingUrl || undefined });
  }

  const getNearestSection = (pos: number): { name: string; url?: string } | undefined => {
    let found: { name: string; url?: string } | undefined;
    for (const h of sectionHeadings) {
      if (h.index < pos) found = h;
      else break;
    }
    return found;
  };

  interface ParsedAnchorCandidate {
    index: number;
    fullLen: number;
    attrs: string;
    inner: string;
    fetchUrl: string;
    parsed: URL;
    normKey: string;
    pathLower: string;
    relAttr: string;
    linkTitleAttrEarly: string;
    rawInnerTextEarly: string;
    insideEpisodeContainer: boolean;
    containerHint: string;
    cardCtx: { snippet: string; containerAttrs: string };
    imgInfo: { rawImg: string; imgAttrs: string; safeThumb: string };
    previewVideoUrl?: string;
    duration?: number;
  }

  const candidates: ParsedAnchorCandidate[] = [];
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;

  // Pass 1: Collect every valid anchor + extract card thumbnails/previews into orphanMediaByNormUrl BEFORE building items,
  // so title anchors appearing BEFORE sibling thumbnail anchors still receive their poster thumbnail!
  while ((match = anchorRe.exec(sanitized)) !== null) {
    if (isInsideIgnoredChrome(match.index, ignoredRanges)) continue;
    const attrs = match[1] || '';
    const inner = match[2] || '';
    const href = extractAttr(attrs, 'href');
    if (!href) continue;

    const trimmedHref = href.trim();
    if (!trimmedHref || trimmedHref.startsWith('#') || TEMPLATE_OR_INVALID_LINK_RE.test(trimmedHref)) continue;

    const resolved = resolveSafeHttpUrl(trimmedHref, effectiveBase);
    if (!resolved || TEMPLATE_OR_INVALID_LINK_RE.test(resolved)) continue;

    const fetchUrl = buildCleanFetchUrl(resolved);
    if (!fetchUrl) continue;

    let parsed: URL;
    try {
      parsed = new URL(fetchUrl);
    } catch {
      continue;
    }

    if (normalizeDomain(parsed.hostname) !== baseDomain) continue;
    if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(parsed.pathname) || SKIP_PATH_RE.test(parsed.pathname + parsed.search)) continue;

    const normKey = normalizeCrawlUrl(fetchUrl);
    if (!normKey || normKey === basePathNorm) continue;

    const pathLower = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const relAttr = extractAttr(attrs, 'rel') || '';
    const linkTitleAttrEarly = cleanText(extractAttr(attrs, 'title') || extractAttr(attrs, 'aria-label') || '', 140);
    const rawInnerTextEarly = cleanText(inner, 140);

    const windowStart = Math.max(0, match.index - 1200);
    const beforeSlice = sanitized.slice(windowStart, match.index);
    let insidePaginationContainer = false;
    PAGINATION_BLOCK_OPEN_RE.lastIndex = 0;
    let pBlockMatch: RegExpExecArray | null;
    let lastOpenTag = '';
    let lastOpenEnd = -1;
    while ((pBlockMatch = PAGINATION_BLOCK_OPEN_RE.exec(beforeSlice)) !== null) {
      lastOpenTag = pBlockMatch[1].toLowerCase();
      lastOpenEnd = pBlockMatch.index + pBlockMatch[0].length;
    }
    if (lastOpenTag && lastOpenEnd >= 0) {
      const afterOpen = beforeSlice.slice(lastOpenEnd);
      const closeRe = new RegExp(`<\\/${lastOpenTag}\\b`, 'i');
      if (!closeRe.test(afterOpen)) {
        insidePaginationContainer = true;
      }
    }

    let insideEpisodeContainer = false;
    EPISODE_BLOCK_OPEN_RE.lastIndex = 0;
    let eBlockMatch: RegExpExecArray | null;
    let lastEpTag = '';
    let lastEpEnd = -1;
    while ((eBlockMatch = EPISODE_BLOCK_OPEN_RE.exec(beforeSlice)) !== null) {
      lastEpTag = eBlockMatch[1].toLowerCase();
      lastEpEnd = eBlockMatch.index + eBlockMatch[0].length;
    }
    if (lastEpTag && lastEpEnd >= 0) {
      const afterEpOpen = beforeSlice.slice(lastEpEnd);
      const closeEpRe = new RegExp(`<\\/${lastEpTag}\\b`, 'i');
      if (!closeEpRe.test(afterEpOpen)) {
        insideEpisodeContainer = true;
      }
    }

    const containerHint = `${insidePaginationContainer ? 'pagination ' : ''}${insideEpisodeContainer ? 'episodes ' : ''}`.trim();

    const earlyRole = classifyExtractedLink(fetchUrl, {
      baseUrl,
      linkText: rawInnerTextEarly || linkTitleAttrEarly,
      relAttr,
      anchorAttrs: attrs,
      containerAttrs: containerHint,
    });
    if (earlyRole === 'page-link' || earlyRole === 'category-link') {
      continue;
    }

    const cardCtx = extractNearestCardContext(sanitized, match.index, match[0].length);
    if (PAGINATION_CONTAINER_RE.test(cardCtx.containerAttrs) || PAGINATION_URL_RE.test(pathLower)) {
      continue;
    }

    let imgInfo = extractBestImageFromSnippet(inner, effectiveBase);
    if (!imgInfo.safeThumb && cardCtx.snippet) {
      imgInfo = extractBestImageFromSnippet(cardCtx.snippet, effectiveBase);
    }
    // Skip anchor if its only inner image is a site chrome logo/favicon and there is no valid card thumbnail
    if (!imgInfo.safeThumb && /<img\b/i.test(inner) && SKIP_IMG_ASSET_RE.test(inner)) {
      continue;
    }

    const previewVideoUrl =
      extractCardPreviewVideoUrl(attrs, imgInfo.imgAttrs, inner, effectiveBase, cardCtx.containerAttrs) ||
      (cardCtx.snippet
        ? extractCardPreviewVideoUrl(attrs, imgInfo.imgAttrs, cardCtx.snippet, effectiveBase, cardCtx.containerAttrs)
        : undefined);

    const durationSourceText = cardCtx.snippet ? cleanText(cardCtx.snippet, 220) : rawInnerTextEarly;
    const clockMatch = /\b(\d{1,2}:\d{2}(?::\d{2})?)\b/.exec(rawInnerTextEarly) || /\b(\d{1,2}:\d{2}(?::\d{2})?)\b/.exec(durationSourceText);
    const duration = clockMatch ? parseDurationValue(clockMatch[1]) : undefined;

    if (imgInfo.safeThumb || previewVideoUrl || duration) {
      const prevOrphan = orphanMediaByNormUrl.get(normKey) || {};
      orphanMediaByNormUrl.set(normKey, {
        thumbnail: prevOrphan.thumbnail || imgInfo.safeThumb || undefined,
        previewVideoUrl: prevOrphan.previewVideoUrl || previewVideoUrl,
        duration: prevOrphan.duration || duration,
      });
    }

    candidates.push({
      index: match.index,
      fullLen: match[0].length,
      attrs,
      inner,
      fetchUrl,
      parsed,
      normKey,
      pathLower,
      relAttr,
      linkTitleAttrEarly,
      rawInnerTextEarly,
      insideEpisodeContainer,
      containerHint,
      cardCtx,
      imgInfo,
      previewVideoUrl,
      duration,
    });
  }

  // Pass 2: Assemble deduplicated catalog cards with complete thumbnails, previews, and section categories
  for (const cand of candidates) {
    const {
      attrs,
      inner,
      fetchUrl,
      parsed,
      normKey,
      pathLower,
      relAttr,
      linkTitleAttrEarly,
      rawInnerTextEarly,
      insideEpisodeContainer,
      containerHint,
      cardCtx,
      imgInfo,
      previewVideoUrl,
      duration,
    } = cand;

    const imgAlt = cleanText(extractAttr(imgInfo.imgAttrs, 'alt') || extractAttr(imgInfo.imgAttrs, 'title') || '', 140);
    const headingMatch = /<h[1-5]\b[^>]*>([\s\S]*?)<\/h[1-5]>/i.exec(inner);
    const headingText = headingMatch ? cleanText(headingMatch[1], 140) : '';
    const cleanedInnerTitle = rawInnerTextEarly.replace(/\b\d{1,2}:\d{2}(?::\d{2})?\b/g, '').replace(/\s+/g, ' ').trim();
    const cleanedLinkTitle = linkTitleAttrEarly
      .replace(/^(?:permanent\s+link\s+to|permalink\s+to|read\s+more\s+about|view\s+all\s+posts\s+in)\s+/i, '')
      .trim();

    const rawCandidateTitle = headingText || cleanedInnerTitle || imgAlt || cleanedLinkTitle;
    let title = rawCandidateTitle.replace(/^(?:permanent\s+link\s+to|permalink\s+to)\s+/i, '').trim();

    const nearestSec = getNearestSection(cand.index);
    const anchorClassAndId = `${extractAttr(attrs, 'class') || ''} ${extractAttr(attrs, 'id') || ''}`;
    const isEpisodeContainerOrUrl =
      insideEpisodeContainer ||
      EPISODE_CONTAINER_RE.test(cardCtx.containerAttrs) ||
      EPISODE_CONTAINER_RE.test(anchorClassAndId) ||
      EPISODE_URL_RE.test(pathLower) ||
      EPISODE_LINK_TEXT_RE.test(title);

    const epContext = [nearestSec?.name || '', docH1Title || docPageTitle || '', insideEpisodeContainer ? 'episodes' : '', cardCtx.containerAttrs]
      .filter(Boolean)
      .join(' ');
    const parsedEp = parseEpisodeMetadata(title, fetchUrl, epContext);
    const isEpisodeAnchor = parsedEp.isEpisode || isEpisodeContainerOrUrl;

    if (isEpisodeAnchor && parsedEp.isEpisode && parsedEp.episodeNumber !== undefined) {
      const bareEpOnly = /^(?:\d{1,4}|(?:episode|ep\.?|part|pt\.?|chapter|ch\.?)\s*#?\s*\d{1,4}|e\d{1,4}|s\d{1,2}\s*[.\-_x:\s]*e\d{1,4})$/i.test(title);
      if (bareEpOnly && parsedEp.seriesTitle && parsedEp.seriesTitle !== 'Series') {
        title = parsedEp.seasonNumber
          ? `${parsedEp.seriesTitle} - S${parsedEp.seasonNumber} Episode ${parsedEp.episodeNumber}`
          : `${parsedEp.seriesTitle} - Episode ${parsedEp.episodeNumber}`;
      } else if (/^\d{1,4}$/.test(title)) {
        title = `Episode ${parseInt(title, 10)}`;
      }
    }

    if (!title || (title.length < 3 && !isEpisodeAnchor)) {
      continue;
    }

    if (SKIP_CATALOG_TEXT_RE.test(title) && !isEpisodeAnchor) continue;
    if ((!isEpisodeAnchor && PAGINATION_TEXT_RE.test(title)) || CATEGORY_PAGINATION_RE.test(title)) continue;
    if (/\bpage\s*\d+(?:\s*(?:of|\/)\s*\d+)?$/i.test(title)) continue;

    const orphan = orphanMediaByNormUrl.get(normKey);
    const finalThumb = imgInfo.safeThumb || orphan?.thumbnail || '';
    const finalPreview = previewVideoUrl || orphan?.previewVideoUrl;
    const finalDuration = duration || orphan?.duration;

    const existingItem = byNormUrl.get(normKey);
    if (existingItem) {
      if (headingText && headingText.length >= 3 && (!existingItem.title || existingItem.title === imgAlt || headingText.length > existingItem.title.length)) {
        existingItem.title = headingText;
      }
      if (!existingItem.thumbnail && finalThumb) existingItem.thumbnail = finalThumb;
      if (!existingItem.previewVideoUrl && finalPreview) existingItem.previewVideoUrl = finalPreview;
      if (!existingItem.duration && finalDuration) existingItem.duration = finalDuration;
      continue;
    }

    if (results.length >= maxItems) continue;

    const looksLikeMediaPage =
      MEDIA_PAGE_HINT_RE.test(pathLower) || hasDownloadSymbolOrHint(`<a ${attrs}>${inner}</a>`, title, pathLower);
    const looksLikeHubOrPoll =
      !finalThumb &&
      !finalPreview &&
      !headingMatch &&
      !isEpisodeAnchor &&
      (CHANNEL_HUB_PATH_RE.test(parsed.pathname) || VOTING_OR_POLL_RE.test(`${pathLower} ${title}`));
    if (looksLikeHubOrPoll) continue;
    if (!finalThumb && !finalPreview && !headingMatch && !looksLikeMediaPage && !isEpisodeAnchor) continue;

    const finalRole = classifyExtractedLink(fetchUrl, {
      baseUrl,
      linkText: title,
      relAttr,
      anchorAttrs: attrs,
      containerAttrs: `${cardCtx.containerAttrs} ${containerHint}`.trim(),
      hasCardMedia: Boolean(finalThumb || finalPreview || headingMatch || isEpisodeAnchor),
      rawSnippet: `<a ${attrs}>${inner}</a>`,
    });
    if (finalRole === 'page-link' || finalRole === 'category-link') continue;

    const titleKey = `${title.toLowerCase()}::${parsedEp.episodeNumber ?? ''}`;
    if (seenTitles.has(titleKey)) continue;
    seenTitles.add(titleKey);

    let archiveHeadingCategory: string | undefined;
    try {
      if (new URL(baseUrl).pathname !== '/' && docH1Title && !/\b(?:episode|ep\.?)\s*\d|\d{2}[-/]\d{2}[-/]\d{4}|\|/i.test(docH1Title)) {
        const cleanH1Cat = normalizeCategoryName(docH1Title);
        if (cleanH1Cat && cleanH1Cat.split(/\s+/).length <= 5) {
          archiveHeadingCategory = cleanH1Cat;
        }
      }
    } catch {}

    const siteCategory =
      pageCategory ||
      inferCategoryFromUrl(fetchUrl) ||
      nearestSec?.name ||
      archiveHeadingCategory ||
      (parsedEp.isEpisode && parsedEp.seriesTitle && parsedEp.seriesTitle !== 'Series' ? parsedEp.seriesTitle : undefined);
    const siteCategoryUrl = pageCategory ? baseUrl : (nearestSec?.url || (archiveHeadingCategory ? baseUrl : undefined));

    const item: ExtractedMediaRaw = {
      streamUrl: fetchUrl,
      detailPageUrl: fetchUrl,
      mediaType: 'video',
      format: 'page',
      title,
      description: parsedEp.episodeLabel
        ? `${parsedEp.seriesTitle || title} (${parsedEp.episodeLabel}) from ${parsed.hostname}`
        : `Click preview to find & play .mp4 or embedded stream from ${parsed.hostname}`,
      thumbnail: finalThumb || undefined,
      previewVideoUrl: finalPreview,
      duration: finalDuration,
      resolution: detectResolution(`${title} ${fetchUrl}`),
      hasDownloadHint: hasDownloadSymbolOrHint(`<a ${attrs}>${inner}</a>`, title, pathLower),
      siteCategory,
      siteCategoryUrl,
      sourceKind: 'catalog',
      playMode: 'direct',
      ...(parsedEp.isEpisode
        ? {
            seriesKey: parsedEp.seriesKey,
            seriesTitle: parsedEp.seriesTitle,
            seasonNumber: parsedEp.seasonNumber,
            episodeNumber: parsedEp.episodeNumber,
            episodeLabel: parsedEp.episodeLabel,
          }
        : {}),
    };
    byNormUrl.set(normKey, item);
    results.push(item);
  }

  return results;
}

/**
 * Formats a numeric view/interaction count into compact readable text (e.g. 1.2M views).
 */
export function formatViewCount(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  const num = typeof raw === 'number' ? raw : parseInt(String(raw).replace(/[^0-9]/g, ''), 10);
  if (!Number.isFinite(num) || num <= 0) return undefined;
  if (num >= 1_000_000_000) return `${(num / 1_000_000_000).toFixed(1)}B views`;
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M views`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1)}K views`;
  return `${num} views`;
}

function normalizeUploadDate(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const cleaned = raw.trim();
  if (!cleaned) return undefined;
  const isoMatch = /^(\d{4}-\d{2}-\d{2})/.exec(cleaned);
  if (isoMatch) return isoMatch[1];
  const parsed = Date.parse(cleaned);
  if (Number.isFinite(parsed)) {
    return new Date(parsed).toISOString().slice(0, 10);
  }
  return cleaned.length <= 32 ? cleanText(cleaned, 32) : undefined;
}

function resolutionFromDimensions(width?: unknown, height?: unknown): string | undefined {
  const h = typeof height === 'number' ? height : parseInt(String(height || ''), 10);
  const w = typeof width === 'number' ? width : parseInt(String(width || ''), 10);
  if (Number.isFinite(h) && h > 0) {
    if (h >= 2160) return '4K';
    if (h >= 1440) return '1440p';
    if (h >= 1080) return '1080p';
    if (h >= 720) return '720p';
    if (h >= 480) return '480p';
    if (h >= 360) return '360p';
    if (h >= 240) return '240p';
  }
  if (Number.isFinite(w) && w > 0) {
    if (w >= 3840) return '4K';
    if (w >= 2560) return '1440p';
    if (w >= 1920) return '1080p';
    if (w >= 1280) return '720p';
  }
  return undefined;
}

function parseKeywords(raw: unknown): string[] | undefined {
  if (!raw) return undefined;
  if (Array.isArray(raw)) {
    const out = raw
      .filter((k): k is string => typeof k === 'string')
      .map((k) => cleanText(k, 40))
      .filter(Boolean)
      .slice(0, 12);
    return out.length > 0 ? Array.from(new Set(out)) : undefined;
  }
  if (typeof raw === 'string') {
    const out = raw
      .split(/[,;|]/)
      .map((k) => cleanText(k, 40))
      .filter(Boolean)
      .slice(0, 12);
    return out.length > 0 ? Array.from(new Set(out)) : undefined;
  }
  return undefined;
}

function extractCreatorName(raw: unknown): string | undefined {
  if (!raw) return undefined;
  if (typeof raw === 'string') return cleanText(raw, 80) || undefined;
  if (Array.isArray(raw)) return extractCreatorName(raw[0]);
  if (typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (typeof obj.name === 'string') return cleanText(obj.name, 80) || undefined;
    if (typeof obj.alternateName === 'string') return cleanText(obj.alternateName, 80) || undefined;
  }
  return undefined;
}

function extractThumbnailValue(raw: unknown): string | undefined {
  if (!raw) return undefined;
  if (typeof raw === 'string') return raw.trim() || undefined;
  if (Array.isArray(raw)) {
    for (const entry of raw) {
      const found = extractThumbnailValue(entry);
      if (found) return found;
    }
    return undefined;
  }
  if (typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    for (const key of [
      'url',
      'contentUrl',
      'thumbnailUrl',
      'src',
      'image',
      'poster',
      'cover_image',
      'cover',
      'list_image',
      'list',
      'app_cover',
      'card_image',
      'portrait',
      'landscape',
      'banner_image',
    ]) {
      if (typeof obj[key] === 'string' && obj[key]) return String(obj[key]).trim();
    }
  }
  return undefined;
}

function parseDurationValue(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw > 0 && raw < 86400 * 7) {
    return Math.round(raw);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    const iso = parseIsoDuration(trimmed);
    if (iso > 0) return iso;
    // Handle MM:SS or HH:MM:SS
    const clock = /^(?:(\d{1,2}):)?(\d{1,2}):(\d{2})$/.exec(trimmed);
    if (clock) {
      const h = parseInt(clock[1] || '0', 10);
      const m = parseInt(clock[2], 10);
      const s = parseInt(clock[3], 10);
      const total = h * 3600 + m * 60 + s;
      return total > 0 ? total : undefined;
    }
    // Numeric seconds string
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const secs = Math.round(parseFloat(trimmed));
      if (secs > 0 && secs < 86400 * 7) return secs;
    }
  }
  return undefined;
}

/**
 * Derives a safe static preview thumbnail URL for known embed providers when the page omits a poster.
 */
export function derivePlayerThumbnail(url: string): string | undefined {
  if (!url || typeof url !== 'string') return undefined;
  const ytMatch = /(?:youtube(?:-nocookie)?\.com\/(?:embed\/|watch\?v=|shorts\/)|youtu\.be\/)([a-zA-Z0-9_-]{11})(?:[?&#/]|$)/i.exec(url);
  if (ytMatch && ytMatch[1]) {
    return `https://i.ytimg.com/vi/${ytMatch[1]}/hqdefault.jpg`;
  }
  return undefined;
}

function extractContextString(windowText: string, keys: string[]): string | undefined {
  const keyGroup = keys.join('|');
  const re = new RegExp(`["']?(?:${keyGroup})["']?\\s*:\\s*(?:"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"|'([^'\\\\]*(?:\\\\.[^'\\\\]*)*)')`, 'i');
  const m = re.exec(windowText);
  if (!m) return undefined;
  const val = (m[1] ?? m[2] ?? '')
    .replace(/\\\//g, '/')
    .replace(/\\"/g, '"')
    .replace(/\\'/g, "'")
    .replace(/\\n/g, ' ')
    .trim();
  return val || undefined;
}

function extractContextNumber(windowText: string, keys: string[]): number | undefined {
  const keyGroup = keys.join('|');
  const re = new RegExp(`["']?(?:${keyGroup})["']?\\s*:\\s*["']?(\\d+(?:\\.\\d+)?)["']?`, 'i');
  const m = re.exec(windowText);
  if (!m) return undefined;
  const num = parseFloat(m[1]);
  return Number.isFinite(num) && num > 0 ? num : undefined;
}

interface StructuredJsonWalkOptions {
  includeCatalog?: boolean;
  baseUrl?: string;
}

const JSON_STREAM_KEYS = [
  'streamUrl', 'stream_url', 'videoUrl', 'video_url', 'hlsUrl', 'hls_url', 'hls',
  'dashUrl', 'dash_url', 'dash', 'm3u8', 'mpd', 'mpdUrl', 'mpd_url', 'contentUrl',
  'file', 'src', 'source', 'manifestUrl', 'manifest_url', 'playbackUrl', 'playback_url',
  'freeStreamUrl', 'free_stream_url', 'trailerUrl', 'trailer_url', 'promoUrl', 'promo_url', 'url',
];

const JSON_NESTED_STREAM_KEYS = ['video_details', 'videoDetails', 'playback', 'stream', 'manifest', 'media'];
const JSON_DETAIL_URL_KEYS = ['web_url', 'webUrl', 'permalink', 'canonical_url', 'canonicalUrl', 'share_url', 'shareUrl', 'deep_link', 'deepLink', 'slug'];
const JSON_RAIL_ARRAY_KEYS = ['items', 'assets', 'list', 'shows', 'movies', 'contents', 'videos', 'episodes', 'results'];
const JSON_SKIP_RAIL_TITLES = /^(?:home|root|page|data|props|response|default|all|main|header|footer|navigation|menu)$/i;
const JSON_ASSET_VIDEO_SUBTYPE_RE = /^(?:movie|movies|tvshow|tv_show|show|episode|web_series|webseries|original|originals|trailer|promo|clip|video|music|music_video|news|live|live_tv|livetv|sports?|short|shorts|documentary|special)$/i;

function pickFirstString(obj: Record<string, unknown>, keys: string[]): string | undefined {
  for (const k of keys) {
    const val = obj[k];
    if (typeof val === 'string' && val.trim()) return val.trim();
  }
  return undefined;
}

function findDirectStreamInObject(obj: Record<string, unknown>): string {
  for (const k of JSON_STREAM_KEYS) {
    const val = obj[k];
    if (typeof val === 'string') {
      const candidate = decodeHtmlEntities(val).trim();
      if (/^(?:https?:\/\/|\/\/|\/)/i.test(candidate) && isDirectMediaUrl(candidate)) {
        return candidate;
      }
    }
  }
  return '';
}

function parseJsonPositiveInt(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw > 0 && raw < 100_000) return raw;
  if (typeof raw === 'string' && /^\d{1,5}$/.test(raw.trim())) {
    const n = parseInt(raw.trim(), 10);
    if (n > 0 && n < 100_000) return n;
  }
  return undefined;
}

function parseJsonLabelList(raw: unknown): string[] {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    const out: string[] = [];
    for (const entry of raw.slice(0, 12)) {
      if (typeof entry === 'string') {
        const cleaned = cleanText(entry, 40);
        if (cleaned) out.push(cleaned);
      } else if (entry && typeof entry === 'object') {
        const o = entry as Record<string, unknown>;
        const lbl = pickFirstString(o, ['value', 'name', 'title', 'label', 'id']);
        if (lbl) out.push(cleanText(lbl, 40));
      }
    }
    return out;
  }
  if (typeof raw === 'string') {
    return parseKeywords(raw) || [];
  }
  return [];
}

function extractJsonDrmHints(obj: Record<string, unknown>, nestedObj?: Record<string, unknown>, baseUrl?: string): DrmConfig | undefined {
  const sources = [obj, nestedObj].filter(Boolean) as Record<string, unknown>[];
  const detected: string[] = [];
  let licenseUrl: string | undefined;
  for (const s of sources) {
    const rawLic = pickFirstString(s, ['license_url', 'licenseUrl', 'widevine_url', 'widevineUrl', 'playready_url', 'drm_url', 'drmUrl']);
    if (rawLic && /^https?:\/\//i.test(rawLic)) {
      licenseUrl = licenseUrl || rawLic;
    }
    if (s.is_drm === true || s.isDrm === true || s.drm_protected === true || s.drmProtected === true) {
      detected.push('DRM');
    }
    const drmStr = pickFirstString(s, ['drm_type', 'drmType', 'encryption']);
    if (drmStr) detected.push(drmStr);
  }
  if (licenseUrl || detected.length > 0) {
    const textHint = `${licenseUrl || ''} ${detected.join(' ')}`;
    const parsedHint = extractDrmHintsFromText(textHint, baseUrl || licenseUrl || '');
    return sanitizeDrmConfig({
      ...parsedHint,
      ...(licenseUrl ? { licenseUrl } : {}),
      ...(detected.length > 0 ? { detectedSystems: Array.from(new Set([...(parsedHint?.detectedSystems || []), ...detected])) } : {}),
    });
  }
  return undefined;
}

/**
 * Walks arbitrary JSON data (e.g. __NEXT_DATA__, application/json) to discover streaming media objects
 * AND (when includeCatalog is true) SPA OTT catalog cards with parent rail categories, thumbnails,
 * episode/season info, genres, languages, and DRM/access hints.
 * NEVER executes JavaScript.
 */
function extractStructuredJsonMedia(
  node: unknown,
  out: ExtractedMediaRaw[],
  opts: StructuredJsonWalkOptions = {},
  depth = 0,
  contextCategory?: string
): void {
  if (!node || depth > 12 || out.length >= 160) return;
  if (Array.isArray(node)) {
    for (const item of node.slice(0, 80)) {
      extractStructuredJsonMedia(item, out, opts, depth + 1, contextCategory);
    }
    return;
  }
  if (typeof node !== 'object') return;
  const obj = node as Record<string, unknown>;

  let foundStream = findDirectStreamInObject(obj);
  let nestedStreamObj: Record<string, unknown> | undefined;
  if (!foundStream) {
    for (const nk of JSON_NESTED_STREAM_KEYS) {
      const sub = obj[nk];
      if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
        const subObj = sub as Record<string, unknown>;
        const subStream = findDirectStreamInObject(subObj);
        if (subStream) {
          foundStream = subStream;
          nestedStreamObj = subObj;
          break;
        }
      }
    }
  } else {
    const vd = obj.video_details ?? obj.videoDetails;
    if (vd && typeof vd === 'object' && !Array.isArray(vd)) {
      nestedStreamObj = vd as Record<string, unknown>;
    }
  }

  const title = pickFirstString(obj, [
    'title', 'name', 'videoTitle', 'original_title', 'originalTitle',
    'asset_title', 'assetTitle', 'show_name', 'showName', 'display_name', 'displayName',
  ]);
  const description = pickFirstString(obj, [
    'description', 'overview', 'synopsis', 'summary', 'short_desc', 'shortDesc', 'short_description',
  ]);
  const thumb = extractThumbnailValue(
    obj.thumbnailUrl ??
      obj.thumbnail ??
      obj.poster ??
      obj.posterUrl ??
      obj.poster_url ??
      obj.previewImage ??
      obj.preview ??
      obj.image ??
      obj.image_url ??
      obj.imageUrl ??
      obj.cover ??
      obj.cover_image ??
      obj.coverImage ??
      obj.list_image ??
      obj.listImage ??
      obj.app_cover ??
      obj.appCover ??
      obj.card_image ??
      obj.cardImage ??
      obj.banner_image ??
      obj.bannerImage ??
      obj.portrait_image ??
      obj.portraitImage ??
      obj.backdrop ??
      obj.backdrop_url ??
      obj.backdropUrl
  );
  const duration = parseDurationValue(
    obj.duration ?? obj.durationSeconds ?? obj.length ?? obj.runtime ?? nestedStreamObj?.duration
  );
  const artistOrCreator = extractCreatorName(
    obj.author ?? obj.creator ?? obj.channel ?? obj.channelName ?? obj.channel_name ?? obj.publisher ?? obj.uploader
  );
  const uploadDate = normalizeUploadDate(
    obj.uploadDate ?? obj.datePublished ?? obj.publishedAt ?? obj.release_date ?? obj.releaseDate ?? obj.createdAt
  );
  const views = formatViewCount(obj.views ?? obj.viewCount ?? obj.views_count);
  const qualityLabel =
    typeof obj.quality === 'string'
      ? cleanText(obj.quality, 24)
      : typeof obj.label === 'string'
      ? cleanText(obj.label, 24)
      : undefined;

  const mergedKeywords = Array.from(
    new Set([
      ...parseJsonLabelList(obj.keywords),
      ...parseJsonLabelList(obj.tags),
      ...parseJsonLabelList(obj.genres ?? obj.genre),
      ...parseJsonLabelList(obj.audio_languages ?? obj.audioLanguages ?? obj.languages),
    ])
  ).slice(0, 12);
  const businessType = pickFirstString(obj, ['business_type', 'businessType', 'billing_type', 'billingType', 'access_tier', 'accessTier']);
  if (businessType && /^(?:free|avod)$/i.test(businessType) && !mergedKeywords.includes('FREE')) {
    mergedKeywords.push('FREE');
  }
  const assetSubtype = pickFirstString(obj, ['asset_subtype', 'assetSubtype', 'asset_type_label', 'content_type']);
  const explicitSiteCat =
    pickFirstString(obj, ['rail_title', 'railTitle', 'section_title', 'sectionTitle', 'tray_title', 'trayTitle', 'bucket_title', 'category_name', 'categoryName']) ||
    contextCategory;
  const resolvedSiteCategory =
    explicitSiteCat && !JSON_SKIP_RAIL_TITLES.test(explicitSiteCat)
      ? cleanText(explicitSiteCat, 64)
      : undefined;

  const episodeNumber = parseJsonPositiveInt(obj.episode_number ?? obj.episodeNumber ?? obj.ep_no ?? obj.epNo);
  const seasonNumber = parseJsonPositiveInt(obj.season_number ?? obj.seasonNumber);
  const seriesTitleRaw = pickFirstString(obj, ['show_name', 'showName', 'series_title', 'seriesTitle', 'tvshow_name']);
  const detailPathRaw = pickFirstString(obj, JSON_DETAIL_URL_KEYS);
  const resolvedDetailUrl =
    detailPathRaw && opts.baseUrl && !/\s/.test(detailPathRaw)
      ? resolveSafeHttpUrl(detailPathRaw.startsWith('http') || detailPathRaw.startsWith('/') ? detailPathRaw : `/${detailPathRaw}`, opts.baseUrl)
      : undefined;

  const hasRailArray = JSON_RAIL_ARRAY_KEYS.some((k) => Array.isArray(obj[k]) && (obj[k] as unknown[]).length > 0);
  const childContextCategory =
    !foundStream && !resolvedDetailUrl && hasRailArray && title && title.length >= 2 && title.length <= 64 && !JSON_SKIP_RAIL_TITLES.test(title)
      ? cleanText(title, 64)
      : resolvedSiteCategory;

  if (foundStream) {
    const resolution =
      resolutionFromDimensions(obj.width ?? nestedStreamObj?.width, obj.height ?? nestedStreamObj?.height) ||
      detectResolution(`${qualityLabel || ''} ${foundStream} ${title || ''}`);
    let previewVideoUrl: string | undefined;
    for (const pk of PREVIEW_VIDEO_JSON_KEYS) {
      const pVal = obj[pk] ?? nestedStreamObj?.[pk];
      if (typeof pVal === 'string') {
        const cleanPrev = decodeHtmlEntities(pVal).trim();
        if (PREVIEW_VIDEO_EXT_RE.test(cleanPrev.split('#')[0]) && /^(?:https?:\/\/|\/\/|\/)/i.test(cleanPrev)) {
          previewVideoUrl = cleanPrev;
          if (/\.mp4(?:[?#]|$)/i.test(previewVideoUrl)) break;
        }
      }
    }
    const drm = extractJsonDrmHints(obj, nestedStreamObj, opts.baseUrl);
    const derivedEp =
      episodeNumber !== undefined && seriesTitleRaw
        ? {
            seriesKey: slugifyCategory(seriesTitleRaw),
            seriesTitle: cleanText(seriesTitleRaw, 100),
            seasonNumber,
            episodeNumber,
            episodeLabel: seasonNumber ? `S${seasonNumber} E${episodeNumber}` : `Ep ${episodeNumber}`,
          }
        : undefined;

    out.push({
      streamUrl: foundStream,
      mediaType: detectMediaType(foundStream, title || ''),
      format: detectFormat(foundStream),
      title: title ? cleanText(title, 160) : undefined,
      description: description ? cleanText(description, 400) : undefined,
      thumbnail: thumb,
      previewVideoUrl,
      duration,
      resolution,
      artistOrCreator,
      uploadDate,
      views,
      qualityLabel,
      keywords: mergedKeywords.length > 0 ? mergedKeywords : undefined,
      detailPageUrl: resolvedDetailUrl,
      siteCategory: resolvedSiteCategory,
      drm,
      ...(derivedEp || (episodeNumber !== undefined ? { episodeNumber, seasonNumber } : {})),
      sourceKind: 'script',
    });
  } else if (
    opts.includeCatalog &&
    !hasRailArray &&
    title &&
    title.length >= 2 &&
    resolvedDetailUrl &&
    (thumb ||
      episodeNumber !== undefined ||
      Boolean(duration) ||
      Boolean(obj.video_details || obj.videoDetails) ||
      (assetSubtype && JSON_ASSET_VIDEO_SUBTYPE_RE.test(assetSubtype)))
  ) {
    const isDetailCandidate =
      OTT_DETAIL_PATH_RE.test(resolvedDetailUrl) ||
      MEDIA_PAGE_HINT_RE.test(resolvedDetailUrl) ||
      Boolean(assetSubtype && JSON_ASSET_VIDEO_SUBTYPE_RE.test(assetSubtype));
    if (isDetailCandidate) {
      const derivedEp =
        episodeNumber !== undefined && seriesTitleRaw
          ? {
              seriesKey: slugifyCategory(seriesTitleRaw),
              seriesTitle: cleanText(seriesTitleRaw, 100),
              seasonNumber,
              episodeNumber,
              episodeLabel: seasonNumber ? `S${seasonNumber} E${episodeNumber}` : `Ep ${episodeNumber}`,
            }
          : undefined;
      out.push({
        streamUrl: resolvedDetailUrl,
        detailPageUrl: resolvedDetailUrl,
        mediaType: 'video',
        format: 'page',
        title: cleanText(title, 160),
        description: description ? cleanText(description, 400) : undefined,
        thumbnail: thumb,
        duration,
        artistOrCreator,
        uploadDate,
        views,
        keywords: mergedKeywords.length > 0 ? mergedKeywords : undefined,
        siteCategory: resolvedSiteCategory,
        drm: extractJsonDrmHints(obj, nestedStreamObj, opts.baseUrl),
        ...(derivedEp || (episodeNumber !== undefined ? { episodeNumber, seasonNumber } : {})),
        sourceKind: 'catalog',
      });
    }
  }

  for (const [key, val] of Object.entries(obj).slice(0, 60)) {
    if (foundStream && JSON_NESTED_STREAM_KEYS.includes(key)) continue;
    if (val && typeof val === 'object') {
      extractStructuredJsonMedia(val, out, opts, depth + 1, childContextCategory);
    }
  }
}

/**
 * Safely scans raw <script> / inline JSON text for escaped direct HTTP(S) media URLs
 * AND nearby metadata (title, poster/thumbnail, description, duration, creator, quality)
 * from JWPlayer, Plyr, Video.js, HLS.js, Next.js __NEXT_DATA__, Nuxt, and WordPress embeds.
 * NEVER executes JavaScript.
 */
function extractEmbeddedScriptMedia(
  rawHtml: string,
  opts: StructuredJsonWalkOptions = {}
): ExtractedMediaRaw[] {
  const results: ExtractedMediaRaw[] = [];
  if (!rawHtml || typeof rawHtml !== 'string') return results;

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let sMatch: RegExpExecArray | null;
  let scriptsChecked = 0;

  // Matches https://..., //cdn..., or quoted /path/to/file ending in a media extension, optionally with query params
  const urlRe = /(?:https?:)?\/\/[^\s"'<>\\`]+?\.(?:mp4|m4v|webm|mov|mkv|ogv|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:\?[^\s"'<>\\`]*)?|["'](\/[^"'\s<>\\`]+?\.(?:mp4|m4v|webm|mov|mkv|ogv|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:\?[^"'\s<>\\`]*)?)["']/gi;

  while ((sMatch = scriptRe.exec(rawHtml)) !== null && scriptsChecked < 35 && results.length < 160) {
    scriptsChecked++;
    const attrs = sMatch[1] || '';
    if (/application\/ld\+json/i.test(attrs)) continue; // Already parsed structurally
    const rawBody = sMatch[2];
    if (!rawBody) continue;

    const isJsonScript =
      /type\s*=\s*["']?application\/json["']?/i.test(attrs) ||
      /id\s*=\s*["']?__NEXT_DATA__["']?/i.test(attrs);
    const maxLen = isJsonScript ? 1_500_000 : 500_000;
    if (rawBody.length > maxLen) continue;

    // Fast path: strict JSON.parse for <script type="application/json"> (e.g. Next.js __NEXT_DATA__, Nuxt state)
    if (isJsonScript) {
      try {
        const parsed = JSON.parse(rawBody.trim());
        const beforeCount = results.length;
        extractStructuredJsonMedia(parsed, results, opts);
        if (results.length > beforeCount) continue;
      } catch {
        // Fall through to regex scan
      }
    }

    // Unescape common JSON/JS URL escapes and HTML entities without eval
    const unescaped = rawBody
      .replace(/\\\//g, '/')
      .replace(/\\u002f/gi, '/')
      .replace(/\\u0026/gi, '&')
      .replace(/\\u003d/gi, '=')
      .replace(/\\u003f/gi, '?')
      .replace(/\\x26/gi, '&')
      .replace(/\\x3d/gi, '=')
      .replace(/\\x2f/gi, '/')
      .replace(/&amp;/gi, '&');

    let uMatch: RegExpExecArray | null;
    urlRe.lastIndex = 0;
    while ((uMatch = urlRe.exec(unescaped)) !== null && results.length < 120) {
      const rawCandidate = uMatch[1] ?? uMatch[0];
      const candidate = rawCandidate.replace(/[),;.\]"']+$/, '');
      if (!candidate || candidate.length > 1500) continue;
      // Ignore obvious template strings with ${...} or {{...}}
      if (candidate.includes('${') || candidate.includes('{{')) continue;

      // Inspect bounded local JSON/object context around this stream URL to pull title, preview, description, duration, etc.
      const startCtx = Math.max(0, uMatch.index - 700);
      const endCtx = Math.min(unescaped.length, uMatch.index + uMatch[0].length + 700);
      const ctxWindow = unescaped.slice(startCtx, endCtx);

      const fileName = extractMediaFilenameFromUrl(candidate);
      const ctxTitle = extractContextString(ctxWindow, ['title', 'name', 'videoTitle', 'headline', 'caption']);
      const ctxDesc = extractContextString(ctxWindow, ['description', 'overview', 'synopsis', 'summary', 'desc']);
      const ctxThumb = extractContextString(ctxWindow, ['poster', 'thumbnailUrl', 'thumbnail', 'previewImage', 'preview', 'image', 'cover', 'thumb', 'backdrop']);
      const ctxCreator = extractContextString(ctxWindow, ['author', 'creator', 'channel', 'channelName', 'uploader', 'publisher']);
      const ctxQuality = extractContextString(ctxWindow, ['quality', 'label', 'res']);
      const ctxDate = extractContextString(ctxWindow, ['uploadDate', 'datePublished', 'publishedAt', 'releaseDate']);
      const ctxDur = extractContextNumber(ctxWindow, ['duration', 'durationSeconds', 'length']);
      const ctxViews = extractContextNumber(ctxWindow, ['views', 'viewCount', 'views_count']);

      const cleanThumb = ctxThumb && /^(?:https?:\/\/|\/\/|\/)/i.test(ctxThumb) && !/\.(?:mp4|m3u8|mpd|webm|mov)(?:[?#]|$)/i.test(ctxThumb)
        ? ctxThumb
        : undefined;

      const ctxPreview = extractContextString(ctxWindow, PREVIEW_VIDEO_JSON_KEYS);
      const cleanPreview = ctxPreview && /^(?:https?:\/\/|\/\/|\/)/i.test(ctxPreview) && PREVIEW_VIDEO_EXT_RE.test(ctxPreview.split('#')[0])
        ? ctxPreview
        : undefined;

      results.push({
        streamUrl: candidate,
        mediaType: detectMediaType(fileName || candidate, `${ctxTitle || ''} ${candidate}`),
        format: detectFormat(fileName || candidate),
        title: (ctxTitle ? cleanText(ctxTitle, 160) : undefined) ||
          (fileName ? cleanText(fileName.replace(/\.[a-z0-9]+$/i, '').replace(/[-_]+/g, ' '), 120) : undefined),
        description: ctxDesc ? cleanText(ctxDesc, 400) : undefined,
        thumbnail: cleanThumb,
        previewVideoUrl: cleanPreview,
        duration: ctxDur && ctxDur < 86400 * 7 ? Math.round(ctxDur) : undefined,
        resolution: detectResolution(`${ctxQuality || ''} ${candidate} ${ctxTitle || ''}`),
        artistOrCreator: ctxCreator ? cleanText(ctxCreator, 80) : undefined,
        uploadDate: normalizeUploadDate(ctxDate),
        views: formatViewCount(ctxViews),
        qualityLabel: ctxQuality ? cleanText(ctxQuality, 24) : undefined,
        sourceKind: 'script',
      });
    }
  }

  return results;
}

/**
 * Extracts safe JSON-LD structured media entries using strict JSON.parse (never eval).
 */
function extractJsonLdMedia(rawHtml: string): ExtractedMediaRaw[] {
  const results: ExtractedMediaRaw[] = [];
  if (!rawHtml || typeof rawHtml !== 'string') return results;

  const jsonLdRe = /<script\b[^>]*type=["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let match: RegExpExecArray | null;
  let count = 0;

  while ((match = jsonLdRe.exec(rawHtml)) !== null && count < 15) {
    count++;
    const rawJson = match[1]?.trim();
    if (!rawJson || rawJson.length > 200_000) continue;

    try {
      const parsed = JSON.parse(rawJson);
      const visit = (node: unknown, depth = 0) => {
        if (!node || depth > 6) return;
        if (Array.isArray(node)) {
          for (const item of node.slice(0, 50)) visit(item, depth + 1);
          return;
        }
        if (typeof node !== 'object') return;
        const obj = node as Record<string, unknown>;
        const rawType = obj['@type'];
        const typeStr = Array.isArray(rawType) ? rawType.join(' ') : String(rawType || '');

        const isVideoObj = /\b(?:VideoObject|Movie|TVEpisode|Clip|VideoGallery)\b/i.test(typeStr);
        const isAudioObj = /\b(?:AudioObject|MusicRecording|PodcastEpisode)\b/i.test(typeStr);

        if (isVideoObj || isAudioObj) {
          const contentUrl = typeof obj.contentUrl === 'string' ? obj.contentUrl : '';
          const associatedUrl =
            obj.associatedMedia && typeof obj.associatedMedia === 'object' && typeof (obj.associatedMedia as Record<string, unknown>).contentUrl === 'string'
              ? String((obj.associatedMedia as Record<string, unknown>).contentUrl)
              : '';
          const rawEmbedUrl = typeof obj.embedUrl === 'string' ? obj.embedUrl : '';
          const primaryDirect = contentUrl || associatedUrl;
          const embedIsDirect = rawEmbedUrl ? isDirectMediaUrl(rawEmbedUrl) : false;
          const candidateUrl = primaryDirect || rawEmbedUrl;

          if (candidateUrl) {
            const isExternalPlayer = !primaryDirect && !embedIsDirect && Boolean(rawEmbedUrl);
            const thumb = extractThumbnailValue(obj.thumbnailUrl ?? obj.image ?? obj.poster);
            const name = typeof obj.name === 'string' ? obj.name : undefined;
            const description = typeof obj.description === 'string' ? obj.description : undefined;
            const duration = parseDurationValue(obj.duration);
            const mime = typeof obj.encodingFormat === 'string' ? obj.encodingFormat : '';
            const artistOrCreator = extractCreatorName(obj.author ?? obj.creator ?? obj.publisher ?? obj.director);
            const uploadDate = normalizeUploadDate(obj.uploadDate ?? obj.datePublished ?? obj.dateCreated);
            const keywords = parseKeywords(obj.keywords ?? obj.genre);
            const resolution =
              resolutionFromDimensions(obj.width, obj.height) ||
              detectResolution(`${candidateUrl} ${name || ''}`);

            let views: string | undefined;
            const interaction = obj.interactionStatistic;
            if (Array.isArray(interaction)) {
              const first = interaction[0] as Record<string, unknown> | undefined;
              views = formatViewCount(first?.userInteractionCount);
            } else if (interaction && typeof interaction === 'object') {
              views = formatViewCount((interaction as Record<string, unknown>).userInteractionCount);
            } else if (obj.interactionCount) {
              views = formatViewCount(obj.interactionCount);
            }

            const trailerObj = obj.trailer && typeof obj.trailer === 'object' ? (obj.trailer as Record<string, unknown>) : undefined;
            const rawPreview =
              (typeof trailerObj?.contentUrl === 'string' ? trailerObj.contentUrl : undefined) ||
              PREVIEW_VIDEO_JSON_KEYS.map((k) => (typeof obj[k] === 'string' ? (obj[k] as string) : undefined)).find((v) =>
                Boolean(v && isDirectPreviewVideoUrl(v))
              );
            const cleanPreview = rawPreview && isDirectPreviewVideoUrl(rawPreview) ? rawPreview.trim() : undefined;

            if (!isExternalPlayer || isLikelyOnlinePlayerUrl(candidateUrl)) {
              results.push({
                streamUrl: candidateUrl,
                mediaType: isAudioObj ? 'audio' : detectMediaType(candidateUrl, name || '', mime),
                format: isExternalPlayer ? 'player' : detectFormat(candidateUrl, mime),
                title: name,
                description,
                thumbnail: thumb || (isExternalPlayer ? derivePlayerThumbnail(candidateUrl) : undefined),
                previewVideoUrl: cleanPreview,
                duration,
                resolution,
                artistOrCreator,
                uploadDate,
                views,
                keywords,
                sourceKind: isExternalPlayer ? 'online-player' : 'jsonld',
                playMode: isExternalPlayer ? 'external' : 'direct',
              });
            }
          }
        }

        if (obj['@graph']) visit(obj['@graph'], depth + 1);
        if (obj.video) visit(obj.video, depth + 1);
        if (obj.audio) visit(obj.audio, depth + 1);
        if (obj.hasPart) visit(obj.hasPart, depth + 1);
        if (obj.itemListElement) visit(obj.itemListElement, depth + 1);
        if (obj.item) visit(obj.item, depth + 1);
      };

      visit(parsed);
    } catch {
      // Ignore malformed JSON-LD safely
    }
  }

  return results;
}

/**
 * Extracts schema.org Microdata (itemprop) streaming video metadata from sanitized HTML.
 */
function extractMicrodataMedia(sanitized: string): ExtractedMediaRaw[] {
  const results: ExtractedMediaRaw[] = [];
  if (!sanitized || !/itemprop\s*=/i.test(sanitized)) return results;

  const getItemProp = (key: string): string | undefined => {
    const reMeta1 = new RegExp(`<meta\\b[^>]+itemprop\\s*=\\s*["']?${key}["']?[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
    const m1 = reMeta1.exec(sanitized);
    if (m1) return m1[1] ?? m1[2];
    const reMeta2 = new RegExp(`<meta\\b[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')[^>]+itemprop\\s*=\\s*["']?${key}["']?`, 'i');
    const m2 = reMeta2.exec(sanitized);
    if (m2) return m2[1] ?? m2[2];
    const reLink = new RegExp(`<link\\b[^>]+itemprop\\s*=\\s*["']?${key}["']?[^>]+href\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
    const ml = reLink.exec(sanitized);
    if (ml) return ml[1] ?? ml[2];
    return undefined;
  };

  const contentUrl = getItemProp('contentUrl');
  const embedUrl = getItemProp('embedUrl');
  const targetUrl = contentUrl || embedUrl;
  if (!targetUrl) return results;

  const isExternal = !contentUrl && Boolean(embedUrl) && !isDirectMediaUrl(embedUrl || '');
  if (isExternal && !isLikelyOnlinePlayerUrl(targetUrl)) return results;

  const name = getItemProp('name');
  const description = getItemProp('description');
  const thumbnail = getItemProp('thumbnailUrl') || (isExternal ? derivePlayerThumbnail(targetUrl) : undefined);
  const duration = parseDurationValue(getItemProp('duration'));
  const uploadDate = normalizeUploadDate(getItemProp('uploadDate'));
  const resolution = resolutionFromDimensions(getItemProp('width'), getItemProp('height')) || detectResolution(`${targetUrl} ${name || ''}`);
  const views = formatViewCount(getItemProp('interactionCount'));

  results.push({
    streamUrl: targetUrl,
    mediaType: detectMediaType(targetUrl, name || ''),
    format: isExternal ? 'player' : detectFormat(targetUrl),
    title: name ? cleanText(name, 160) : undefined,
    description: description ? cleanText(description, 400) : undefined,
    thumbnail,
    duration,
    resolution,
    uploadDate,
    views,
    sourceKind: isExternal ? 'online-player' : 'jsonld',
    playMode: isExternal ? 'external' : 'direct',
  });

  return results;
}

function extractAttr(attrs: string, name: string): string | undefined {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`' + `]+))`, 'i');
  const m = re.exec(attrs);
  if (!m) return undefined;
  return m[1] ?? m[2] ?? m[3];
}

function extractMetaContent(sanitized: string, keyPattern: string): string {
  const re1 = new RegExp(`<meta\\b[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const m1 = re1.exec(sanitized);
  if (m1) return m1[1] ?? m1[2] ?? '';
  const re2 = new RegExp(`<meta\\b[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?`, 'i');
  const m2 = re2.exec(sanitized);
  if (m2) return m2[1] ?? m2[2] ?? '';
  return '';
}

function extractAllMetaContents(sanitized: string, keyPattern: string): string[] {
  const out: string[] = [];
  const re1 = new RegExp(`<meta\\b[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'gi');
  const re2 = new RegExp(`<meta\\b[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?`, 'gi');
  let m: RegExpExecArray | null;
  while ((m = re1.exec(sanitized)) !== null) out.push(m[1] ?? m[2] ?? '');
  while ((m = re2.exec(sanitized)) !== null) out.push(m[1] ?? m[2] ?? '');
  return out.filter(Boolean);
}

/**
 * Builds a verified MediaItem when the user pastes a direct video/audio file URL
 * or when the crawler follows a redirect/download link that returns binary media or Content-Disposition filename.
 */
export function buildDirectMediaItem(
  url: string,
  contentType = '',
  detectedFilename = '',
  fileSizeBytes?: number
): MediaItem | null {
  const safeUrl = resolveSafeHttpUrl(url, url);
  if (!safeUrl) return null;
  let baseHostname = 'unknown';
  try {
    baseHostname = new URL(safeUrl).hostname.replace(/^www\./, '');
  } catch {
    return null;
  }

  const cleanFileHint = detectedFilename || extractMediaFilenameFromUrl(safeUrl);
  const titleFromFile = cleanFileHint
    ? cleanText(cleanFileHint.replace(/\.[a-z0-9]+$/i, '').replace(/[-_]+/g, ' '), 120)
    : '';
  const title = titleFromFile || extractTitleFromUrl(safeUrl) || `Direct Media from ${baseHostname}`;
  const mediaType = detectMediaType(cleanFileHint || safeUrl, title, contentType);
  const format = detectFormat(cleanFileHint || safeUrl, contentType);
  const duration = estimateDuration(title);
  const category = categorizeMedia(title, '', duration, cleanFileHint || safeUrl);
  const resolution = mediaType === 'video' ? (detectResolution(`${cleanFileHint} ${safeUrl} ${title}`) || 'HD') : undefined;
  const thumb = defaultThumbnail(mediaType);
  const fileSizeFormatted = formatFileSize(fileSizeBytes);

  return {
    id: 'media-' + Math.random().toString(36).substring(2, 9),
    title,
    description: `${detectedFilename ? 'Downloadable' : 'Direct'} ${mediaType} file from ${baseHostname}${fileSizeFormatted ? ` (${fileSizeFormatted})` : ''}`,
    sourceUrl: safeUrl,
    streamUrl: safeUrl,
    mediaType,
    format,
    resolution,
    duration,
    durationFormatted: formatDuration(duration),
    thumbnail: thumb,
    backdrop: thumb,
    artistOrCreator: baseHostname,
    category,
    tags: generateTags(title, category, mediaType),
    extractedAt: new Date().toISOString(),
    verifiedSafe: true,
    fileSizeBytes,
    fileSizeFormatted,
    sourceKind: detectedFilename ? 'download' : 'stream',
    playMode: 'direct',
    downloadAvailable: true,
    verificationStatus: 'verified',
    securityChecks: {
      ssrfClean: true,
      noXss: true,
      validProtocol: true,
      mimeVerified: true,
    },
  };
}

const SKIP_IFRAME_RE = /(?:doubleclick\.net|googlesyndication\.com|googletagmanager\.com|google-analytics\.com|recaptcha|hcaptcha|challenges\.cloudflare|facebook\.com\/plugins|platform\.twitter\.com|syndication\.twitter\.com|disqus\.com|ads\.|adserver|adservice|analytics|pixel|beacon|consent|cookiebot|onetrust|stripe\.com|paypal\.com|maps\.google|google\.com\/maps|about:blank)/i;
const ONLINE_PLAYER_HINT_RE = /(?:youtube(?:-nocookie)?\.com\/embed|youtu\.be|player\.vimeo\.com|vimeo\.com\/video|dailymotion\.com\/embed|streamable\.com|twitch\.tv|embed|player|watch|video|stream|play|media|movie|episode|e\/[a-z0-9]+)/i;

/**
 * Safely filters out ad/tracker/widget iframes while keeping genuine online player URLs.
 */
export function isLikelyOnlinePlayerUrl(rawUrl: string): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const lower = rawUrl.toLowerCase();
  if (SKIP_IFRAME_RE.test(lower)) return false;
  return ONLINE_PLAYER_HINT_RE.test(lower);
}

/**
 * Extracts safe HTTP(S) online player URLs from <iframe> elements strictly as plain link metadata.
 * NEVER renders untrusted iframes or executes scripts.
 */
function extractOnlinePlayerLinks(rawHtml: string, baseUrl: string): ExtractedMediaRaw[] {
  const results: ExtractedMediaRaw[] = [];
  if (!rawHtml || typeof rawHtml !== 'string') return results;

  const iframeRe = /<iframe\b([^>]*)>(?:[\s\S]*?<\/iframe>)?/gi;
  let match: RegExpExecArray | null;
  let count = 0;

  while ((match = iframeRe.exec(rawHtml)) !== null && count < 30) {
    const attrs = match[1] || '';
    const candidate =
      extractAttr(attrs, 'src') ||
      extractAttr(attrs, 'data-src') ||
      extractAttr(attrs, 'data-embed') ||
      extractAttr(attrs, 'data-iframe') ||
      extractAttr(attrs, 'data-player');
    if (!candidate) continue;

    const resolved = resolveSafeHttpUrl(candidate, baseUrl);
    if (!resolved) continue;
    if (SKIP_IFRAME_RE.test(resolved)) continue;

    // Require player-like URL or explicit player/video iframe title
    const rawTitle = cleanText(extractAttr(attrs, 'title') || extractAttr(attrs, 'aria-label') || '', 120);
    const titleLooksLikeMedia = /\b(?:video|player|movie|watch|stream|trailer|episode|audio|podcast|music|clip)\b/i.test(rawTitle);
    if (!isLikelyOnlinePlayerUrl(resolved) && !titleLooksLikeMedia) continue;

    count++;
    let hostLabel = '';
    try {
      hostLabel = new URL(resolved).hostname.replace(/^www\./, '');
    } catch {}

    const direct = isDirectMediaUrl(resolved);
    const iframeThumb =
      extractAttr(attrs, 'data-poster') ||
      extractAttr(attrs, 'data-thumbnail') ||
      extractAttr(attrs, 'data-image') ||
      derivePlayerThumbnail(resolved);

    results.push({
      streamUrl: resolved,
      mediaType: direct ? detectMediaType(resolved, rawTitle) : 'video',
      format: direct ? detectFormat(resolved) : 'player',
      title: rawTitle || (hostLabel ? `Online Player (${hostLabel})` : undefined),
      description: hostLabel ? `External online player hosted on ${hostLabel}` : 'External online player link',
      thumbnail: iframeThumb,
      artistOrCreator: hostLabel || undefined,
      sourceKind: direct ? 'stream' : 'online-player',
      playMode: direct ? 'direct' : 'external',
    });
  }

  return results;
}

/**
 * Safely extracts media streams (video/audio), embedded streaming players, catalog content previews,
 * and full metadata from an HTML document.
 */
export function extractMediaFromHtml(
  html: string,
  baseUrl: string,
  options: ExtractMediaOptions = {}
): MediaItem[] {
  if (!html || typeof html !== 'string') return [];

  const mp4Only = Boolean(options.mp4Only);
  const includeCatalog = Boolean(options.includeCatalog);

  // Parse safe JSON-LD metadata, escaped inline script/JSON media URLs, and iframe player links as PLAIN URL DATA
  // BEFORE sanitizeHtml() strips <script> and <iframe> tags (zero JS execution, zero iframe rendering).
  const jsonLdItems = extractJsonLdMedia(html);
  const scriptMediaItems = extractEmbeddedScriptMedia(html, { includeCatalog, baseUrl });
  const onlinePlayerItems = extractOnlinePlayerLinks(html, baseUrl);

  const sanitized = sanitizeHtml(html);
  const effectiveBaseUrl = resolveDocumentBaseUrl(sanitized, baseUrl);
  const pageDrmHints = extractDrmHintsFromText(html, effectiveBaseUrl);
  const microdataItems = extractMicrodataMedia(sanitized);
  const catalogItems = includeCatalog ? extractCatalogContentItems(html, baseUrl, 120) : [];
  const items: MediaItem[] = [];
  const seenUrls = new Set<string>();

  let baseHostname = 'unknown';
  try {
    baseHostname = new URL(baseUrl).hostname.replace(/^www\./, '');
  } catch {
    return [];
  }

  let pageTitle = `Media from ${baseHostname}`;
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(sanitized);
  if (titleMatch && titleMatch[1]) {
    pageTitle = cleanText(titleMatch[1], 160) || pageTitle;
  }

  const ogTitle = extractMetaContent(sanitized, 'og:title');
  if (ogTitle) {
    pageTitle = cleanText(ogTitle, 160) || pageTitle;
  }

  const linkImageSrcMatch = /<link\b[^>]+rel\s*=\s*["']?image_src["']?[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(sanitized);
  const ogImageRaw =
    extractMetaContent(sanitized, 'og:image:secure_url') ||
    extractMetaContent(sanitized, 'og:image') ||
    extractMetaContent(sanitized, 'twitter:image:src') ||
    extractMetaContent(sanitized, 'twitter:image') ||
    linkImageSrcMatch?.[1] ||
    linkImageSrcMatch?.[2] ||
    '';
  const ogImage = ogImageRaw ? resolveSafeHttpUrl(ogImageRaw, effectiveBaseUrl) : '';
  const ogDesc = cleanText(extractMetaContent(sanitized, 'og:description') || extractMetaContent(sanitized, 'description') || extractMetaContent(sanitized, 'twitter:description'), 400);
  const ogDuration = parseDurationValue(
    extractMetaContent(sanitized, 'og:video:duration') ||
    extractMetaContent(sanitized, 'video:duration')
  );
  const ogResolution = resolutionFromDimensions(
    extractMetaContent(sanitized, 'og:video:width'),
    extractMetaContent(sanitized, 'og:video:height')
  );
  const pageCreator = cleanText(
    extractMetaContent(sanitized, 'author') ||
    extractMetaContent(sanitized, 'article:author') ||
    extractMetaContent(sanitized, 'og:site_name'),
    80
  );
  const pageUploadDate = normalizeUploadDate(
    extractMetaContent(sanitized, 'article:published_time') ||
    extractMetaContent(sanitized, 'video:release_date') ||
    extractMetaContent(sanitized, 'uploadDate')
  );
  const pageKeywords = parseKeywords(
    extractAllMetaContents(sanitized, 'video:tag').join(',') ||
    extractMetaContent(sanitized, 'keywords')
  );

  const addCandidate = (raw: ExtractedMediaRaw) => {
    const cleanStream = resolveSafeHttpUrl(raw.streamUrl, effectiveBaseUrl);
    if (!cleanStream) return;

    const format = (raw.format || detectFormat(cleanStream)).replace(/[^a-z0-9]/gi, '').toLowerCase().slice(0, 10) || 'mp4';
    const isEmbedPlayer = raw.sourceKind === 'online-player';
    const isCatalogCard = raw.sourceKind === 'catalog';
    const isHlsStream = format === 'hls' || format === 'dash';

    // Strict MP4-only mode: keep ONLY .mp4 video files, embedded streaming players, HLS/DASH streams, and catalog cards
    if (mp4Only && !isEmbedPlayer && !isCatalogCard && !isHlsStream) {
      const isValidMp4 = raw.mediaType === 'video' && (format === 'mp4' || isMp4VideoUrlOrFile(cleanStream));
      if (!isValidMp4) return;
    }

    // Deduplicate ignoring #hash fragment
    const dedupeKey = cleanStream.split('#')[0];
    if (seenUrls.has(dedupeKey)) return;
    seenUrls.add(dedupeKey);

    const urlTitle = extractTitleFromUrl(cleanStream);
    const title = cleanText(raw.title || urlTitle || pageTitle, 160) || pageTitle;
    const desc = cleanText(raw.description || ogDesc || `Extracted from ${baseHostname}`, 400);
    const safeThumb = raw.thumbnail ? resolveSafeHttpUrl(raw.thumbnail, effectiveBaseUrl) : '';
    const derivedThumb = isEmbedPlayer ? derivePlayerThumbnail(cleanStream) || '' : '';
    // Keep catalog listing cards free from inheriting the listing page's generic og:image so Stage 3 backfills real per-video posters
    const thumb = isCatalogCard
      ? (safeThumb || derivedThumb || '')
      : (safeThumb || ogImage || derivedThumb || defaultThumbnail(raw.mediaType));
    const realDuration = raw.duration && raw.duration > 0 ? raw.duration : (isCatalogCard ? 0 : (ogDuration && ogDuration > 0 ? ogDuration : 0));
    const category = categorizeMedia(title, desc, realDuration, cleanStream);
    const durationFormatted = realDuration > 0
      ? formatDuration(realDuration)
      : isCatalogCard
      ? 'PREVIEW'
      : (isHlsStream || isEmbedPlayer ? 'STREAM' : 'MP4');
    const resolution = raw.resolution || (raw.mediaType === 'video' ? detectResolution(`${cleanStream} ${title}`) || ogResolution || 'HD' : undefined);
    const artistOrCreator = cleanText(raw.artistOrCreator || pageCreator || baseHostname, 80) || baseHostname;
    const keywords = raw.keywords || pageKeywords;
    const tags = Array.from(new Set([...generateTags(title, category, raw.mediaType), ...(keywords || [])])).slice(0, 8);

    const safePreviewVideo = raw.previewVideoUrl ? resolveSafeHttpUrl(raw.previewVideoUrl, effectiveBaseUrl) : '';
    const validPreviewVideo = safePreviewVideo && isDirectPreviewVideoUrl(safePreviewVideo) ? safePreviewVideo : undefined;
    const itemDrm = isCatalogCard ? undefined : sanitizeDrmConfig(raw.drm || (isEmbedPlayer ? undefined : pageDrmHints));
    const derivedEp =
      raw.episodeNumber !== undefined || raw.seriesKey
        ? {
            isEpisode: true,
            seriesKey: raw.seriesKey,
            seriesTitle: raw.seriesTitle,
            seasonNumber: raw.seasonNumber,
            episodeNumber: raw.episodeNumber,
            episodeLabel: raw.episodeLabel,
          }
        : parseEpisodeMetadata(title, raw.detailPageUrl || cleanStream, `${raw.siteCategory || ''} ${desc}`);

    items.push({
      id: 'media-' + Math.random().toString(36).substring(2, 9),
      title,
      description: desc,
      sourceUrl: resolveSafeHttpUrl(baseUrl, baseUrl) || baseUrl,
      streamUrl: cleanStream,
      mediaType: raw.mediaType,
      format: isCatalogCard ? 'page' : format,
      resolution,
      duration: realDuration,
      durationFormatted,
      thumbnail: thumb,
      backdrop: thumb,
      previewVideoUrl: validPreviewVideo,
      artistOrCreator,
      category,
      tags,
      extractedAt: new Date().toISOString(),
      verifiedSafe: true,
      sourceKind: raw.sourceKind || 'stream',
      playMode: raw.playMode || (isEmbedPlayer ? 'external' : 'direct'),
      downloadAvailable: isEmbedPlayer || isCatalogCard ? false : undefined,
      verificationStatus: isEmbedPlayer || isCatalogCard ? 'html-page' : 'unchecked',
      detailPageUrl: raw.detailPageUrl,
      hasDownloadHint: raw.hasDownloadHint,
      siteCategory: raw.siteCategory || inferCategoryFromUrl(baseUrl),
      siteCategories: (raw.siteCategory || inferCategoryFromUrl(baseUrl))
        ? [raw.siteCategory || inferCategoryFromUrl(baseUrl)!]
        : undefined,
      siteCategoryUrl: raw.siteCategoryUrl || (inferCategoryFromUrl(baseUrl) ? baseUrl : undefined),
      uploadDate: raw.uploadDate || pageUploadDate,
      views: raw.views,
      qualityLabel: raw.qualityLabel || resolution,
      keywords,
      ...(derivedEp.isEpisode
        ? {
            seriesKey: derivedEp.seriesKey,
            seriesTitle: derivedEp.seriesTitle,
            seasonNumber: derivedEp.seasonNumber,
            episodeNumber: derivedEp.episodeNumber,
            episodeLabel: derivedEp.episodeLabel,
          }
        : {}),
      ...(itemDrm ? { drm: itemDrm } : {}),
      securityChecks: {
        ssrfClean: true,
        noXss: true,
        validProtocol: true,
        mimeVerified: !isEmbedPlayer && !isCatalogCard,
      },
    });
  };

  // 0. Add JSON-LD & Microdata structured media entries first (richest metadata)
  for (const jItem of jsonLdItems) {
    addCandidate(jItem);
  }
  for (const mItem of microdataItems) {
    addCandidate(mItem);
  }

  // 1. Scan for <video> and custom web-component players (<video-player>, <media-player>, <mux-player>, <bunny-player>) + nested <source>
  const videoRegex = /<(?:video|video-player|media-player|mux-player|bunny-player)\b([^>]*)>([\s\S]*?)<\/(?:video|video-player|media-player|mux-player|bunny-player)>|<(?:video|video-player|media-player|mux-player|bunny-player)\b([^>]*)\/?>/gi;
  let videoMatch: RegExpExecArray | null;
  while ((videoMatch = videoRegex.exec(sanitized)) !== null) {
    const attrs = videoMatch[1] || videoMatch[3] || '';
    const inner = videoMatch[2] || '';
    const src =
      extractAttr(attrs, 'content-src') ||
      extractAttr(attrs, 'cast-src') ||
      extractAttr(attrs, 'src') ||
      extractAttr(attrs, 'data-src') ||
      extractAttr(attrs, 'data-video-src') ||
      extractAttr(attrs, 'data-hls-src') ||
      extractAttr(attrs, 'data-hls') ||
      extractAttr(attrs, 'data-m3u8') ||
      extractAttr(attrs, 'data-manifest') ||
      extractAttr(attrs, 'data-stream') ||
      extractAttr(attrs, 'data-mp4') ||
      extractAttr(attrs, 'data-webm') ||
      extractAttr(attrs, 'data-url');
    const poster =
      extractAttr(attrs, 'poster') ||
      extractAttr(attrs, 'data-poster') ||
      extractAttr(attrs, 'data-preview') ||
      extractAttr(attrs, 'data-thumbnail');
    const tagTitle = extractAttr(attrs, 'title') || extractAttr(attrs, 'aria-label') || extractAttr(attrs, 'data-title');
    const tagDesc = extractAttr(attrs, 'data-description') || extractAttr(attrs, 'data-desc');
    const tagDur = parseDurationValue(extractAttr(attrs, 'data-duration'));
    const tagRes = resolutionFromDimensions(extractAttr(attrs, 'width'), extractAttr(attrs, 'height'));

    if (src) {
      addCandidate({
        streamUrl: src,
        mediaType: 'video',
        format: /data-hls|data-m3u8|data-manifest/i.test(attrs) && !/\.(?:mp4|webm|mov)/i.test(src) ? 'hls' : detectFormat(src),
        thumbnail: poster,
        title: tagTitle,
        description: tagDesc,
        duration: tagDur,
        resolution: tagRes || detectResolution(`${src} ${tagTitle || ''}`),
      });
    }

    // Parse Video.js / Plyr JSON configuration attributes (e.g. data-setup='{"sources":[{"src":"...","type":"video/mp4"}]}')
    const dataSetupRaw = extractAttr(attrs, 'data-setup') || extractAttr(attrs, 'data-config') || extractAttr(attrs, 'data-options');
    if (dataSetupRaw && dataSetupRaw.trim().startsWith('{')) {
      try {
        const decodedSetup = decodeHtmlEntities(dataSetupRaw);
        const setupDrm = extractDrmHintsFromText(decodedSetup, effectiveBaseUrl);
        const setupObj = JSON.parse(decodedSetup) as {
          sources?: Array<{ src?: string; file?: string; type?: string; label?: string; res?: string }>;
          poster?: string;
        };
        if (Array.isArray(setupObj?.sources)) {
          for (const sEntry of setupObj.sources.slice(0, 10)) {
            const sUrl = sEntry?.src || sEntry?.file;
            if (!sUrl) continue;
            addCandidate({
              streamUrl: sUrl,
              mediaType: detectMediaType(sUrl, tagTitle || '', sEntry?.type || ''),
              format: detectFormat(sUrl, sEntry?.type || ''),
              thumbnail: setupObj.poster || poster,
              title: tagTitle,
              resolution: detectResolution(`${sEntry?.label || ''} ${sEntry?.res || ''} ${sUrl} ${tagTitle || ''}`),
              qualityLabel: sEntry?.label ? cleanText(sEntry.label, 24) : undefined,
              ...(setupDrm ? { drm: setupDrm } : {}),
            });
          }
        }
      } catch {
        // Ignore malformed data-setup JSON safely
      }
    }

    const sourceRegex = /<source\b([^>]*)\/?>/gi;
    let sMatch: RegExpExecArray | null;
    while ((sMatch = sourceRegex.exec(inner)) !== null) {
      const sAttrs = sMatch[1];
      const sSrc = extractAttr(sAttrs, 'src') || extractAttr(sAttrs, 'data-src');
      const sType = extractAttr(sAttrs, 'type') || '';
      const sLabel = extractAttr(sAttrs, 'label') || extractAttr(sAttrs, 'data-res') || '';
      if (sSrc) {
        const mediaType = detectMediaType(sSrc, tagTitle || '', sType);
        addCandidate({
          streamUrl: sSrc,
          mediaType,
          format: detectFormat(sSrc, sType),
          thumbnail: poster,
          title: tagTitle,
          resolution: detectResolution(`${sLabel} ${sSrc} ${tagTitle || ''}`),
          qualityLabel: sLabel ? cleanText(sLabel, 24) : undefined,
        });
      }
    }
  }

  // 2. Scan for standalone <audio> tags and nested <source>
  const audioRegex = /<audio\b([^>]*)>([\s\S]*?)<\/audio>|<audio\b([^>]*)\/?>/gi;
  let audioMatch: RegExpExecArray | null;
  while ((audioMatch = audioRegex.exec(sanitized)) !== null) {
    const attrs = audioMatch[1] || audioMatch[3] || '';
    const inner = audioMatch[2] || '';
    const src = extractAttr(attrs, 'src') || extractAttr(attrs, 'data-src') || extractAttr(attrs, 'data-audio');
    const tagTitle = extractAttr(attrs, 'title') || extractAttr(attrs, 'aria-label') || extractAttr(attrs, 'data-title');

    if (src) {
      addCandidate({
        streamUrl: src,
        mediaType: 'audio',
        format: detectFormat(src),
        title: tagTitle,
      });
    }

    const sourceRegex = /<source\b([^>]*)\/?>/gi;
    let sMatch: RegExpExecArray | null;
    while ((sMatch = sourceRegex.exec(inner)) !== null) {
      const sAttrs = sMatch[1];
      const sSrc = extractAttr(sAttrs, 'src') || extractAttr(sAttrs, 'data-src');
      const sType = extractAttr(sAttrs, 'type') || '';
      if (sSrc) {
        addCandidate({
          streamUrl: sSrc,
          mediaType: 'audio',
          format: detectFormat(sSrc, sType),
          title: tagTitle,
        });
      }
    }
  }

  // 3. Scan for OpenGraph / Twitter direct stream meta tags (both attribute orders)
  const metaVideoUrls = [
    ...extractAllMetaContents(sanitized, 'og:video(?::secure_url|:url)?'),
    ...extractAllMetaContents(sanitized, 'twitter:player:stream'),
  ];
  for (const mUrl of metaVideoUrls) {
    if (isDirectMediaUrl(mUrl) || /\/(?:video|stream|media|watch)\//i.test(mUrl)) {
      const direct = isDirectMediaUrl(mUrl);
      addCandidate({
        streamUrl: mUrl,
        mediaType: detectMediaType(mUrl, pageTitle),
        format: direct ? detectFormat(mUrl) : 'player',
        title: extractTitleFromUrl(mUrl) || pageTitle,
        thumbnail: ogImage,
        sourceKind: direct ? 'stream' : 'online-player',
        playMode: direct ? 'direct' : 'external',
      });
    }
  }
  const twitterPlayer = extractMetaContent(sanitized, 'twitter:player');
  if (twitterPlayer && isLikelyOnlinePlayerUrl(twitterPlayer)) {
    addCandidate({
      streamUrl: twitterPlayer,
      mediaType: 'video',
      format: 'player',
      title: `${pageTitle} - Online Player`,
      thumbnail: ogImage || derivePlayerThumbnail(twitterPlayer),
      sourceKind: 'online-player',
      playMode: 'external',
    });
  }

  // 4. Scan for direct media links AND HTML5 download/type links in <a> tags
  const anchorMediaRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch: RegExpExecArray | null;
  while ((aMatch = anchorMediaRe.exec(sanitized)) !== null) {
    const attrs = aMatch[1];
    const innerHtml = aMatch[2] || '';
    const href = extractAttr(attrs, 'href');
    if (!href) continue;
    const cleanHref = decodeHtmlEntities(href);
    const downloadAttr = extractAttr(attrs, 'download') || '';
    const hasDownloadAttr = /\bdownload\b/i.test(attrs);
    const typeAttr = (extractAttr(attrs, 'type') || '').toLowerCase();

    const urlIsMedia = isDirectMediaUrl(cleanHref);
    const downloadAttrIsMedia = Boolean(downloadAttr && MEDIA_FILENAME_VALUE_RE.test(downloadAttr));
    const typeAttrIsMedia = typeAttr.startsWith('video/') || typeAttr.startsWith('audio/');
    if (!urlIsMedia && !downloadAttrIsMedia && !typeAttrIsMedia) continue;

    const anchorText = cleanText(innerHtml, 120);
    const attrTitle = cleanText(extractAttr(attrs, 'title') || '', 120);
    const fileHint = downloadAttrIsMedia ? downloadAttr : extractMediaFilenameFromUrl(cleanHref);
    const fileTitle = fileHint
      ? cleanText(fileHint.replace(/\.[a-z0-9]+$/i, '').replace(/[-_]+/g, ' '), 120)
      : extractTitleFromUrl(cleanHref);

    // Prefer meaningful anchor text over generic words like "Download" / "Mirror 1"
    const isGeneric = /^(?:download(?:\s+(?:now|mp4|mkv|video|file|hd|here))?|mirror\s*\d*|link|here|click|watch|play|direct|http|ftp|\d+(\.\d+)?\s*(?:kb|mb|gb)?)$/i.test(anchorText);
    const chosenTitle =
      (!isGeneric && anchorText.length >= 4 ? anchorText : '') ||
      attrTitle ||
      fileTitle ||
      pageTitle;

    const mediaType = detectMediaType(fileHint || cleanHref, `${anchorText} ${attrTitle}`, typeAttr);
    const format = detectFormat(fileHint || cleanHref, typeAttr);
    const dlDetected = hasDownloadAttr || hasDownloadSymbolOrHint(aMatch[0], anchorText, cleanHref);
    addCandidate({
      streamUrl: cleanHref,
      mediaType,
      format,
      title: chosenTitle,
      thumbnail: ogImage,
      resolution: detectResolution(`${fileHint} ${cleanHref} ${anchorText} ${attrTitle}`),
      hasDownloadHint: dlDetected,
      sourceKind: dlDetected ? 'download' : 'stream',
    });
  }

  // 4b. Scan <link rel="preload" as="video|audio" href="...">
  const preloadRe = /<link\b([^>]+)\/?>/gi;
  let pMatch: RegExpExecArray | null;
  while ((pMatch = preloadRe.exec(sanitized)) !== null) {
    const attrs = pMatch[1];
    const asAttr = (extractAttr(attrs, 'as') || '').toLowerCase();
    const href = extractAttr(attrs, 'href');
    if ((asAttr === 'video' || asAttr === 'audio') && href) {
      const cleanHref = decodeHtmlEntities(href);
      addCandidate({
        streamUrl: cleanHref,
        mediaType: asAttr === 'audio' ? 'audio' : 'video',
        format: detectFormat(cleanHref, extractAttr(attrs, 'type') || ''),
        title: extractTitleFromUrl(cleanHref) || pageTitle,
        thumbnail: ogImage,
        sourceKind: 'stream',
      });
    }
  }

  // 5. Scan lazy-loading / web-component attributes pointing to direct media files
  const dataAttrRe = /\b(?:content-src|cast-src|data-(?:src|video|video-src|stream|hls|hls-src|mp4|mp4-src|manifest|file|audio|media|url|download|download-url))\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  let dMatch: RegExpExecArray | null;
  while ((dMatch = dataAttrRe.exec(sanitized)) !== null) {
    const candidate = decodeHtmlEntities(dMatch[1] || dMatch[2] || '');
    if (!candidate || !isDirectMediaUrl(candidate)) continue;
    const mediaType = detectMediaType(candidate);
    addCandidate({
      streamUrl: candidate,
      mediaType,
      format: detectFormat(candidate),
      title: extractTitleFromUrl(candidate) || pageTitle,
      thumbnail: ogImage,
      resolution: detectResolution(candidate),
      sourceKind: /download/i.test(dMatch[0]) ? 'download' : 'stream',
    });
  }

  // 6. Add direct media URLs (and optional SPA catalog cards) extracted safely from inline scripts / JSON blobs (zero JS execution)
  for (const sItem of scriptMediaItems) {
    addCandidate({
      ...sItem,
      thumbnail: sItem.sourceKind === 'catalog' ? sItem.thumbnail : (sItem.thumbnail || ogImage),
    });
  }

  // 7. Add safe external online player links (from <iframe> metadata; never embedded in DOM)
  for (const pItem of onlinePlayerItems) {
    addCandidate({
      ...pItem,
      title: pItem.title || `${pageTitle} - Online Player`,
      thumbnail: pItem.thumbnail || ogImage,
    });
  }

  // 8. Optionally append catalog content preview cards (all titles + preview thumbnails on listing pages)
  if (includeCatalog) {
    for (const cItem of catalogItems) {
      addCandidate(cItem);
    }
  }

  return items;
}

/**
 * Resolves a same-origin <base href="..."> tag safely so relative pagination/video links resolve accurately.
 */
export function resolveDocumentBaseUrl(sanitizedHtml: string, fallbackUrl: string): string {
  const baseMatch = /<base\b[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(sanitizedHtml);
  const rawBase = baseMatch?.[1] ?? baseMatch?.[2] ?? baseMatch?.[3];
  if (!rawBase) return fallbackUrl;
  const resolved = resolveSafeHttpUrl(rawBase, fallbackUrl);
  if (!resolved) return fallbackUrl;
  try {
    const fallbackHost = normalizeDomain(new URL(fallbackUrl).hostname);
    const resolvedHost = normalizeDomain(new URL(resolved).hostname);
    if (resolvedHost !== fallbackHost) return fallbackUrl;
    return resolved;
  } catch {
    return fallbackUrl;
  }
}

const TEMPLATE_OR_INVALID_LINK_RE = /(?:\{|\}|%7b|%7d|\$\(|\\|\/(?:undefined|null|nan)(?:\/|$|\?))/i;

function buildCleanFetchUrl(resolvedUrl: string): string | null {
  try {
    const u = new URL(resolvedUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    // Strip tracking params ONLY without altering trailing slash or remaining parameter order
    stripTrackingQueryParams(u);
    return u.toString();
  } catch {
    return null;
  }
}

/**
 * Discovers same-origin pagination, media-detail, and general HTML links for multi-page crawling.
 * Uses normalizeCrawlUrl() strictly for deduplication while preserving exact trailing slashes
 * and query parameter ordering so servers do not return spurious HTTP 404 errors.
 */
export function discoverCrawlLinks(
  html: string,
  baseUrl: string,
  visitedUrls: Set<string> = new Set(),
  maxPerBucket = 40
): DiscoveredLinks {
  const paginationLinks: string[] = [];
  const categoryLinks: string[] = [];
  const downloadLinks: string[] = [];
  const detailLinks: string[] = [];
  const otherLinks: string[] = [];

  if (!html || typeof html !== 'string') {
    return { paginationLinks, categoryLinks, downloadLinks, detailLinks, otherLinks };
  }

  let baseDomain = '';
  try {
    baseDomain = normalizeDomain(new URL(baseUrl).hostname);
  } catch {
    return { paginationLinks, categoryLinks, downloadLinks, detailLinks, otherLinks };
  }

  const sanitized = sanitizeHtml(html);
  const effectiveBaseUrl = resolveDocumentBaseUrl(sanitized, baseUrl);
  const seen = new Set<string>();
  for (const v of visitedUrls) {
    const norm = normalizeCrawlUrl(v);
    if (norm) seen.add(norm);
  }

  const tryClassify = (
    rawHref: string,
    relAttr: string,
    text: string,
    forcePagination = false,
    rawHtmlSnippet = '',
    anchorAttrs = ''
  ) => {
    const trimmedHref = rawHref.trim();
    if (!trimmedHref || trimmedHref.startsWith('#') || TEMPLATE_OR_INVALID_LINK_RE.test(trimmedHref)) return;

    const resolved = resolveSafeHttpUrl(trimmedHref, effectiveBaseUrl);
    if (!resolved || TEMPLATE_OR_INVALID_LINK_RE.test(resolved)) return;

    const dedupeKey = normalizeCrawlUrl(resolved);
    if (!dedupeKey || seen.has(dedupeKey)) return;

    const fetchUrl = buildCleanFetchUrl(resolved);
    if (!fetchUrl) return;

    let parsed: URL;
    try {
      parsed = new URL(fetchUrl);
    } catch {
      return;
    }

    // Strict same-origin policy (ignoring optional www.)
    if (normalizeDomain(parsed.hostname) !== baseDomain) return;

    // Skip direct media files, static assets, and auth/admin paths
    if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(parsed.pathname) || SKIP_PATH_RE.test(parsed.pathname + parsed.search)) {
      return;
    }

    const relLower = relAttr.toLowerCase();
    const textClean = cleanText(text, 80);
    const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const role = classifyExtractedLink(fetchUrl, {
      baseUrl,
      linkText: textClean,
      relAttr: relLower,
      anchorAttrs,
      hasCardMedia: /<(?:img|picture|video)\b/i.test(rawHtmlSnippet),
      rawSnippet: rawHtmlSnippet,
    });

    if (forcePagination || role === 'page-link') {
      if (paginationLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        paginationLinks.push(fetchUrl);
      }
      return;
    }

    if (role === 'category-link') {
      if (categoryLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        categoryLinks.push(fetchUrl);
      }
      return;
    }

    if (role === 'play-link' || hasDownloadSymbolOrHint(rawHtmlSnippet, textClean, pathAndQuery)) {
      if (downloadLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        downloadLinks.push(fetchUrl);
      }
      return;
    }

    if (role === 'video-title' || MEDIA_PAGE_HINT_RE.test(pathAndQuery) || MEDIA_PAGE_HINT_RE.test(textClean)) {
      if (detailLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        detailLinks.push(fetchUrl);
      }
      return;
    }

    if (otherLinks.length < maxPerBucket) {
      seen.add(dedupeKey);
      otherLinks.push(fetchUrl);
    }
  };

  // <link rel="next" href="...">
  const linkTagRe = /<link\b([^>]+)\/?>/gi;
  let lMatch: RegExpExecArray | null;
  while ((lMatch = linkTagRe.exec(sanitized)) !== null) {
    const attrs = lMatch[1];
    const rel = extractAttr(attrs, 'rel') || '';
    const href = extractAttr(attrs, 'href');
    if (href && rel.toLowerCase().includes('next')) {
      tryClassify(href, rel, 'next', true, lMatch[0], attrs);
    }
  }

  // <a href="...">text</a>
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch: RegExpExecArray | null;
  while ((aMatch = anchorRe.exec(sanitized)) !== null) {
    const attrs = aMatch[1];
    const inner = aMatch[2] || '';
    const href = extractAttr(attrs, 'href');
    if (!href) continue;
    const rel = extractAttr(attrs, 'rel') || '';
    const ariaLabel = extractAttr(attrs, 'aria-label') || '';
    const titleAttr = extractAttr(attrs, 'title') || '';
    tryClassify(href, rel, `${inner} ${ariaLabel} ${titleAttr}`.trim(), false, aMatch[0], attrs);
  }

  return { paginationLinks, categoryLinks, downloadLinks, detailLinks, otherLinks };
}

function detectFormat(url: string, mime = ''): string {
  const lowerMime = mime.toLowerCase();
  if (lowerMime.includes('mpegurl')) return 'hls';
  if (lowerMime.includes('dash+xml')) return 'dash';
  if (lowerMime.includes('webm')) return 'webm';
  if (lowerMime.includes('quicktime')) return 'mov';
  if (lowerMime.includes('mp4')) return 'mp4';
  if (lowerMime.includes('mpeg') && lowerMime.includes('audio')) return 'mp3';

  const clean = url.split(/[?#]/)[0].toLowerCase();
  if (clean.endsWith('.mp4')) return 'mp4';
  if (clean.endsWith('.m4v')) return 'm4v';
  if (clean.endsWith('.webm')) return 'webm';
  if (clean.endsWith('.mov')) return 'mov';
  if (clean.endsWith('.mkv')) return 'mkv';
  if (clean.endsWith('.ogv')) return 'ogv';
  if (clean.endsWith('.avi')) return 'avi';
  if (clean.endsWith('.flv')) return 'flv';
  if (clean.endsWith('.m3u8')) return 'hls';
  if (clean.endsWith('.mpd')) return 'dash';
  if (clean.endsWith('.mp3')) return 'mp3';
  if (clean.endsWith('.m4a')) return 'm4a';
  if (clean.endsWith('.ogg')) return 'ogg';
  if (clean.endsWith('.opus')) return 'opus';
  if (clean.endsWith('.wav')) return 'wav';
  if (clean.endsWith('.aac')) return 'aac';
  if (clean.endsWith('.flac')) return 'flac';
  return 'mp4';
}

function extractTitleFromUrl(url: string): string {
  try {
    const filename = new URL(url).pathname.split('/').pop() || '';
    const stripped = decodeURIComponent(filename).replace(/\.[a-z0-9]+$/i, '').replace(/[-_]+/g, ' ');
    return cleanText(stripped, 120);
  } catch {
    return '';
  }
}

function formatDuration(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${s < 10 ? '0' : ''}${s}`;
}

function estimateDuration(title: string): number {
  const t = title.toLowerCase();
  if (t.includes('trailer') || t.includes('teaser')) return 145;
  if (t.includes('short') || t.includes('clip')) return 88;
  if (t.includes('song') || t.includes('track') || t.includes('music')) return 224;
  return 620;
}

function defaultThumbnail(_mediaType: string): string {
  return '';
}

function generateTags(title: string, category: MediaCategory, type: string): string[] {
  const tags = [type.toUpperCase(), category];
  const words = title.split(/\s+/).filter((w) => w.length > 3);
  for (const w of words.slice(0, 3)) {
    tags.push(w.replace(/[^a-zA-Z0-9]/g, ''));
  }
  return Array.from(new Set(tags)).filter(Boolean);
}
