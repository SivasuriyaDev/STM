import {
  sanitizeHtml,
  resolveSafeHttpUrl,
  normalizeCrawlUrl,
  detectMediaType,
  detectResolution,
  isDirectMediaUrl,
  formatFileSize,
  isMp4VideoUrlOrFile,
  hasDownloadSymbolOrHint,
  extractPageVisualMetadata,
  buildDirectMediaItem,
  isLikelyOnlinePlayerUrl,
  extractMediaFromHtml,
  resolveDocumentBaseUrl,
} from './htmlSanitizer.ts';
import type { MediaItem } from '../types/index.ts';

export interface PickerCandidate {
  url: string;
  score: number;
  kind: 'direct-media' | 'meta-refresh' | 'js-redirect' | 'cta-link' | 'form-action' | 'embed-player' | 'mirror-link';
  label?: string;
}

export interface LinkPickerPageResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
  finalUrl: string;
  isBinaryMedia?: boolean;
  detectedFilename?: string;
  fileSizeBytes?: number;
}

export interface LinkPickerProbeResult {
  finalUrl: string;
  statusCode: number;
  isDownloadableFile: boolean;
  contentType?: string;
  fileSizeBytes?: number;
  blocked?: boolean;
}

export interface ResolveHopsParams {
  initialPage: LinkPickerPageResponse;
  mp4Only: boolean;
  fetchPage: (url: string, refererUrl?: string) => Promise<LinkPickerPageResponse>;
  probeHead?: (url: string, refererUrl?: string) => Promise<LinkPickerProbeResult>;
  maxHops?: number;
  maxFetches?: number;
  totalBudgetMs?: number;
  signal?: AbortSignal;
}

export interface ResolveHopsResult {
  items: MediaItem[];
  bestItem: MediaItem | null;
  pageThumbnail?: string;
  pagePreviewVideoUrl?: string;
  pageDescription?: string;
  hopsVisited: string[];
}

const AD_OR_SPAM_DOMAIN_RE =
  /(?:doubleclick\.net|googlesyndication\.com|googleadservices\.com|googletagmanager\.com|google-analytics\.com|adsterra|popads\.net|popcash\.net|propellerads|exoclick|juicyads|trafficjunky|hilltopads|onclickads|clickadu|galaksion|monetag|outbrain\.com|taboola\.com|mgid\.com|revcontent\.com|criteo\.com|pubmatic\.com|openx\.net|rubiconproject\.com|adnxs\.com|adservice\.|adserver\.|amazon-adsystem|facebook\.com\/tr|mc\.yandex|mixpanel|amplitude|hotjar|recaptcha|hcaptcha|challenges\.cloudflare|consent\.|cookiebot|onetrust|stripe\.com|paypal\.com|play\.google\.com\/store|apps\.apple\.com|t\.me\/|telegram\.me\/|wa\.me\/|chat\.whatsapp\.com)/i;

const AD_OR_SPAM_PATH_RE =
  /(?:^|\/)(?:wp-admin|wp-includes|wp-json|xmlrpc\.php|feed|comments|login|logout|signin|signout|signup|register|auth|account|cart|checkout|privacy|terms|cookie|contact|faq|about|dmca|report|abuse|ads?|banner|popunder|popup|sponsor|promo|affiliate|casino|betting|slots|install-extension|allow-notifications)(?:\/|$|\?)/i;

const AD_OR_SPAM_TEXT_RE =
  /\b(?:bet\s*now|casino|slots?|poker|jackpot|install\s*(?:extension|app|vpn|codec|update|plugin)|sign\s*up\s*free|claim\s*bonus|advertisement|sponsored\s*(?:ad|link)?|join\s*telegram|whatsapp\s*group|allow\s*notifications|enable\s*cookies|click\s*allow)\b/i;

const NON_MEDIA_ASSET_EXT_RE =
  /\.(?:css|js|mjs|cjs|json|xml|rss|atom|png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff|pdf|zip|rar|7z|tar|gz|woff2?|ttf|eot|otf|apk|exe|msi|dmg)(?:[?#]|$)/i;

const PLAY_OR_DOWNLOAD_CTA_RE =
  /\b(?:download(?:\s+(?:now|here|file|video|mp4|hd|link))?|get\s*link|generate\s*link|create\s*link|direct\s*(?:link|download)|fast\s*download|mirror\s*\d*|server\s*\d*|watch\s*(?:now|online|here|video|episode)|tap\s*to\s*watch|play\s*(?:now|video|stream|episode)?|stream\s*(?:now|hd)?|video\s*source|jw\s*player|plyr(?:\s*player)?|continue(?:\s+to\s+(?:video|link|download))?|proceed(?:\s+to\s+(?:video|link|download))?|skip\s*(?:ad|ads|timer|countdown)?|go\s*to\s*(?:link|video|download)|unlock\s*(?:link|video)|verify(?:\s+link|\s+human)?|open\s*(?:player|video|link)|fetch\s*link|1080p|720p|480p|360p|2160p|4k|uhd|hd\s*mp4)\b/i;

const LINK_PATH_HINT_RE =
  /(?:\/(?:player|embed|play|watch|download|dl|stream|mirror|file|get|go|out|redirect|link|server|video|v|e|d)\b|[?&](?:dl|download|file|video|video_id|vid|stream|mirror|server|id|embed|play|v|e)=)/i;

const WRAPPER_PARAM_KEYS = [
  'url',
  'u',
  'target',
  'dest',
  'destination',
  'link',
  'go',
  'next',
  'redirect',
  'redirect_url',
  'redirect_uri',
  'return',
  'r',
  'ref_url',
  'to',
  'out',
  'file',
  'dl',
  'src',
  'embed',
  'q',
  'data',
  'token',
];

const WALLED_EMBED_HOST_RE =
  /(?:^|\.)(?:youtube\.com|youtube-nocookie\.com|youtu\.be|vimeo\.com|dailymotion\.com|twitch\.tv)$/i;

const WALLED_MIRROR_HINT_RE = /#(?:vimeo|youtube|dailymotion|twitch)\b|\b(?:vimeo|dailymotion|youtube)\b/i;
const DIRECT_PLAYER_MIRROR_HINT_RE = /\b(?:jw\s*player|plyr(?:\s*player)?|hls|m3u8|mp4|stream\s*server|tap\s*to\s*watch)\b/i;
const SEARCH_OR_NON_VIDEO_FORM_ATTR_RE =
  /\b(?:role\s*=\s*["']?search["']?|search[-_]?(?:form|box|bar|widget|wrap)|wp-block-search|newsletter|subscribe|comment[-_]?form|login[-_]?form|respond)\b/i;
const SEARCH_OR_EMAIL_INPUT_RE =
  /<input\b[^>]*(?:\btype\s*=\s*["']?(?:search|email)["']?|\bname\s*=\s*["']?(?:s|search|query|keyword|term|email|comment|author)["']?)/i;

function decodeEntitiesLite(raw: string): string {
  return raw
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    });
}

function readAttr(attrs: string, name: string): string | undefined {
  if (!attrs) return undefined;
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\\x60]+))`, 'i');
  const m = re.exec(attrs);
  const val = m?.[1] ?? m?.[2] ?? m?.[3];
  return val !== undefined ? decodeEntitiesLite(val.trim()) : undefined;
}

function stripTagsText(raw: string, maxLen = 140): string {
  return decodeEntitiesLite(raw.replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function tryDecodeBase64HttpUrl(raw: string): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(trimmed)) return null;
  if (!/^(?:aHR0cDov|aHR0cHM6Ly)/i.test(trimmed)) return null;
  try {
    const std = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
    if (typeof atob !== 'function') return null;
    const decoded = atob(padded).trim();
    if (/^https?:\/\//i.test(decoded)) {
      return decoded;
    }
  } catch {
    // Ignore malformed base64
  }
  return null;
}

const PATH_REDIRECT_KEYS = new Set([
  'url',
  'target',
  'dest',
  'destination',
  'redirect',
  'redirect_url',
  'redirect_uri',
  'next',
  'go',
  'to',
  'out',
]);

/**
 * Unwraps nested redirect/tracker wrapper URLs (query strings or base64 tokens)
 * into their underlying HTTP(S) target URL safely without JS execution.
 */
export function unwrapWrappedTargetUrl(rawUrl: string, baseUrl: string): string {
  const initialSafe = resolveSafeHttpUrl(rawUrl, baseUrl);
  if (!initialSafe) return '';

  let current = initialSafe;
  for (let pass = 0; pass < 2; pass++) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      break;
    }

    let extracted = '';
    for (const key of WRAPPER_PARAM_KEYS) {
      const val = parsed.searchParams.get(key);
      if (!val) continue;
      let candidate = val.trim();
      for (let d = 0; d < 2; d++) {
        if (/^(?:https?(?::|%3a)|%2f)/i.test(candidate)) {
          try {
            candidate = decodeURIComponent(candidate);
          } catch {
            break;
          }
        }
      }
      if (!/^(?:https?:)?\/\//i.test(candidate)) {
        const b64 = tryDecodeBase64HttpUrl(candidate);
        if (b64) {
          candidate = b64;
        } else if (!(PATH_REDIRECT_KEYS.has(key) && candidate.startsWith('/') && !candidate.startsWith('//'))) {
          continue;
        }
      }
      const safeTarget = resolveSafeHttpUrl(candidate, current);
      if (safeTarget && !AD_OR_SPAM_DOMAIN_RE.test(safeTarget)) {
        extracted = safeTarget;
        break;
      }
    }

    if (!extracted || extracted === current) break;
    current = extracted;
  }

  return current;
}

/**
 * Identifies ad networks, popunders, click trackers, non-media assets, auth/legal pages, and spam prompts.
 */
export function isLikelyAdOrSpamUrl(rawUrl: string, contextText = ''): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') return true;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.startsWith('#')) return true;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return true;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return true;
  if (AD_OR_SPAM_DOMAIN_RE.test(trimmed)) return true;
  if (NON_MEDIA_ASSET_EXT_RE.test(parsed.pathname)) return true;
  if (AD_OR_SPAM_PATH_RE.test(parsed.pathname + parsed.search) && !isDirectMediaUrl(trimmed)) return true;
  if (contextText && AD_OR_SPAM_TEXT_RE.test(contextText) && !PLAY_OR_DOWNLOAD_CTA_RE.test(contextText)) {
    return true;
  }

  return false;
}

function scoreHtmlCandidate(
  url: string,
  baseKind: PickerCandidate['kind'],
  label: string,
  hasDownloadAttr: boolean,
  insideChrome: boolean
): number {
  if (isDirectMediaUrl(url)) return 100;

  let score = 45;
  if (baseKind === 'meta-refresh') score = 92;
  else if (baseKind === 'js-redirect') score = 90;
  else if (baseKind === 'form-action') score = 84;
  else if (baseKind === 'embed-player') score = 76;
  else if (baseKind === 'cta-link') score = 72;

  const combined = `${label} ${url}`;
  if (hasDownloadAttr || hasDownloadSymbolOrHint('', label, url)) score += 14;
  if (PLAY_OR_DOWNLOAD_CTA_RE.test(label)) score += 12;
  if (LINK_PATH_HINT_RE.test(url)) score += 10;
  if (/\b(?:mp4|1080p|720p|480p|4k|uhd|m3u8|hls|direct)\b/i.test(combined)) score += 8;
  if (/\b(?:skip|continue|proceed|get\s*link|unlock)\b/i.test(label)) score += 10;
  if (DIRECT_PLAYER_MIRROR_HINT_RE.test(label)) score += 8;
  if (WALLED_MIRROR_HINT_RE.test(combined)) score -= 18;
  if (insideChrome && !PLAY_OR_DOWNLOAD_CTA_RE.test(label)) score -= 45;

  return score;
}

function extractRedirectUrlFromOnclick(onclickValue: string, baseUrl: string): string {
  if (!onclickValue) return '';
  const m =
    /(?:location(?:\s*\.\s*(?:href|replace|assign))?\s*(?:=|\()\s*|window\.open\s*\(\s*|openLink\s*\(\s*)["']([^"']+)["']/i.exec(
      onclickValue
    );
  if (!m?.[1]) return '';
  return unwrapWrappedTargetUrl(m[1], baseUrl);
}

/**
 * Extracts and ranks redirect targets, ad-interstitial advance buttons, cross-domain mirror/player links,
 * GET form actions, and static JS redirect URLs from HTML without executing any JavaScript.
 */
export function extractRedirectAndPickerCandidates(rawHtml: string, pageUrl: string): PickerCandidate[] {
  if (!rawHtml || typeof rawHtml !== 'string') return [];

  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, pageUrl);
  const pageNorm = normalizeCrawlUrl(pageUrl);
  const byNormUrl = new Map<string, PickerCandidate>();

  const register = (
    rawCandidate: string,
    kind: PickerCandidate['kind'],
    label = '',
    hasDownloadAttr = false,
    insideChrome = false
  ) => {
    if (!rawCandidate || /[{}$\\]/.test(rawCandidate) && !rawCandidate.startsWith('http')) return;
    const unwrapped = unwrapWrappedTargetUrl(rawCandidate, effectiveBase);
    if (!unwrapped) return;
    const norm = normalizeCrawlUrl(unwrapped);
    if (!norm || norm === pageNorm) return;
    if (isLikelyAdOrSpamUrl(unwrapped, label)) return;

    const cleanLabel = stripTagsText(label, 120);
    const score = scoreHtmlCandidate(unwrapped, kind, cleanLabel, hasDownloadAttr, insideChrome);
    if (score < 40) return;

    const resolvedKind: PickerCandidate['kind'] = isDirectMediaUrl(unwrapped) ? 'direct-media' : kind;
    const existing = byNormUrl.get(norm);
    if (!existing || score > existing.score) {
      byNormUrl.set(norm, {
        url: unwrapped,
        score,
        kind: resolvedKind,
        label: cleanLabel || existing?.label,
      });
    }
  };

  // 1. <meta http-equiv="refresh" content="3;url=...">
  const metaRefreshRe = /<meta\b([^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*)>/gi;
  let mrMatch: RegExpExecArray | null;
  while ((mrMatch = metaRefreshRe.exec(sanitized)) !== null) {
    const content = readAttr(mrMatch[1] || '', 'content') || '';
    const urlPart = /\burl\s*=\s*['"]?([^'">\s]+)['"]?/i.exec(content)?.[1];
    if (urlPart) {
      register(urlPart, 'meta-refresh', 'Meta redirect');
    }
  }

  // 2. Static <script> redirect / base64 / JSON redirect key extraction (ZERO JS execution)
  const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let scMatch: RegExpExecArray | null;
  let scriptsChecked = 0;
  while ((scMatch = scriptRe.exec(rawHtml)) !== null && scriptsChecked < 30) {
    scriptsChecked++;
    const body = scMatch[1];
    if (!body || body.length > 300_000) continue;
    const unescaped = body
      .replace(/\\\//g, '/')
      .replace(/\\u002f/gi, '/')
      .replace(/\\u0026/gi, '&')
      .replace(/\\u003d/gi, '=')
      .replace(/\\u003f/gi, '?')
      .replace(/\\x2f/gi, '/')
      .replace(/\\x26/gi, '&')
      .replace(/&amp;/gi, '&');

    const jsRedirectPatterns = [
      /(?:window|top|self|document)?\s*\.\s*location(?:\s*\.\s*(?:href|replace|assign))?\s*(?:=|\()\s*["']([^"'\s<>]{6,1500})["']/gi,
      /(?:redirectUrl|redirect_url|targetUrl|target_url|downloadUrl|download_url|streamUrl|stream_url|videoUrl|video_url|playUrl|play_url|finalUrl|nextUrl|goUrl|mirrorUrl)\s*[:=]\s*["']([^"'\s<>]{6,1500})["']/gi,
      /window\.open\s*\(\s*["']([^"'\s<>]{6,1500})["']/gi,
    ];
    for (const pat of jsRedirectPatterns) {
      let m: RegExpExecArray | null;
      pat.lastIndex = 0;
      while ((m = pat.exec(unescaped)) !== null) {
        register(m[1], 'js-redirect', 'Script redirect');
      }
    }

    const atobRe = /atob\s*\(\s*["']([A-Za-z0-9+/=_-]{12,1500})["']\s*\)/gi;
    let bMatch: RegExpExecArray | null;
    while ((bMatch = atobRe.exec(unescaped)) !== null) {
      const decodedUrl = tryDecodeBase64HttpUrl(bMatch[1]);
      if (decodedUrl) {
        register(decodedUrl, 'js-redirect', 'Decoded redirect');
      }
    }
  }

  // Track <nav> and <footer> chrome spans so generic menu links never outrank body CTAs
  const chromeRanges: Array<[number, number]> = [];
  const chromeRe = /<(nav|footer)\b[^>]*>[\s\S]*?<\/\1>/gi;
  let crMatch: RegExpExecArray | null;
  while ((crMatch = chromeRe.exec(sanitized)) !== null) {
    chromeRanges.push([crMatch.index, crMatch.index + crMatch[0].length]);
  }
  const isInChrome = (pos: number) => chromeRanges.some(([s, e]) => pos >= s && pos < e);

  // 3. <form action="..." method="get|..."> interstitial / "Get Link" / "Continue" forms (skip search/newsletter/login forms)
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fMatch: RegExpExecArray | null;
  while ((fMatch = formRe.exec(sanitized)) !== null) {
    const fAttrs = fMatch[1] || '';
    const fInner = fMatch[2] || '';
    const action = readAttr(fAttrs, 'action');
    const method = (readAttr(fAttrs, 'method') || 'get').toLowerCase();
    if (!action || method === 'post') continue;
    if (SEARCH_OR_NON_VIDEO_FORM_ATTR_RE.test(fAttrs) || SEARCH_OR_EMAIL_INPUT_RE.test(fInner)) continue;

    const baseAction = resolveSafeHttpUrl(action, effectiveBase);
    if (!baseAction) continue;

    try {
      const formUrl = new URL(baseAction);
      const inputRe = /<input\b([^>]*)\/?>/gi;
      let iMatch: RegExpExecArray | null;
      while ((iMatch = inputRe.exec(fInner)) !== null) {
        const iAttrs = iMatch[1] || '';
        const name = readAttr(iAttrs, 'name');
        const value = readAttr(iAttrs, 'value');
        if (name && value !== undefined && !formUrl.searchParams.has(name)) {
          formUrl.searchParams.set(name, value);
        }
      }
      const btnText = stripTagsText(fInner, 100);
      if (/^(?:search|go|find|subscribe|sign\s*up|login|submit\s*comment)$/i.test(btnText) && formUrl.pathname === '/' && !formUrl.search) {
        continue;
      }
      register(formUrl.toString(), 'form-action', btnText || 'Continue form', /\bdownload\b/i.test(fInner), isInChrome(fMatch.index));
    } catch {
      // Ignore malformed form action
    }
  }

  // 4. <button> controls carrying data-url / data-link / data-download / onclick location
  const buttonRe = /<button\b([^>]*)>([\s\S]*?)<\/button>/gi;
  let btnMatch: RegExpExecArray | null;
  while ((btnMatch = buttonRe.exec(sanitized)) !== null) {
    const attrs = btnMatch[1] || '';
    const label = stripTagsText(
      `${btnMatch[2] || ''} ${readAttr(attrs, 'title') || ''} ${readAttr(attrs, 'aria-label') || ''}`,
      120
    );
    const dataAttrs = ['data-url', 'data-href', 'data-link', 'data-download', 'data-stream', 'data-player', 'data-embed', 'data-video', 'data-file', 'data-mirror', 'data-src'];
    for (const dAttr of dataAttrs) {
      const val = readAttr(attrs, dAttr);
      if (val) {
        register(val, 'cta-link', label, dAttr.includes('download'), isInChrome(btnMatch.index));
      }
    }
    const onclickAttr = readAttr(attrs, 'onclick');
    if (onclickAttr) {
      const ocUrl = extractRedirectUrlFromOnclick(onclickAttr, effectiveBase);
      if (ocUrl) register(ocUrl, 'cta-link', label, /\bdownload\b/i.test(label), isInChrome(btnMatch.index));
    }
  }

  // Track <figure>...</figure> mirror wrappers so wrapped <a><img></a> links inherit source badges like "JW Player" / "Plyr Player"
  const figureRanges: Array<{ start: number; end: number; contextText: string }> = [];
  const figureRe = /<figure\b[^>]*>([\s\S]*?)<\/figure>/gi;
  let figMatch: RegExpExecArray | null;
  while ((figMatch = figureRe.exec(sanitized)) !== null) {
    if (figMatch[1].length <= 2400) {
      figureRanges.push({
        start: figMatch.index,
        end: figMatch.index + figMatch[0].length,
        contextText: stripTagsText(figMatch[1], 140),
      });
    }
  }

  // 5. <a href="..." data-*> across BOTH same-origin and cross-domain mirrors/shorteners
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch: RegExpExecArray | null;
  while ((aMatch = anchorRe.exec(sanitized)) !== null) {
    const attrs = aMatch[1] || '';
    const inner = aMatch[2] || '';
    const href = readAttr(attrs, 'href');
    const onclickUrl = extractRedirectUrlFromOnclick(readAttr(attrs, 'onclick') || '', effectiveBase);
    const dataUrl =
      readAttr(attrs, 'data-url') ||
      readAttr(attrs, 'data-href') ||
      readAttr(attrs, 'data-link') ||
      readAttr(attrs, 'data-download') ||
      readAttr(attrs, 'data-stream') ||
      readAttr(attrs, 'data-player') ||
      readAttr(attrs, 'data-embed');

    const imgAttrsMatch = /<img\b([^>]*)>/i.exec(inner);
    const imgAltHint = imgAttrsMatch
      ? `${readAttr(imgAttrsMatch[1], 'alt') || ''} ${readAttr(imgAttrsMatch[1], 'title') || ''}`
      : '';
    const enclosingFigure = figureRanges.find((f) => aMatch!.index >= f.start && aMatch!.index < f.end);
    const label = stripTagsText(
      `${inner} ${imgAltHint} ${readAttr(attrs, 'title') || ''} ${readAttr(attrs, 'aria-label') || ''} ${enclosingFigure?.contextText || ''}`,
      140
    );
    const hasDownloadAttr = /\bdownload\b/i.test(attrs);
    const inChrome = isInChrome(aMatch.index);

    if (dataUrl) register(dataUrl, 'cta-link', label, hasDownloadAttr, inChrome);
    if (onclickUrl) register(onclickUrl, 'cta-link', label, hasDownloadAttr, inChrome);
    if (href) {
      const isActionableHint =
        hasDownloadAttr ||
        PLAY_OR_DOWNLOAD_CTA_RE.test(label) ||
        LINK_PATH_HINT_RE.test(href) ||
        isDirectMediaUrl(href);
      if (isActionableHint || !inChrome) {
        register(
          href,
          PLAY_OR_DOWNLOAD_CTA_RE.test(label) || hasDownloadAttr ? 'cta-link' : 'mirror-link',
          label,
          hasDownloadAttr,
          inChrome
        );
      }
    }
  }

  // 6. Non-walled <iframe> embeds from rawHtml (before sanitizeHtml stripped iframes)
  const iframeRe = /<iframe\b([^>]*)>/gi;
  let ifMatch: RegExpExecArray | null;
  while ((ifMatch = iframeRe.exec(rawHtml)) !== null) {
    const attrs = ifMatch[1] || '';
    const src =
      readAttr(attrs, 'src') ||
      readAttr(attrs, 'data-src') ||
      readAttr(attrs, 'data-embed') ||
      readAttr(attrs, 'data-player');
    if (!src) continue;
    const safeIframeUrl = resolveSafeHttpUrl(src, effectiveBase);
    if (!safeIframeUrl || !isLikelyOnlinePlayerUrl(safeIframeUrl)) continue;
    try {
      const host = new URL(safeIframeUrl).hostname.toLowerCase();
      if (WALLED_EMBED_HOST_RE.test(host)) continue;
    } catch {
      continue;
    }
    register(safeIframeUrl, 'embed-player', readAttr(attrs, 'title') || 'Embed player');
  }

  return Array.from(byNormUrl.values()).sort((a, b) => b.score - a.score);
}

function rankPlayableItem(item: MediaItem): number {
  if (
    item.verificationStatus === 'blocked' ||
    item.verificationStatus === 'unreachable' ||
    (item.sourceKind !== 'online-player' && item.verificationStatus === 'html-page')
  ) {
    return -1;
  }
  if (item.playMode !== 'external' && item.verificationStatus === 'verified' && item.format === 'mp4') return 7;
  if (item.playMode !== 'external' && item.format === 'mp4') return 6;
  if (item.playMode !== 'external' && (item.format === 'hls' || item.format === 'dash')) return 5;
  if (item.playMode !== 'external' && ['webm', 'm4v', 'mov', 'ogv'].includes(item.format)) return 4;
  if (item.playMode !== 'external') return 3;
  if (item.sourceKind === 'online-player') {
    try {
      const host = new URL(item.streamUrl).hostname.toLowerCase();
      return WALLED_EMBED_HOST_RE.test(host) ? 1 : 2;
    } catch {
      return 1;
    }
  }
  return 0;
}

function hasUsableDirectPlayableStream(items: MediaItem[]): boolean {
  return items.some(
    (item) =>
      item.mediaType === 'video' &&
      item.playMode !== 'external' &&
      item.verificationStatus !== 'html-page' &&
      item.verificationStatus !== 'blocked' &&
      item.verificationStatus !== 'unreachable'
  );
}

/**
 * Traverses ad/countdown interstitials, meta/JS redirects, and cross-domain mirror/player pages
 * across up to `maxHops` hops to discover and attach the highest-quality playable/downloadable video link.
 */
export async function resolvePlayableLinkWithHops(params: ResolveHopsParams): Promise<ResolveHopsResult> {
  const maxHops = Math.max(1, Math.min(params.maxHops ?? 4, 6));
  const maxFetches = Math.max(2, Math.min(params.maxFetches ?? 7, 10));
  const totalBudgetMs = Math.max(3000, Math.min(params.totalBudgetMs ?? 12000, 20000));
  const startTime = Date.now();

  const { initialPage, mp4Only, fetchPage, probeHead, signal } = params;
  const items: MediaItem[] = [];
  const seenStreams = new Set<string>();
  const visitedPages = new Set<string>();
  const hopsVisited: string[] = [initialPage.finalUrl];
  let pageMeta: { thumbnail?: string; previewVideoUrl?: string; description?: string; title?: string } = {};

  const initialNorm = normalizeCrawlUrl(initialPage.finalUrl);
  if (initialNorm) visitedPages.add(initialNorm);

  const pushUniqueItems = (incoming: MediaItem[], refererPage?: string) => {
    for (const item of incoming) {
      if (item.mediaType !== 'video') continue;
      const key = item.streamUrl.split('#')[0];
      if (!key || seenStreams.has(key)) continue;
      seenStreams.add(key);
      items.push(refererPage && !item.sourceUrl ? { ...item, sourceUrl: refererPage } : item);
    }
  };

  const probePendingDownloads = async (refererUrl?: string) => {
    if (!probeHead) return;
    const toProbe = items
      .filter(
        (i) =>
          i.sourceKind === 'download' &&
          i.playMode !== 'external' &&
          i.verificationStatus === 'unchecked'
      )
      .slice(0, 3);

    if (toProbe.length === 0) return;

    const probes = await Promise.all(
      toProbe.map((candidate) =>
        probeHead(candidate.streamUrl, refererUrl).catch(
          (): LinkPickerProbeResult => ({
            finalUrl: candidate.streamUrl,
            statusCode: 0,
            isDownloadableFile: false,
          })
        )
      )
    );

    probes.forEach((probe, idx) => {
      const target = toProbe[idx];
      const accepted = probe.isDownloadableFile;
      target.downloadAvailable = accepted;
      target.verificationStatus = probe.blocked
        ? 'blocked'
        : accepted
        ? 'verified'
        : probe.statusCode >= 200 && probe.statusCode < 400
        ? 'html-page'
        : 'unreachable';
      if (accepted && probe.finalUrl) {
        target.streamUrl = probe.finalUrl;
        target.playMode = 'direct';
      }
      if (probe.fileSizeBytes) {
        target.fileSizeBytes = probe.fileSizeBytes;
        target.fileSizeFormatted = formatFileSize(probe.fileSizeBytes);
      }
    });
  };

  const extractHtmlPageStreams = (rawHtml: string, finalUrl: string, allowRelaxedFormats: boolean): MediaItem[] => {
    let extracted = extractMediaFromHtml(rawHtml, finalUrl, {
      mp4Only,
      includeCatalog: false,
    }).filter((i) => i.mediaType === 'video');

    if (!extracted.some((i) => i.playMode !== 'external') && (mp4Only || allowRelaxedFormats)) {
      const relaxed = extractMediaFromHtml(rawHtml, finalUrl, {
        mp4Only: false,
        includeCatalog: false,
      }).filter(
        (i) =>
          i.mediaType === 'video' &&
          (i.sourceKind === 'online-player' ||
            ['mp4', 'hls', 'dash', 'webm', 'm4v', 'mov', 'ogv', 'mkv', 'avi', 'flv', 'ts'].includes(
              i.format.toLowerCase()
            ))
      );
      if (relaxed.length > 0) {
        extracted = relaxed;
      }
    }
    return extracted;
  };

  const inspectBinaryResponse = (res: LinkPickerPageResponse): MediaItem | null => {
    const ct = String(res.headers['content-type'] || '').toLowerCase();
    const looksBinary =
      Boolean(res.isBinaryMedia) ||
      ct.startsWith('video/') ||
      ct.startsWith('audio/') ||
      ct.includes('mpegurl') ||
      ct.includes('dash+xml') ||
      Boolean(res.detectedFilename) ||
      ((ct.includes('octet-stream') || ct.includes('force-download')) && isDirectMediaUrl(res.finalUrl));
    if (!looksBinary) return null;

    const direct = buildDirectMediaItem(res.finalUrl, ct, res.detectedFilename || '', res.fileSizeBytes);
    if (!direct || direct.mediaType !== 'video') return null;

    const allowed =
      !mp4Only ||
      direct.format === 'hls' ||
      direct.format === 'dash' ||
      ['mp4', 'webm', 'm4v', 'mov', 'ogv'].includes(direct.format) ||
      isMp4VideoUrlOrFile(res.finalUrl, ct, res.detectedFilename || '');
    if (!allowed) return null;

    direct.verificationStatus = 'verified';
    direct.downloadAvailable = true;
    direct.playMode = 'direct';
    return direct;
  };

  const initialMeta =
    !initialPage.isBinaryMedia && initialPage.statusCode < 400
      ? extractPageVisualMetadata(initialPage.body, initialPage.finalUrl)
      : {};
  let initialHostname = '';
  try {
    initialHostname = new URL(initialPage.finalUrl).hostname.toLowerCase().replace(/^www\./, '');
  } catch {}

  // Seed step: inspect initial response
  const directInitial = inspectBinaryResponse(initialPage);
  if (directInitial) {
    pushUniqueItems([directInitial], initialPage.finalUrl);
  } else if (initialPage.statusCode < 400) {
    pageMeta = { ...initialMeta };
    pushUniqueItems(extractHtmlPageStreams(initialPage.body, initialPage.finalUrl, true), initialPage.finalUrl);
    await probePendingDownloads(initialPage.finalUrl);
  }

  // If we still lack a verified/direct playable video stream, run our priority-queue multi-hop picker
  if (!hasUsableDirectPlayableStream(items) && initialPage.statusCode < 400 && !initialPage.isBinaryMedia) {
    interface QueuedHop {
      url: string;
      refererUrl: string;
      depth: number;
      score: number;
      label?: string;
    }

    const queue: QueuedHop[] = [];
    const queuedSet = new Set<string>();

    const enqueueCandidatesFromHtml = (html: string, pageUrl: string, depth: number) => {
      if (depth > maxHops) return;
      const candidates = extractRedirectAndPickerCandidates(html, pageUrl);

      // Immediately convert unwrapped direct media URLs into direct candidates without wasting a page fetch
      for (const cand of candidates) {
        if (cand.kind === 'direct-media') {
          const direct = buildDirectMediaItem(cand.url);
          if (direct && direct.mediaType === 'video') {
            if (cand.label && !/^Resolved/i.test(cand.label)) {
              direct.resolution = detectResolution(`${cand.label} ${cand.url}`) || direct.resolution;
            }
            pushUniqueItems([direct], pageUrl);
            continue;
          }
        }
        // Skip low-signal blog/navigation links so redirect wrappers & decoy article noise never consume hop budget
        if (cand.score < 54) continue;

        const norm = normalizeCrawlUrl(cand.url);
        if (!norm || visitedPages.has(norm) || queuedSet.has(norm)) continue;
        queuedSet.add(norm);
        queue.push({
          url: cand.url,
          refererUrl: pageUrl,
          depth,
          score: cand.score,
          label: cand.label,
        });
      }

      // If any download item on this page probed as an HTML trap page, enqueue it so picker traverses past its ad/countdown!
      for (const it of items) {
        if (it.verificationStatus === 'html-page' && it.sourceKind === 'download') {
          const norm = normalizeCrawlUrl(it.streamUrl);
          if (norm && !visitedPages.has(norm) && !queuedSet.has(norm)) {
            queuedSet.add(norm);
            queue.push({
              url: it.streamUrl,
              refererUrl: pageUrl,
              depth,
              score: 88,
              label: it.title,
            });
          }
        }
      }
    };

    enqueueCandidatesFromHtml(initialPage.body, initialPage.finalUrl, 1);
    await probePendingDownloads(initialPage.finalUrl);

    let fetchesUsed = 0;
    while (!hasUsableDirectPlayableStream(items) && queue.length > 0 && fetchesUsed < maxFetches) {
      if (signal?.aborted) {
        throw new DOMException('Aborted', 'AbortError');
      }
      if (Date.now() - startTime >= totalBudgetMs - 1000) {
        break;
      }

      // Always explore the highest-scoring redirect / mirror / CTA link first
      queue.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.depth - b.depth));
      const next = queue.shift()!;
      const norm = normalizeCrawlUrl(next.url);
      if (!norm || visitedPages.has(norm)) continue;
      visitedPages.add(norm);
      fetchesUsed++;

      try {
        const hopRes = await fetchPage(next.url, next.refererUrl);
        hopsVisited.push(hopRes.finalUrl);
        const hopFinalNorm = normalizeCrawlUrl(hopRes.finalUrl);
        if (hopFinalNorm) visitedPages.add(hopFinalNorm);

        const hopDirect = inspectBinaryResponse(hopRes);
        if (hopDirect) {
          pushUniqueItems([hopDirect], hopRes.finalUrl);
          break;
        }

        if (hopRes.statusCode < 400 && hopRes.body) {
          const hopMeta = extractPageVisualMetadata(hopRes.body, hopRes.finalUrl);
          if (!pageMeta.thumbnail && hopMeta.thumbnail) pageMeta.thumbnail = hopMeta.thumbnail;
          if (!pageMeta.previewVideoUrl && hopMeta.previewVideoUrl) pageMeta.previewVideoUrl = hopMeta.previewVideoUrl;
          if (!pageMeta.description && hopMeta.description) pageMeta.description = hopMeta.description;

          const extracted = extractHtmlPageStreams(hopRes.body, hopRes.finalUrl, true);
          pushUniqueItems(extracted, hopRes.finalUrl);
          await probePendingDownloads(hopRes.finalUrl);

          if (hasUsableDirectPlayableStream(items)) {
            break;
          }

          if (next.depth < maxHops) {
            enqueueCandidatesFromHtml(hopRes.body, hopRes.finalUrl, next.depth + 1);
            await probePendingDownloads(hopRes.finalUrl);
          }
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') throw err;
        // Skip dead/blocked ad or mirror hop and try the next candidate
      }
    }
  }

  const usableItems = items.filter(
    (i) =>
      i.verificationStatus !== 'blocked' &&
      i.verificationStatus !== 'unreachable' &&
      (i.sourceKind === 'online-player' || i.verificationStatus !== 'html-page')
  );
  const bestItem =
    usableItems.length > 0 ? [...usableItems].sort((a, b) => rankPlayableItem(b) - rankPlayableItem(a))[0] : null;
  const resolvedPageThumb = initialMeta.thumbnail || pageMeta.thumbnail || items.find((i) => i.thumbnail)?.thumbnail;
  const resolvedPagePreview = initialMeta.previewVideoUrl || pageMeta.previewVideoUrl || items.find((i) => i.previewVideoUrl)?.previewVideoUrl;
  const resolvedPageDesc = initialMeta.description || pageMeta.description;

  if (bestItem) {
    let bestSourceHost = '';
    try {
      bestSourceHost = new URL(bestItem.sourceUrl || bestItem.streamUrl).hostname.toLowerCase().replace(/^www\./, '');
    } catch {}
    const crossedExternalDomain = Boolean(initialHostname && bestSourceHost && bestSourceHost !== initialHostname);

    if (initialMeta.thumbnail && (crossedExternalDomain || !bestItem.thumbnail)) {
      bestItem.thumbnail = initialMeta.thumbnail;
      bestItem.backdrop = initialMeta.thumbnail;
    } else if (!bestItem.thumbnail && resolvedPageThumb) {
      bestItem.thumbnail = resolvedPageThumb;
      bestItem.backdrop = resolvedPageThumb;
    }
    if (!bestItem.previewVideoUrl && resolvedPagePreview) bestItem.previewVideoUrl = resolvedPagePreview;
    if (!bestItem.description && resolvedPageDesc) bestItem.description = resolvedPageDesc;
    if (
      initialMeta.title &&
      (/^(?:playlist|master|index|video|embed|watch|stream|online\s+player\b)/i.test(bestItem.title) ||
        /^[0-9a-f-]{8,}(?:\.[a-z0-9]+)?$/i.test(bestItem.title))
    ) {
      bestItem.title = initialMeta.title;
    }
  }

  return {
    items,
    bestItem,
    pageThumbnail: resolvedPageThumb,
    pagePreviewVideoUrl: resolvedPagePreview,
    pageDescription: resolvedPageDesc,
    hopsVisited,
  };
}
