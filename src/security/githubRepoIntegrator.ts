import crypto from 'crypto';
import type {
  GitHubDetectedType,
  GitHubDiscoveredSite,
  GitHubIntegrationStep,
  GitHubPlaylistOption,
  GitHubRepoAnalysisResult,
  MediaCategory,
  MediaItem,
  ScraperConfig,
} from '../types/index.ts';
import { validateScraperConfig } from './githubConfigValidator.ts';

export interface ParsedGitHubTarget {
  isValid: boolean;
  error?: string;
  kind?: 'repo' | 'tree' | 'file' | 'github-pages';
  owner?: string;
  repo?: string;
  branch?: string;
  path?: string;
  allowedHost?: string;
  normalizedRawUrl?: string;
  canonicalUrl?: string;
}

export interface RepoFileInput {
  path: string;
  content: string;
}

export interface RepoMetadataInput {
  fullName: string;
  description?: string;
  defaultBranch?: string;
  stars?: number;
  language?: string;
  topics?: string[];
  homepage?: string;
}

const VALID_GH_SEGMENT = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;
const GITHUB_PAGES_HOST_RE = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.github\.io$/;
const MAX_IMPORTED_MEDIA = 200;
const MAX_DISCOVERED_SITES = 12;

const EXECUTABLE_EXT_RE = /\.(?:js|mjs|cjs|jsx|ts|tsx|py|rb|php|go|rs|java|kt|c|cpp|h|sh|bash|ps1|bat|cmd|exe|dll|so|apk|ipa|wasm|jar|bin)$/i;
const PLAYLIST_EXT_RE = /\.(?:m3u8|m3u)$/i;
const CONFIG_JSON_NAME_RE = /(?:^|\/)(?:scraper|config|sources?|channels?|movies?|videos?|catalogs?|playlists?|iptv|sites?|feeds?|streams?|providers?|servers?|mirrors?|addons?|plugins?|apis?|endpoints?|extensions?|ott|index)[a-zA-Z0-9._-]*\.json$/i;
const TOOLING_JSON_NAME_RE = /(?:^|\/)(?:package(?:-lock)?|tsconfig(?:\.[a-z0-9-]+)?|jsconfig|app|eas|expo|babel(?:\.config)?|metro\.config|vercel|netlify|firebase|angular|composer|renovate|eslint|prettier|components|capacitor\.config|jest\.config|vitest\.config|nodemon|turbo|pnpm-lock|nx|project|workspace)\.json$/i;
const README_NAME_RE = /(?:^|\/)readme(?:\.[a-z0-9]+)?$/i;
const URL_TEMPLATE_RE = /\$\{[^}]+\}|\{(?:id|tmdb|imdb|season|episode|ep|s|e|query|q|lang|slug|key|token)\}/i;
const SECRET_TOKEN_RE = /(?:bearer[_\s-]*token|api[_\s-]*token|api[_\s-]*key|auth[_\s-]*token)\s*[:=]\s*["'`](?:eyJ[a-zA-Z0-9_.-]{20,}|[a-zA-Z0-9_-]{24,})["'`]/i;

const IGNORED_SITE_HOST_RE = /(?:^|\.)(?:github\.com|githubusercontent\.com|github\.io|shields\.io|badgen\.net|img\.shields\.io|demolab\.com|custom-icon-badges\.demolab\.com|npmjs\.com|npmjs\.org|yarnpkg\.com|pnpm\.io|pypi\.org|expo\.dev|expo\.io|reactnative\.dev|nativewind\.dev|tamagui\.dev|react\.dev|reactjs\.org|typescriptlang\.org|vitejs\.dev|tailwindcss\.com|docker\.com|workers\.dev|sentry\.io|themoviedb\.org|imdb\.com|twitter\.com|x\.com|facebook\.com|instagram\.com|discord\.gg|discord\.com|t\.me|telegram\.me|linkedin\.com|reddit\.com|medium\.com|wikipedia\.org|w3\.org|schema\.org|json-schema\.org|mozilla\.org|stackoverflow\.com|apache\.org|opensource\.org|creativecommons\.org|mit-license\.org|ko-fi\.com|patreon\.com|buymeacoffee\.com|paypal\.com|opencollective\.com|liberapay\.com|crowdin\.com|gitpod\.io|fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|akamaized\.net|amagi\.tv|edgenextcdn\.net|cdn-redge\.media|cloudfront\.net|fastly\.net|gravatar\.com|avatars\.githubusercontent\.com|googleusercontent\.com|apple\.com|play\.google\.com|example\.com|example\.org|example\.net|localhost)$/i;

/**
 * Validates that a URL is an HTTPS/HTTP public web URL without credentials or local/private literals.
 */
export function isSafePublicHttpUrl(rawUrl: string): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password) return false;

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return false;
  }
  if (host === 'metadata.google.internal' || host === '0.0.0.0' || host === '::' || host === '::1') {
    return false;
  }

  // Block private/loopback/link-local IPv4 literals
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
  }

  // Block obvious private IPv6 prefixes (ULA / link-local / loopback)
  if (host.includes(':')) {
    if (host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80') || host === '::1') {
      return false;
    }
  }

  return host.includes('.') || host.includes(':');
}

/**
 * Parses ANY supported GitHub URL:
 * - https://github.com/:owner/:repo
 * - https://github.com/:owner/:repo/tree/:branch/:subpath?
 * - https://github.com/:owner/:repo/blob/:branch/:filePath
 * - https://github.com/:owner/:repo/raw/:branch/:filePath
 * - https://raw.githubusercontent.com/:owner/:repo/:branch/:filePath
 */
export function parseGitHubTargetUrl(rawUrl: string): ParsedGitHubTarget {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { isValid: false, error: 'GitHub URL is required' };
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > 1024 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { isValid: false, error: 'Invalid or overly long GitHub URL' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { isValid: false, error: 'Invalid URL syntax. Paste a full https://github.com/... link.' };
  }

  if (parsed.protocol !== 'https:') {
    return { isValid: false, error: 'GitHub URLs must use HTTPS protocol' };
  }

  if (parsed.username || parsed.password) {
    return { isValid: false, error: 'Embedded credentials in GitHub URLs are prohibited' };
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return { isValid: false, error: 'Malformed percent-encoding in GitHub URL path' };
  }

  if (
    parsed.pathname.includes('..') ||
    decodedPath.includes('..') ||
    decodedPath.includes('\\') ||
    decodedPath.includes('\0')
  ) {
    return { isValid: false, error: 'Path traversal (..) is strictly prohibited' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const parts = decodedPath.split('/').filter(Boolean);

  if (hostname === 'raw.githubusercontent.com') {
    if (parts.length < 4 || !VALID_GH_SEGMENT.test(parts[0]) || !VALID_GH_SEGMENT.test(parts[1])) {
      return {
        isValid: false,
        error: 'Incomplete raw.githubusercontent.com URL. Expected /:owner/:repo/:branch/:filePath',
      };
    }
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, '');
    const branch = parts[2];
    const filePath = parts.slice(3).join('/');
    return {
      isValid: true,
      kind: 'file',
      owner,
      repo,
      branch,
      path: filePath,
      normalizedRawUrl: `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${parts.slice(3).map(encodeURIComponent).join('/')}`,
      canonicalUrl: `https://github.com/${owner}/${repo}/blob/${branch}/${filePath}`,
    };
  }

  if (hostname === 'github.com') {
    if (parts.length < 2) {
      return {
        isValid: false,
        error: 'Incomplete GitHub URL. Expected https://github.com/:owner/:repo',
      };
    }

    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, '');
    if (!VALID_GH_SEGMENT.test(owner) || !VALID_GH_SEGMENT.test(repo)) {
      return { isValid: false, error: 'Invalid GitHub owner or repository name' };
    }

    // Repo root: https://github.com/:owner/:repo
    if (parts.length === 2) {
      return {
        isValid: true,
        kind: 'repo',
        owner,
        repo,
        canonicalUrl: `https://github.com/${owner}/${repo}`,
      };
    }

    const mode = parts[2].toLowerCase();

    // Tree URL: https://github.com/:owner/:repo/tree/:branch/:subpath?
    if (mode === 'tree' && parts.length >= 4) {
      const branch = parts[3];
      const subPath = parts.slice(4).join('/');
      return {
        isValid: true,
        kind: 'tree',
        owner,
        repo,
        branch,
        path: subPath,
        canonicalUrl: `https://github.com/${owner}/${repo}/tree/${branch}${subPath ? `/${subPath}` : ''}`,
      };
    }

    // File URL: https://github.com/:owner/:repo/(blob|raw)/:branch/:filePath
    if ((mode === 'blob' || mode === 'raw') && parts.length >= 5) {
      const branch = parts[3];
      const filePath = parts.slice(4).join('/');
      return {
        isValid: true,
        kind: 'file',
        owner,
        repo,
        branch,
        path: filePath,
        normalizedRawUrl: `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${parts.slice(4).map(encodeURIComponent).join('/')}`,
        canonicalUrl: `https://github.com/${owner}/${repo}/blob/${branch}/${filePath}`,
      };
    }

    // Fallback for repo tabs like /releases, /issues, /wiki -> analyze repo root
    if (['releases', 'issues', 'pulls', 'actions', 'wiki', 'tags', 'branches'].includes(mode)) {
      return {
        isValid: true,
        kind: 'repo',
        owner,
        repo,
        canonicalUrl: `https://github.com/${owner}/${repo}`,
      };
    }

    return {
      isValid: false,
      error: 'Unsupported GitHub path. Use a repository link, /tree/ folder link, or /blob/ /raw/ file link.',
    };
  }

  // Pattern 4: GitHub Pages hosted streaming playlists & catalogs (https://<owner>.github.io/<repo>/...(.m3u|.m3u8|.json))
  const ghPagesMatch = GITHUB_PAGES_HOST_RE.exec(hostname);
  if (ghPagesMatch) {
    const lowerPath = decodedPath.toLowerCase();
    if (!/\.(?:m3u8|m3u|json)$/.test(lowerPath)) {
      return {
        isValid: false,
        error: 'GitHub Pages links must point to an .m3u, .m3u8, or .json playlist/catalog file.',
      };
    }
    const owner = ghPagesMatch[1];
    const repo = parts.length > 1 ? parts[0] : owner;
    const filePath = parts.length > 1 ? parts.slice(1).join('/') : parts[0];
    return {
      isValid: true,
      kind: 'github-pages',
      owner,
      repo,
      path: filePath,
      allowedHost: hostname,
      normalizedRawUrl: parsed.toString(),
      canonicalUrl: parsed.toString(),
    };
  }

  return {
    isValid: false,
    error: `Forbidden host '${hostname}'. Only github.com, raw.githubusercontent.com, and *.github.io playlist links are allowed.`,
  };
}

/**
 * Strictly validates a repo-relative playlist/catalog file path chosen by the user.
 */
export function isValidRepoPlaylistPath(filePath: string): boolean {
  if (!filePath || typeof filePath !== 'string') return false;
  const trimmed = filePath.trim();
  if (trimmed.length === 0 || trimmed.length > 260) return false;
  if (trimmed.startsWith('/') || trimmed.includes('..') || trimmed.includes('\\') || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }
  return /\.(?:m3u8|m3u|json)$/i.test(trimmed);
}

/**
 * Infers playback format string from a media stream URL.
 */
export function detectMediaFormatFromUrl(url: string): { format: string; mediaType: 'video' | 'audio' } {
  const lower = url.toLowerCase().split(/[?#]/)[0];
  if (lower.endsWith('.m3u8') || lower.endsWith('.m3u')) return { format: 'hls', mediaType: 'video' };
  if (lower.endsWith('.mpd')) return { format: 'dash', mediaType: 'video' };
  if (lower.endsWith('.ts') || lower.endsWith('.m2ts') || lower.endsWith('.mts')) {
    return { format: 'mpegts', mediaType: 'video' };
  }
  if (lower.endsWith('.flv')) return { format: 'flv', mediaType: 'video' };
  if (lower.endsWith('.webm')) return { format: 'webm', mediaType: 'video' };
  if (lower.endsWith('.mkv')) return { format: 'mkv', mediaType: 'video' };
  if (lower.endsWith('.avi')) return { format: 'avi', mediaType: 'video' };
  if (lower.endsWith('.mov')) return { format: 'mov', mediaType: 'video' };
  if (lower.endsWith('.m4v') || lower.endsWith('.mp4')) return { format: 'mp4', mediaType: 'video' };
  if (/\.(?:mp3|m4a|aac|wav|flac|ogg|opus)$/.test(lower)) return { format: lower.split('.').pop() || 'mp3', mediaType: 'audio' };
  return { format: 'hls', mediaType: 'video' };
}

/**
 * Infers one of the 9 app MediaCategory values from text hints.
 */
export function inferCategoryFromText(text: string): MediaCategory {
  const lower = (text || '').toLowerCase();
  if (/\b(?:anime|animation|cartoon|manga|kids?|animated)\b/.test(lower)) {
    return 'Anime & Animation';
  }
  if (/\b(?:music|songs?|audio|album|concert|mtv|beats|radio|fm|podcast)\b/.test(lower)) {
    return 'Music & Audio';
  }
  if (/\b(?:trailer|teaser|promo|preview)\b/.test(lower)) {
    return 'Trailers & Teasers';
  }
  if (/\b(?:documentary|docu|tech|science|nature|history|education|learning|tutorial|course)\b/.test(lower)) {
    return 'Documentaries & Tech';
  }
  if (/\b(?:short|shorts|clip|clips|reel|reels|viral|comedy\s*clip)\b/.test(lower)) {
    return 'Shorts & Clips';
  }
  if (/\b(?:live|sports?|cricket|football|soccer|tennis|racing|f1|nba|ipl|match|news|24\/7|tv\s*live)\b/.test(lower)) {
    return 'Live & Sports';
  }
  if (/\b(?:series|season|episode|ep\s*\d|s\d+e\d+|drama|serial|show|sitcom|web\s*series|tv\s*show)\b/.test(lower)) {
    return 'TV & Web Series';
  }
  if (/\b(?:action|sci-fi|scifi|thriller|horror|adventure|superhero)\b/.test(lower)) {
    return 'Action & Sci-Fi';
  }
  return 'Movies & Features';
}

function stableId(seed: string): string {
  return `gh-${crypto.createHash('sha256').update(seed).digest('hex').slice(0, 12)}`;
}

function cleanText(input: string, maxLen = 160): string {
  return input
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Parses an M3U / M3U8 IPTV or video playlist into playable MediaItem entries.
 */
export function parseM3uPlaylist(
  content: string,
  sourceUrl: string,
  sourceLabel: string,
  maxItems = MAX_IMPORTED_MEDIA
): { items: MediaItem[]; totalFound: number; skippedUnsafe: number } {
  if (!content || typeof content !== 'string') {
    return { items: [], totalFound: 0, skippedUnsafe: 0 };
  }

  const lines = content.split(/\r?\n/);
  const items: MediaItem[] = [];
  const seenUrls = new Set<string>();
  let totalFound = 0;
  let skippedUnsafe = 0;

  let pendingTitle = '';
  let pendingLogo = '';
  let pendingGroup = '';
  let pendingDuration = 0;

  const extractAttr = (line: string, name: string): string => {
    const re = new RegExp(`${name}\\s*=\\s*"([^"]*)"`, 'i');
    const match = re.exec(line);
    return match ? match[1].trim() : '';
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith('#EXTINF')) {
      const durMatch = /^#EXTINF:\s*(-?\d+)/i.exec(line);
      const parsedDur = durMatch ? parseInt(durMatch[1], 10) : 0;
      pendingDuration = Number.isFinite(parsedDur) && parsedDur > 0 ? parsedDur : 0;
      pendingLogo = extractAttr(line, 'tvg-logo');
      pendingGroup = cleanText(extractAttr(line, 'group-title'), 64);

      const commaIdx = line.lastIndexOf(',');
      pendingTitle = commaIdx >= 0 ? cleanText(line.slice(commaIdx + 1), 120) : '';
      continue;
    }

    if (line.startsWith('#')) {
      // Ignore #EXTM3U, #EXTVLCOPT, #KODIPROP, #EXT-X-*, etc.
      continue;
    }

    // Stream URL line
    if (/^#EXT-X-(?:TARGETDURATION|MEDIA-SEQUENCE|STREAM-INF)\b/im.test(content)) {
      // This is a media/variant HLS manifest itself, not a channel playlist
      return { items: [], totalFound: 0, skippedUnsafe: 0 };
    }

    totalFound++;
    if (!isSafePublicHttpUrl(line)) {
      skippedUnsafe++;
      pendingTitle = '';
      pendingLogo = '';
      pendingGroup = '';
      pendingDuration = 0;
      continue;
    }

    if (seenUrls.has(line)) {
      pendingTitle = '';
      pendingLogo = '';
      pendingGroup = '';
      pendingDuration = 0;
      continue;
    }
    seenUrls.add(line);

    if (items.length < maxItems) {
      const { format, mediaType } = detectMediaFormatFromUrl(line);
      if (mediaType === 'video') {
        const safeLogo = isSafePublicHttpUrl(pendingLogo) ? pendingLogo : '';
        let fallbackName = 'Stream';
        try {
          const parsed = new URL(line);
          const last = parsed.pathname.split('/').filter(Boolean).pop() || parsed.hostname;
          fallbackName = cleanText(decodeURIComponent(last).replace(/\.[a-z0-9]{2,5}$/i, '').replace(/[-_]+/g, ' '), 80) || parsed.hostname;
        } catch {
          fallbackName = 'Stream';
        }
        const title = pendingTitle || fallbackName;
        const rawGroups = pendingGroup
          .split(/[;|]/)
          .map((g) => cleanText(g, 48))
          .filter(Boolean);
        const primaryGroup = rawGroups[0] || '';
        const category = inferCategoryFromText(`${primaryGroup} ${title}`);
        const mins = pendingDuration > 0 ? Math.floor(pendingDuration / 60) : 0;
        const secs = pendingDuration > 0 ? pendingDuration % 60 : 0;

        items.push({
          id: stableId(line),
          title,
          description: rawGroups.length > 0 ? `${rawGroups.join(' · ')} · Imported from ${sourceLabel}` : `Imported from ${sourceLabel}`,
          sourceUrl,
          streamUrl: line,
          mediaType: 'video',
          format,
          duration: pendingDuration,
          durationFormatted: pendingDuration > 0 ? `${mins}:${String(secs).padStart(2, '0')}` : 'Live',
          thumbnail: safeLogo,
          category,
          siteCategory: primaryGroup || cleanText(sourceLabel, 48),
          siteCategories: rawGroups.length > 0 ? rawGroups.slice(0, 4) : undefined,
          sourceId: `github:${cleanText(sourceLabel, 48).toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
          sourceName: cleanText(sourceLabel, 48),
          tags: ['github', format, ...rawGroups.slice(0, 3)].slice(0, 6),
          extractedAt: new Date().toISOString(),
          verifiedSafe: true,
          sourceKind: 'stream',
          playMode: 'direct',
          playLinkAttached: true,
          verificationStatus: 'unchecked',
          securityChecks: {
            ssrfClean: true,
            noXss: true,
            validProtocol: true,
            mimeVerified: false,
          },
        });
      }
    }

    pendingTitle = '';
    pendingLogo = '';
    pendingGroup = '';
    pendingDuration = 0;
  }

  return { items, totalFound, skippedUnsafe };
}

/**
 * Safely parses a JSON media catalog (array of streams/videos or array of website URLs).
 */
export function parseJsonMediaCatalog(
  rawJson: string,
  sourceUrl: string,
  sourceLabel: string,
  maxItems = MAX_IMPORTED_MEDIA
): {
  items: MediaItem[];
  discoveredSites: GitHubDiscoveredSite[];
  totalFound: number;
  skippedUnsafe: number;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { items: [], discoveredSites: [], totalFound: 0, skippedUnsafe: 0 };
  }

  const items: MediaItem[] = [];
  const discoveredSites: GitHubDiscoveredSite[] = [];
  const seenStreams = new Set<string>();
  const seenHosts = new Set<string>();
  let totalFound = 0;
  let skippedUnsafe = 0;

  let list: unknown[] | null = null;
  if (Array.isArray(parsed)) {
    list = parsed;
  } else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    const candidateKeys = [
      'items',
      'videos',
      'streams',
      'channels',
      'media',
      'movies',
      'series',
      'episodes',
      'catalog',
      'data',
      'results',
      'sources',
      'sites',
      'links',
    ];
    for (const key of candidateKeys) {
      if (Array.isArray(obj[key])) {
        list = obj[key] as unknown[];
        break;
      }
    }
  }

  if (!list || list.length === 0) {
    return { items, discoveredSites, totalFound, skippedUnsafe };
  }

  const pickStr = (obj: Record<string, unknown>, keys: string[]): string => {
    for (const k of keys) {
      const val = obj[k];
      if (typeof val === 'string' && val.trim()) return val.trim();
    }
    return '';
  };

  for (const entry of list) {
    // Plain URL string entries -> website source or direct video link
    if (typeof entry === 'string') {
      const trimmed = entry.trim();
      if (!isSafePublicHttpUrl(trimmed)) continue;
      if (/\.(?:mp4|m4v|webm|mov|m3u8|mpd|ts|flv|mkv|avi)(?:[?#]|$)/i.test(trimmed)) {
        totalFound++;
        if (items.length < maxItems && !seenStreams.has(trimmed)) {
          seenStreams.add(trimmed);
          const { format, mediaType } = detectMediaFormatFromUrl(trimmed);
          if (mediaType === 'video') {
            items.push({
              id: stableId(trimmed),
              title: cleanText(new URL(trimmed).pathname.split('/').pop() || 'Video Stream', 100),
              description: `Imported from ${sourceLabel}`,
              sourceUrl,
              streamUrl: trimmed,
              mediaType: 'video',
              format,
              duration: 0,
              durationFormatted: format === 'hls' ? 'Live' : '0:00',
              thumbnail: '',
              category: inferCategoryFromText(trimmed),
              sourceId: `github:${cleanText(sourceLabel, 48).toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
              sourceName: cleanText(sourceLabel, 48),
              tags: ['github', format],
              extractedAt: new Date().toISOString(),
              verifiedSafe: true,
              sourceKind: 'stream',
              playMode: 'direct',
              playLinkAttached: true,
              verificationStatus: 'unchecked',
              securityChecks: { ssrfClean: true, noXss: true, validProtocol: true, mimeVerified: false },
            });
          }
        }
      } else {
        maybePushSite(trimmed, discoveredSites, seenHosts);
      }
      continue;
    }

    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const obj = entry as Record<string, unknown>;

    const streamUrl = pickStr(obj, [
      'streamUrl',
      'stream_url',
      'stream',
      'videoUrl',
      'video_url',
      'hls',
      'm3u8',
      'mpd',
      'mp4',
      'src',
      'file',
      'link',
      'url',
    ]);
    const title = cleanText(pickStr(obj, ['title', 'name', 'label', 'channel', 'channelName']), 120);
    const thumb = pickStr(obj, ['thumbnail', 'poster', 'logo', 'tvg-logo', 'image', 'cover', 'backdrop']);
    const group = cleanText(pickStr(obj, ['siteCategory', 'category', 'group', 'groupTitle', 'genre', 'type']), 64);
    const desc = cleanText(pickStr(obj, ['description', 'desc', 'summary', 'overview']), 240);

    if (!streamUrl) continue;
    if (!isSafePublicHttpUrl(streamUrl)) {
      totalFound++;
      skippedUnsafe++;
      continue;
    }

    const looksLikeMedia =
      Boolean(obj.streamUrl || obj.stream_url || obj.videoUrl || obj.video_url || obj.hls || obj.m3u8 || obj.mpd || obj.mp4) ||
      /\.(?:mp4|m4v|webm|mov|m3u8|mpd|ts|flv|mkv|avi)(?:[?#]|$)/i.test(streamUrl);

    if (!looksLikeMedia) {
      maybePushSite(streamUrl, discoveredSites, seenHosts, title);
      continue;
    }

    totalFound++;
    if (seenStreams.has(streamUrl) || items.length >= maxItems) continue;
    seenStreams.add(streamUrl);

    const { format, mediaType } = detectMediaFormatFromUrl(streamUrl);
    if (mediaType !== 'video') continue;

    const rawDur = typeof obj.duration === 'number' && Number.isFinite(obj.duration) && obj.duration > 0 ? Math.round(obj.duration) : 0;
    const mins = Math.floor(rawDur / 60);
    const secs = rawDur % 60;

    items.push({
      id: stableId(streamUrl),
      title: title || cleanText(new URL(streamUrl).pathname.split('/').pop() || 'Video Stream', 100),
      description: desc || `Imported from ${sourceLabel}`,
      sourceUrl,
      streamUrl,
      mediaType: 'video',
      format,
      duration: rawDur,
      durationFormatted: rawDur > 0 ? `${mins}:${String(secs).padStart(2, '0')}` : format === 'hls' ? 'Live' : '0:00',
      thumbnail: isSafePublicHttpUrl(thumb) ? thumb : '',
      category: inferCategoryFromText(`${group} ${title} ${desc}`),
      siteCategory: group || cleanText(sourceLabel, 48),
      siteCategories: group ? [group] : undefined,
      sourceId: `github:${cleanText(sourceLabel, 48).toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
      sourceName: cleanText(sourceLabel, 48),
      tags: ['github', format, ...(group ? [group] : [])].slice(0, 6),
      extractedAt: new Date().toISOString(),
      verifiedSafe: true,
      sourceKind: 'stream',
      playMode: 'direct',
      playLinkAttached: true,
      verificationStatus: 'unchecked',
      securityChecks: { ssrfClean: true, noXss: true, validProtocol: true, mimeVerified: false },
    });
  }

  return { items, discoveredSites, totalFound, skippedUnsafe };
}

function maybePushSite(
  rawUrl: string,
  target: GitHubDiscoveredSite[],
  seenHosts: Set<string>,
  preferredName?: string
): void {
  if (target.length >= MAX_DISCOVERED_SITES) return;
  if (!isSafePublicHttpUrl(rawUrl)) return;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return;
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (!host || IGNORED_SITE_HOST_RE.test(host) || seenHosts.has(host)) return;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return;
    if (/\.(?:png|jpg|jpeg|gif|svg|webp|ico|css|js|json|xml|pdf|zip|tar|gz|md|txt|m3u8?|mpd|ts|flv|mp4|mkv|avi)$/i.test(parsed.pathname)) {
      return;
    }
    seenHosts.add(host);
    const origin = `${parsed.protocol}//${parsed.hostname}`;
    target.push({
      url: origin,
      hostname: host,
      name: cleanText(preferredName || host.split('.')[0].replace(/[-_]+/g, ' '), 32) || host,
    });
  } catch {
    // Skip invalid URLs
  }
}

const PRIORITY_PLAYLIST_NAME_RE = /^(?:playlist_)?(?:tamil|tam|ta|india|in|playlist|index|main|all|channels?|streams?|movies?|sports?|news|music|kids?|animation|documentary|english|us|uk|live)(?:\.[a-z0-9]+)?$/i;

function formatPlaylistLabel(filePath: string): string {
  const base = filePath.split('/').pop() || filePath;
  const stripped = base
    .replace(/\.(?:m3u8|m3u|json)$/i, '')
    .replace(/^playlist[_-]?/i, '')
    .replace(/[_-]+/g, ' ')
    .trim();
  if (!stripped) return base;
  return stripped.length <= 3
    ? stripped.toUpperCase()
    : stripped.replace(/\b\w/g, (c) => c.toUpperCase());
}

/**
 * Extracts a searchable, smartly prioritized list of playlists & JSON catalogs inside a repo.
 */
export function listRepoPlaylists(
  treePaths: string[],
  subpath = '',
  maxPlaylists = 80
): GitHubPlaylistOption[] {
  const prefix = subpath ? `${subpath.replace(/^\/+|\/+$/g, '')}/` : '';
  const options = treePaths
    .filter((p) => {
      if (!p || p.includes('..') || p.includes('\\') || p.startsWith('/')) return false;
      if (prefix && !p.startsWith(prefix)) return false;
      if (/(?:^|\/)(?:node_modules|dist|build|\.git|vendor|__pycache__|coverage|__tests__|__data__|tests?|specs?|fixtures?|mocks?)\//i.test(p)) {
        return false;
      }
      if (PLAYLIST_EXT_RE.test(p)) return true;
      if (TOOLING_JSON_NAME_RE.test(p)) return false;
      return CONFIG_JSON_NAME_RE.test(p);
    })
    .map((p) => {
      const lowerBase = (p.split('/').pop() || p).toLowerCase();
      const baseNoExt = lowerBase.replace(/\.(?:m3u8|m3u|json)$/i, '');
      const parts = p.split('/');
      const folder = parts.length > 1 ? parts.slice(0, -1).join('/') : '';
      const format: GitHubPlaylistOption['format'] = lowerBase.endsWith('.m3u8')
        ? 'm3u8'
        : lowerBase.endsWith('.m3u')
        ? 'm3u'
        : 'json';

      let priority = 50;
      if (/(?:^|[_-])(?:tamil|tam|india|in)(?:$|[_-])/.test(baseNoExt)) priority = 100;
      else if (/^(?:playlist|index|main|all|channels?|streams?|movies?|sports?|news|music|kids?)$/.test(baseNoExt)) priority = 92;
      else if (PRIORITY_PLAYLIST_NAME_RE.test(baseNoExt)) priority = 84;
      else if (format === 'm3u8' || format === 'm3u') priority = 70;
      else if (CONFIG_JSON_NAME_RE.test(p)) priority = 60;

      return {
        option: {
          path: p,
          label: formatPlaylistLabel(p),
          folder,
          format,
        },
        priority,
      };
    })
    .sort((a, b) => b.priority - a.priority || a.option.label.localeCompare(b.option.label))
    .slice(0, maxPlaylists)
    .map((x) => x.option);

  return options;
}

/**
 * Chooses up to maxFiles highest-value repository files to fetch and inspect safely.
 */
export function selectCandidateRepoFiles(treePaths: string[], subpath = '', maxFiles = 8): string[] {
  const prefix = subpath ? `${subpath.replace(/^\/+|\/+$/g, '')}/` : '';
  const filtered = treePaths.filter((p) => {
    if (!p || p.includes('..') || p.includes('\\') || p.startsWith('/')) return false;
    if (prefix && !p.startsWith(prefix)) return false;
    if (/(?:^|\/)(?:node_modules|dist|build|\.git|vendor|__pycache__|coverage|__tests__|__data__|tests?|specs?|fixtures?|mocks?)\//i.test(p)) return false;
    return true;
  });

  const scored = filtered
    .map((filePath) => {
      const depth = filePath.split('/').length;
      let score = 0;

      if (TOOLING_JSON_NAME_RE.test(filePath)) score = 0;
      else if (CONFIG_JSON_NAME_RE.test(filePath)) score = 100 - depth * 4;
      else if (PLAYLIST_EXT_RE.test(filePath)) {
        const base = filePath.split('/').pop()?.toLowerCase() || '';
        const baseNoExt = base.replace(/\.(?:m3u8|m3u)$/i, '');
        const isTopRegion = /^(?:playlist_)?(?:tamil|tam|india|in)$/i.test(baseNoExt);
        const isMainPlaylist = /^(?:index|main|all|playlist|channels?|streams?|movies?|tv|sports?|news|music|kids?|live|us|uk)$/i.test(baseNoExt);
        score = (isTopRegion ? 98 : isMainPlaylist ? 93 : 76) - depth * 2;
      } else if (README_NAME_RE.test(filePath) && depth <= 2) {
        score = 88 - depth * 2;
      } else if (filePath.toLowerCase().endsWith('.json') && depth <= 3) {
        score = 65 - depth * 3;
      } else if (/(?:^|\/)(?:player|api|scraper|extract|stream|provider|source|catalog|iptv)[a-zA-Z0-9._-]*\.(?:py|js|mjs|ts|tsx|jsx)$/i.test(filePath) && depth <= 4 && !/(?:\.test\.|\.spec\.|\.min\.js)/i.test(filePath)) {
        score = 58 - depth * 3;
      } else if (/\.(?:py|js|mjs|ts|html)$/i.test(filePath) && depth <= 3 && !/(?:\.test\.|\.spec\.|\.min\.js|vite\.config|tailwind\.config|postcss\.config|eslint\.config)/i.test(filePath)) {
        score = 45 - depth * 4;
      }

      return { filePath, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || a.filePath.localeCompare(b.filePath));

  // Ensure diversity: at most 3 playlists, 3 JSONs, 1 README, 2 static code files
  const picked: string[] = [];
  let playlistCount = 0;
  let jsonCount = 0;
  let readmeCount = 0;
  let codeCount = 0;

  for (const { filePath } of scored) {
    if (picked.length >= maxFiles) break;
    if (PLAYLIST_EXT_RE.test(filePath)) {
      if (playlistCount >= 3) continue;
      playlistCount++;
    } else if (README_NAME_RE.test(filePath)) {
      if (readmeCount >= 1) continue;
      readmeCount++;
    } else if (filePath.toLowerCase().endsWith('.json')) {
      if (jsonCount >= 3) continue;
      jsonCount++;
    } else {
      if (codeCount >= 2) continue;
      codeCount++;
    }
    picked.push(filePath);
  }

  return picked;
}

/**
 * Statically scans repository files (never executing code!) to extract configs, playlists,
 * media catalogs, CSS selectors, allowed domains, category rules, and discovered website sources.
 */
export function deriveScraperConfigFromRepoFiles(params: {
  target: NonNullable<GitHubRepoAnalysisResult['target']>;
  repoMeta?: RepoMetadataInput;
  files: RepoFileInput[];
  allTreePaths?: string[];
  selectedPlaylistPath?: string;
}): GitHubRepoAnalysisResult {
  const { target, repoMeta, files, allTreePaths = [], selectedPlaylistPath } = params;
  const repoLabel = repoMeta?.fullName || `${target.owner}/${target.repo}`;
  const availablePlaylists = listRepoPlaylists(allTreePaths, target.kind === 'tree' ? target.path || '' : '');
  const steps: GitHubIntegrationStep[] = [];
  const capabilities = new Set<string>();
  const warnings: string[] = [];
  const discoveredSites: GitHubDiscoveredSite[] = [];
  const seenHosts = new Set<string>();
  let mediaItems: MediaItem[] = [];
  let appliedConfig: ScraperConfig | undefined;
  let checksum: string | undefined;
  let detectedType: GitHubDetectedType = 'readme-only';
  let readmeExcerpt: string | undefined;

  const executableFilesInRepo = allTreePaths.filter((p) => EXECUTABLE_EXT_RE.test(p));
  const codeFilesScanned = files.filter((f) => EXECUTABLE_EXT_RE.test(f.path));

  if (repoMeta) {
    steps.push({
      label: 'Connected to GitHub repository',
      detail: `${repoLabel}${repoMeta.language ? ` (${repoMeta.language})` : ''}${repoMeta.stars ? ` · ${repoMeta.stars} stars` : ''}`,
      status: 'done',
    });
    if (repoMeta.homepage) {
      maybePushSite(repoMeta.homepage, discoveredSites, seenHosts, target.repo);
    }
  } else {
    steps.push({
      label: 'Fetched GitHub content safely',
      detail: `${files.length} file${files.length === 1 ? '' : 's'} retrieved from ${target.owner}/${target.repo}`,
      status: 'done',
    });
  }

  const extractedDomains = new Set<string>();
  const detectedSelectors: {
    videoSelector?: string;
    titleSelector?: string;
    thumbnailSelector?: string;
    descriptionSelector?: string;
    durationSelector?: string;
  } = {};
  const categoryRulesMap = new Map<string, MediaCategory>();

  const addDomainFromUrl = (url: string) => {
    try {
      const host = new URL(url).hostname.toLowerCase().replace(/^www\./, '');
      if (host && /^[a-z0-9.-]{1,253}$/.test(host) && !IGNORED_SITE_HOST_RE.test(host)) {
        extractedDomains.add(host);
      }
    } catch {
      // Ignore
    }
  };

  let templateProviderCount = 0;
  let templateProviderFile = '';
  let detectedHardcodedToken = false;
  let isAppSourceRepo = false;
  const hasAppManifest = allTreePaths.some((p) => /(?:^|\/)(?:package\.json|pubspec\.yaml|build\.gradle|Podfile|eas\.json)$/i.test(p));

  for (const file of files) {
    const lowerPath = file.path.toLowerCase();
    const content = file.content || '';
    if (!content.trim()) continue;
    const isToolingJson = TOOLING_JSON_NAME_RE.test(file.path);

    // 1. README summary + link discovery
    if (README_NAME_RE.test(lowerPath)) {
      const plainExcerpt = content
        .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
        .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
        .replace(/```[\s\S]*?```/g, '')
        .replace(/[#>*_`|~-]+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 260);
      if (plainExcerpt) readmeExcerpt = plainExcerpt;
      if (/\b(?:react native|expo|flutter|android apk|ios app)\b/i.test(content)) {
        isAppSourceRepo = true;
        capabilities.add('Mobile App Source');
      }
      if (/\b(?:webview|web view)\b/i.test(content)) {
        capabilities.add('WebView Embed Player');
      }
      if (/\b(?:tmdb|themoviedb)\b/i.test(content)) {
        capabilities.add('TMDb Metadata Client');
      }
    }

    // Detect hardcoded API/Bearer tokens without ever echoing the value
    if (!detectedHardcodedToken && SECRET_TOKEN_RE.test(content)) {
      detectedHardcodedToken = true;
      warnings.push(`Detected hardcoded API/Bearer token in ${file.path} — ignored and never imported for security.`);
    }

    // 2. Check exact ScraperConfig JSON first
    if (lowerPath.endsWith('.json') && !isToolingJson) {
      const cfgCheck = validateScraperConfig(content);
      if (cfgCheck.isValid && cfgCheck.sanitizedConfig && !appliedConfig) {
        appliedConfig = cfgCheck.sanitizedConfig;
        checksum = cfgCheck.checksum;
        detectedType = 'scraper-config';
        capabilities.add('Scraper Config Rules');
        if (appliedConfig.categoryRules?.length) capabilities.add('Category Rules');
        if (appliedConfig.allowedDomains?.length) capabilities.add('Domain Allowlist');
        steps.push({
          label: 'Validated Scraper Config JSON',
          detail: `Loaded "${appliedConfig.name}" (v${appliedConfig.version}) from ${file.path}`,
          status: 'done',
        });
        continue;
      }

      // 2b. Detect template-based embed provider descriptor JSON (e.g. providers.json with ${id} / {tmdb} URL templates)
      let parsedJson: unknown = null;
      try {
        parsedJson = JSON.parse(content);
      } catch {
        parsedJson = null;
      }
      if (parsedJson) {
        const providerArr = Array.isArray(parsedJson)
          ? parsedJson
          : typeof parsedJson === 'object' && Array.isArray((parsedJson as Record<string, unknown>).providers)
          ? ((parsedJson as Record<string, unknown>).providers as unknown[])
          : null;
        if (providerArr && providerArr.length > 0) {
          const templateEntries = providerArr.filter((item) => {
            if (!item || typeof item !== 'object') return false;
            const serialized = JSON.stringify(item);
            return URL_TEMPLATE_RE.test(serialized) && /https?:\/\//i.test(serialized);
          });
          if (templateEntries.length > 0) {
            templateProviderCount += templateEntries.length;
            templateProviderFile = file.path;
            isAppSourceRepo = true;
            capabilities.add('Template Embed Providers');
            steps.push({
              label: 'Skipped template embed providers',
              detail: `${file.path} defines ${templateEntries.length} external URL template${templateEntries.length === 1 ? '' : 's'} (not direct playable streams)`,
              status: 'warning',
            });
            // Never import unofficial template embed mirrors as playable items or allowedDomains
            continue;
          }
        }
      }

      // 3. Check JSON media catalog or site list
      const catalog = parseJsonMediaCatalog(content, target.canonicalUrl, repoLabel);
      if (catalog.items.length > 0) {
        mediaItems = [...mediaItems, ...catalog.items].slice(0, MAX_IMPORTED_MEDIA);
        if (!appliedConfig) detectedType = 'media-catalog';
        capabilities.add('JSON Media Catalog');
        steps.push({
          label: 'Imported JSON media catalog',
          detail: `Parsed ${catalog.items.length} playable item${catalog.items.length === 1 ? '' : 's'} from ${file.path}`,
          status: 'done',
        });
        if (catalog.totalFound > catalog.items.length) {
          warnings.push(`Imported first ${catalog.items.length} of ${catalog.totalFound} items from ${file.path}.`);
        }
        if (catalog.skippedUnsafe > 0) {
          warnings.push(`Skipped ${catalog.skippedUnsafe} unsafe or non-public stream link(s) in ${file.path}.`);
        }
        for (const it of catalog.items.slice(0, 20)) addDomainFromUrl(it.streamUrl);
      }
      if (catalog.discoveredSites.length > 0) {
        for (const site of catalog.discoveredSites) {
          if (discoveredSites.length < MAX_DISCOVERED_SITES && !seenHosts.has(site.hostname)) {
            seenHosts.add(site.hostname);
            discoveredSites.push(site);
          }
        }
        if (mediaItems.length === 0 && !appliedConfig) detectedType = 'site-list';
        capabilities.add('Website Source List');
      }
    }

    // 4. Parse M3U / M3U8 playlists
    if (PLAYLIST_EXT_RE.test(lowerPath) || /^#EXTM3U/i.test(content.trim())) {
      const m3u = parseM3uPlaylist(content, target.canonicalUrl, repoLabel, MAX_IMPORTED_MEDIA - mediaItems.length);
      if (m3u.items.length > 0) {
        mediaItems = [...mediaItems, ...m3u.items].slice(0, MAX_IMPORTED_MEDIA);
        if (detectedType !== 'scraper-config') detectedType = 'm3u-playlist';
        capabilities.add('M3U / IPTV Playlist');
        steps.push({
          label: 'Parsed video playlist',
          detail: `Imported ${m3u.items.length} stream${m3u.items.length === 1 ? '' : 's'} from ${file.path}`,
          status: 'done',
        });
        if (m3u.totalFound > m3u.items.length) {
          warnings.push(`Capped ${file.path} at ${m3u.items.length} streams (found ${m3u.totalFound}).`);
        }
        if (m3u.skippedUnsafe > 0) {
          warnings.push(`Skipped ${m3u.skippedUnsafe} unsafe stream link(s) in ${file.path}.`);
        }
        for (const it of m3u.items.slice(0, 20)) addDomainFromUrl(it.streamUrl);
      }
    }

    // 5. Detect streaming format capabilities & public site URLs statically
    if (/\.m3u8\b|hls\.js|application\/vnd\.apple\.mpegurl/i.test(content)) capabilities.add('HLS (.m3u8)');
    if (/\.mpd\b|dash\.js|dashjs|shaka/i.test(content)) capabilities.add('DASH (.mpd)');
    if (/\.mp4\b/i.test(content)) capabilities.add('MP4 Direct');
    if (/\.mkv\b|\.avi\b|\.flv\b|mpegts/i.test(content)) capabilities.add('Extended Formats (TS/FLV/MKV)');
    if (/widevine|clearkey|playready|fairplay|\bdrm\b/i.test(content)) capabilities.add('DRM References');
    if (/react-native-webview|<WebView\b/i.test(content)) {
      isAppSourceRepo = true;
      capabilities.add('WebView Embed Player');
    }
    if (/\btmdb\b|themoviedb\.org/i.test(content)) {
      capabilities.add('TMDb Metadata Client');
    }

    // Extract safe public website URLs from README / non-tooling JSON / config (skip raw M3U, tooling JSON, and badge/template URLs)
    if (!PLAYLIST_EXT_RE.test(lowerPath) && !/^#EXTM3U/i.test(content.trim()) && !isToolingJson && !URL_TEMPLATE_RE.test(file.path)) {
      // Strip markdown image/badge lines before scanning README links to avoid pulling badge hosts
      const scanText = README_NAME_RE.test(lowerPath)
        ? content.replace(/!\[[^\]]*\]\([^)]*\)/g, '').replace(/<img\b[^>]*>/gi, '')
        : content;
      const urlMatches = scanText.match(/https?:\/\/[a-zA-Z0-9.-]+(?:\/[^\s"'<>)\]]*)?/g) || [];
      for (const rawLink of urlMatches.slice(0, 60)) {
        const cleaned = rawLink.replace(/[.,;:]+$/, '');
        if (URL_TEMPLATE_RE.test(cleaned)) continue;
        if (isSafePublicHttpUrl(cleaned)) {
          maybePushSite(cleaned, discoveredSites, seenHosts);
        }
      }
    }

    // Extract declarative CSS selectors from static scraper code / docs (never executed!)
    if (!appliedConfig && !isToolingJson) {
      const selectorRegexes = [
        /(?:querySelector|querySelectorAll|\$|select|select_one)\(\s*['"]([a-zA-Z0-9_.#:\[\]="'\s>,+-]{2,80})['"]\s*\)/g,
      ];
      for (const re of selectorRegexes) {
        let m: RegExpExecArray | null;
        while ((m = re.exec(content)) !== null) {
          const sel = m[1].trim();
          if (/<|>script|javascript:|vbscript:|data:/i.test(sel)) continue;
          if (/video|source|player|iframe/i.test(sel) && !detectedSelectors.videoSelector) {
            detectedSelectors.videoSelector = sel;
          } else if (/title|heading|h1|h2|name/i.test(sel) && !detectedSelectors.titleSelector) {
            detectedSelectors.titleSelector = sel;
          } else if (/img|thumb|poster|cover|image/i.test(sel) && !detectedSelectors.thumbnailSelector) {
            detectedSelectors.thumbnailSelector = sel;
          } else if (/desc|summary|plot|synopsis/i.test(sel) && !detectedSelectors.descriptionSelector) {
            detectedSelectors.descriptionSelector = sel;
          } else if (/dur|time|length/i.test(sel) && !detectedSelectors.durationSelector) {
            detectedSelectors.durationSelector = sel;
          }
        }
      }
    }
  }

  // Derive category rules from repo text + topics + imported groups
  const combinedHintText = [
    target.repo,
    repoMeta?.description || '',
    ...(repoMeta?.topics || []),
    ...mediaItems.slice(0, 40).map((m) => m.siteCategory || ''),
  ]
    .join(' ')
    .toLowerCase();

  const keywordMappings: Array<[string, MediaCategory]> = [
    ['sports', 'Live & Sports'],
    ['cricket', 'Live & Sports'],
    ['live', 'Live & Sports'],
    ['news', 'Live & Sports'],
    ['anime', 'Anime & Animation'],
    ['cartoon', 'Anime & Animation'],
    ['music', 'Music & Audio'],
    ['songs', 'Music & Audio'],
    ['serial', 'TV & Web Series'],
    ['series', 'TV & Web Series'],
    ['episode', 'TV & Web Series'],
    ['drama', 'TV & Web Series'],
    ['trailer', 'Trailers & Teasers'],
    ['documentary', 'Documentaries & Tech'],
    ['shorts', 'Shorts & Clips'],
    ['action', 'Action & Sci-Fi'],
    ['movie', 'Movies & Features'],
    ['film', 'Movies & Features'],
  ];

  for (const [kw, cat] of keywordMappings) {
    if (combinedHintText.includes(kw) && categoryRulesMap.size < 12) {
      categoryRulesMap.set(kw, cat);
    }
  }

  // Security honesty warning for executable files
  if (executableFilesInRepo.length > 0 || codeFilesScanned.length > 0) {
    const count = Math.max(executableFilesInRepo.length, codeFilesScanned.length);
    warnings.push(
      `Found ${count} code/script file${count === 1 ? '' : 's'} — analyzed statically only (never executed for security).`
    );
    steps.push({
      label: 'Blocked arbitrary code execution',
      detail: `Scanned ${codeFilesScanned.length} script file${codeFilesScanned.length === 1 ? '' : 's'} safely without running code`,
      status: 'warning',
    });
  }

  // If this looks like a streaming player app repo (e.g. React Native / Expo app with template embed providers)
  // and has no direct playable playlists or catalogs, classify honestly as app-source-repo and skip bogus auto-config.
  const isPureAppSource =
    !appliedConfig &&
    mediaItems.length === 0 &&
    (templateProviderCount > 0 || (isAppSourceRepo && hasAppManifest));

  if (isPureAppSource) {
    detectedType = 'app-source-repo';
    discoveredSites.length = 0;
  }

  // If no explicit ScraperConfig was found (and not an app-source-repo), synthesize a clean validated one from discovered hints
  if (!appliedConfig && !isPureAppSource) {
    for (const s of discoveredSites.slice(0, 12)) {
      extractedDomains.add(s.hostname);
    }
    const categoryRules = Array.from(categoryRulesMap.entries()).map(([keyword, category]) => ({
      keyword,
      category,
    }));
    const hasAutoHints =
      Boolean(detectedSelectors.videoSelector || detectedSelectors.titleSelector || detectedSelectors.thumbnailSelector) ||
      categoryRules.length > 0 ||
      extractedDomains.size > 0;

    if (hasAutoHints) {
      const candidate: ScraperConfig = {
        name: cleanText(`GitHub: ${target.owner}/${target.repo}`, 75),
        version: '1.0.0',
        description: cleanText(`Auto-derived rules from ${target.owner}/${target.repo}`, 200),
        allowedDomains: extractedDomains.size > 0 ? Array.from(extractedDomains).slice(0, 25) : undefined,
        selectors: {
          videoSelector: detectedSelectors.videoSelector || 'video source, video[src]',
          titleSelector: detectedSelectors.titleSelector || 'h1, meta[property="og:title"]',
          thumbnailSelector: detectedSelectors.thumbnailSelector || 'meta[property="og:image"], video[poster]',
          descriptionSelector: detectedSelectors.descriptionSelector || 'meta[property="og:description"]',
          durationSelector: detectedSelectors.durationSelector,
        },
        extractors: {
          srcAttribute: 'src',
          posterAttribute: 'poster',
        },
        categoryRules: categoryRules.length > 0 ? categoryRules : undefined,
        rateLimit: 30,
        timeoutMs: 6000,
      };
      const revalidated = validateScraperConfig(JSON.stringify(candidate));
      if (revalidated.isValid && revalidated.sanitizedConfig) {
        appliedConfig = revalidated.sanitizedConfig;
        checksum = revalidated.checksum;
        if (detectedType === 'readme-only') detectedType = 'repo-auto-config';
        capabilities.add('Auto-Derived Scraper Rules');
        steps.push({
          label: 'Generated safe app config',
          detail: `Built "${appliedConfig.name}" with ${appliedConfig.allowedDomains?.length || 0} domain${appliedConfig.allowedDomains?.length === 1 ? '' : 's'} & ${appliedConfig.categoryRules?.length || 0} category rule${appliedConfig.categoryRules?.length === 1 ? '' : 's'}`,
          status: 'done',
        });
      }
    }
  }

  // Final honest summary
  const parts: string[] = [];
  if (appliedConfig) {
    parts.push(
      detectedType === 'scraper-config'
        ? `applied validated config "${appliedConfig.name}"`
        : `generated and applied safe rules for "${appliedConfig.name}"`
    );
  }
  if (mediaItems.length > 0) {
    parts.push(`imported ${mediaItems.length} playable stream${mediaItems.length === 1 ? '' : 's'}`);
  }
  if (discoveredSites.length > 0) {
    parts.push(`found ${discoveredSites.length} public site link${discoveredSites.length === 1 ? '' : 's'} ready to add`);
  }

  let summary: string;
  if (isPureAppSource) {
    summary =
      templateProviderCount > 0
        ? `${repoLabel} is a streaming player app repository (${templateProviderFile} lists ${templateProviderCount} external URL templates instead of direct .m3u/.m3u8/.mp4 streams). Unofficial embed templates and hardcoded keys are skipped for safety — load one of the free open-source live TV playlists below to play directly.`
        : `${repoLabel} is an app source repository with no direct playable .m3u/.m3u8/.mp4 playlists or JSON media catalogs. Pick one of the free open-source streaming playlists below to stream right away.`;
    warnings.push('Paste a repo containing direct .m3u/.m3u8 playlists or a JSON catalog with public video URLs to auto-load channels directly onto Home.');
  } else if (parts.length > 0) {
    summary = `Automatically processed ${repoLabel}: ${parts.join(', ')}.`;
  } else {
    summary = `Scanned ${repoLabel}, but found no playable playlists, media catalogs, or declarative scraper rules to integrate automatically.`;
    warnings.push('Paste a repo containing an M3U/M3U8 playlist, JSON catalog, scraper config JSON, or public streaming site links.');
  }

  return {
    success: true,
    target: {
      kind: target.kind,
      owner: target.owner,
      repo: target.repo,
      branch: target.branch || repoMeta?.defaultBranch,
      path: target.path,
      canonicalUrl: target.canonicalUrl,
    },
    repo: repoMeta
      ? {
          fullName: repoMeta.fullName,
          description: repoMeta.description || '',
          defaultBranch: repoMeta.defaultBranch || target.branch || 'main',
          stars: repoMeta.stars || 0,
          language: repoMeta.language || '',
          topics: repoMeta.topics || [],
          homepage: repoMeta.homepage,
        }
      : undefined,
    detectedType,
    summary,
    steps,
    capabilitiesDetected: Array.from(capabilities),
    appliedConfig,
    mediaItems,
    discoveredSites,
    availablePlaylists: !isPureAppSource && availablePlaylists.length > 0 ? availablePlaylists : undefined,
    selectedPlaylistPath,
    filesScanned: files.map((f) => f.path),
    warnings,
    checksum,
    readmeExcerpt,
  };
}
