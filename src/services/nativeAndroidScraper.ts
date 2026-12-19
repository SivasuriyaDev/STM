import { CapacitorHttp, HttpOptions, HttpResponse } from '@capacitor/core';
import {
  extractMediaFromHtml,
  extractPageVisualMetadata,
  extractSiteCategories,
  discoverCrawlLinks,
  normalizeCrawlUrl,
  buildDirectMediaItem,
  isDirectMediaUrl,
  isMp4VideoUrlOrFile,
  formatFileSize,
} from '../security/htmlSanitizer.ts';
import { resolveViaDoH, normalizeDohProvider, DohHttpGet } from '../security/dohResolver.ts';
import type { MediaItem, SiteCategory, DohProvider } from '../types/index.ts';

export interface NativeHttpClient {
  request(options: HttpOptions): Promise<HttpResponse>;
}

export interface NativeScrapeParams {
  url: string;
  deepCrawl?: boolean;
  mp4Only?: boolean;
  includeCatalog?: boolean;
  categoryPagesOnly?: boolean;
  maxPagesInBatch?: number;
  userAgent?: string;
  dohProvider?: DohProvider;
  proxyUrl?: string;
}

export interface NativeScrapeResponse {
  success: boolean;
  targetUrl: string;
  finalUrl: string;
  statusCode: number;
  items: MediaItem[];
  visitedUrls: string[];
  pagesCrawled?: unknown[];
  pagesCrawledCount?: number;
  siteCategories: SiteCategory[];
  error?: string;
}

export interface NativeResolveResponse {
  success: boolean;
  resolvedUrl: string;
  statusCode: number;
  items: MediaItem[];
  bestItem: MediaItem | null;
  pageThumbnail?: string;
  pagePreviewVideoUrl?: string;
  pageDescription?: string;
  mp4Only: boolean;
  error?: string;
}

const MAX_HTML_BYTES = 3 * 1024 * 1024;
const MAX_DEVICE_PAGES_PER_BATCH = 6;

function isPrivateOrDisallowedIpv4(octets: number[]): boolean {
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isDisallowedHostname(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return true;

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'ip6-localhost' ||
    host === 'ip6-loopback'
  ) {
    return true;
  }

  // Single integer / hex / octal IPv4 encoding (e.g., 2130706433 or 0x7f000001)
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) {
    return true;
  }

  // Dotted IPv4 (including shorthand like 127.1 or 0177.0.0.1)
  if (/^[\d.xXa-fA-F]+$/.test(host) && host.includes('.')) {
    const parts = host.split('.');
    if (parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p))) {
      if (parts.length !== 4) return true;
      const octets = parts.map((p) => Number(p));
      if (isPrivateOrDisallowedIpv4(octets)) return true;
    }
  }

  // IPv6 literals
  if (host.includes(':')) {
    const clean = host.split('%')[0];
    if (
      clean === '::' ||
      clean === '::1' ||
      clean.startsWith('fe80:') ||
      clean.startsWith('fc') ||
      clean.startsWith('fd') ||
      clean.includes('::ffff:') ||
      clean.startsWith('0:0:0:0:0:ffff:')
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Validates that a URL is a safe public HTTP/HTTPS target for on-device CapacitorHttp scraping.
 */
export function validatePublicHttpUrlForDevice(rawUrl: string): {
  valid: boolean;
  url?: string;
  error?: string;
} {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, error: 'A valid website URL is required.' };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 2048) {
    return { valid: false, error: 'URL exceeds maximum allowed length (2048 chars).' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Please enter a valid website URL.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, error: 'Only http:// and https:// URLs are allowed.' };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, error: '[SECURITY HARDENING] Embedded credentials in URL are blocked.' };
  }

  if (isDisallowedHostname(parsed.hostname)) {
    return { valid: false, error: '[SECURITY HARDENING] Private, local, or metadata hostnames are blocked.' };
  }

  return { valid: true, url: parsed.toString() };
}

function getHeader(headers: Record<string, string> | undefined, target: string): string {
  if (!headers || typeof headers !== 'object') return '';
  const needle = target.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === needle && typeof v === 'string') {
      return v;
    }
  }
  return '';
}

function parseContentDispositionFilename(headerValue: string): string {
  if (!headerValue) return '';
  const utf8Match = /filename\*=UTF-8''([^;\r\n]+)/i.exec(headerValue);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim().replace(/^["']|["']$/g, ''));
    } catch {
      return utf8Match[1].trim();
    }
  }
  const plainMatch = /filename="?([^";\r\n]+)"?/i.exec(headerValue);
  return plainMatch?.[1]?.trim() || '';
}

function isBinaryOrMediaType(contentType: string, detectedFilename: string): boolean {
  const ct = contentType.toLowerCase();
  if (
    ct.startsWith('video/') ||
    ct.startsWith('audio/') ||
    ct.includes('mpegurl') ||
    ct.includes('dash+xml') ||
    ct.includes('application/octet-stream')
  ) {
    return true;
  }
  if (detectedFilename && /\.(mp4|m4v|webm|mkv|avi|mov|flv|wmv|ts|m3u8|mpd|mp3|aac|ogg)$/i.test(detectedFilename)) {
    return true;
  }
  return false;
}

interface NativeFetchedPage {
  statusCode: number;
  finalUrl: string;
  contentType: string;
  detectedFilename: string;
  fileSizeBytes?: number;
  isBinaryMedia: boolean;
  body: string;
}

function throwIfAborted(signal?: AbortSignal) {
  if (signal?.aborted) {
    throw new DOMException('Aborted', 'AbortError');
  }
}

async function nativeProbeHead(
  url: string,
  headers: Record<string, string>,
  httpClient: NativeHttpClient,
  signal?: AbortSignal
): Promise<{
  url: string;
  finalUrl: string;
  statusCode: number;
  contentType: string;
  detectedFilename: string;
  fileSizeBytes?: number;
  isDownloadableFile: boolean;
  blocked: boolean;
}> {
  throwIfAborted(signal);
  const check = validatePublicHttpUrlForDevice(url);
  if (!check.valid || !check.url) {
    return {
      url,
      finalUrl: url,
      statusCode: 0,
      contentType: '',
      detectedFilename: '',
      isDownloadableFile: false,
      blocked: true,
    };
  }

  try {
    const res = await httpClient.request({
      method: 'HEAD',
      url: check.url,
      headers,
      connectTimeout: 5000,
      readTimeout: 5000,
    });
    throwIfAborted(signal);
    const finalUrl = typeof res.url === 'string' && res.url ? res.url : check.url;
    const finalCheck = validatePublicHttpUrlForDevice(finalUrl);
    if (!finalCheck.valid) {
      return {
        url: check.url,
        finalUrl,
        statusCode: res.status,
        contentType: '',
        detectedFilename: '',
        isDownloadableFile: false,
        blocked: true,
      };
    }

    const contentType = getHeader(res.headers, 'content-type');
    const disposition = getHeader(res.headers, 'content-disposition');
    const detectedFilename = parseContentDispositionFilename(disposition);
    const lenRaw = parseInt(getHeader(res.headers, 'content-length'), 10);
    const fileSizeBytes = Number.isFinite(lenRaw) && lenRaw > 0 ? lenRaw : undefined;
    const isAttachment = disposition.toLowerCase().includes('attachment');
    const isMedia = isBinaryOrMediaType(contentType, detectedFilename) || isAttachment;

    return {
      url: check.url,
      finalUrl,
      statusCode: res.status,
      contentType,
      detectedFilename,
      fileSizeBytes,
      isDownloadableFile: res.status >= 200 && res.status < 400 && isMedia,
      blocked: false,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    return {
      url: check.url,
      finalUrl: check.url,
      statusCode: 0,
      contentType: '',
      detectedFilename: '',
      isDownloadableFile: false,
      blocked: false,
    };
  }
}

async function nativeFetchPage(
  url: string,
  headers: Record<string, string>,
  httpClient: NativeHttpClient,
  signal?: AbortSignal
): Promise<NativeFetchedPage> {
  throwIfAborted(signal);
  const check = validatePublicHttpUrlForDevice(url);
  if (!check.valid || !check.url) {
    throw new Error(check.error || 'Blocked URL.');
  }

  // Probe HEAD first so large video binaries are never buffered into Android WebView/Java memory
  let headStatus = 0;
  try {
    const headRes = await httpClient.request({
      method: 'HEAD',
      url: check.url,
      headers,
      connectTimeout: 7000,
      readTimeout: 7000,
    });
    throwIfAborted(signal);
    headStatus = headRes.status;

    const headFinalUrl = typeof headRes.url === 'string' && headRes.url ? headRes.url : check.url;
    const finalCheck = validatePublicHttpUrlForDevice(headFinalUrl);
    if (!finalCheck.valid) {
      throw new Error(finalCheck.error || '[SECURITY HARDENING] Redirect target blocked.');
    }

    const headCt = getHeader(headRes.headers, 'content-type');
    const headDisp = getHeader(headRes.headers, 'content-disposition');
    const headFile = parseContentDispositionFilename(headDisp);
    const headLen = parseInt(getHeader(headRes.headers, 'content-length'), 10);
    const fileSizeBytes = Number.isFinite(headLen) && headLen > 0 ? headLen : undefined;

    if (
      isBinaryOrMediaType(headCt, headFile) ||
      headDisp.toLowerCase().includes('attachment') ||
      (fileSizeBytes !== undefined && fileSizeBytes > MAX_HTML_BYTES)
    ) {
      return {
        statusCode: headRes.status || 200,
        finalUrl: headFinalUrl,
        contentType: headCt,
        detectedFilename: headFile,
        fileSizeBytes,
        isBinaryMedia: true,
        body: '',
      };
    }
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    if (err instanceof Error && err.message.startsWith('[SECURITY HARDENING]')) throw err;
    // Some servers return errors or reject HEAD (e.g. 405/501); fall through to GET for HTML pages
    headStatus = 0;
  }

  if (headStatus >= 400 && headStatus !== 405 && headStatus !== 501) {
    return {
      statusCode: headStatus,
      finalUrl: check.url,
      contentType: '',
      detectedFilename: '',
      isBinaryMedia: false,
      body: '',
    };
  }

  // Skip downloading binary files if URL path explicitly points to a direct media file and HEAD wasn't conclusive
  if (isDirectMediaUrl(check.url)) {
    return {
      statusCode: headStatus || 200,
      finalUrl: check.url,
      contentType: '',
      detectedFilename: '',
      isBinaryMedia: true,
      body: '',
    };
  }

  const res = await httpClient.request({
    method: 'GET',
    url: check.url,
    headers: {
      Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      ...headers,
    },
    responseType: 'text',
    connectTimeout: 10000,
    readTimeout: 12000,
  });
  throwIfAborted(signal);

  const finalUrl = typeof res.url === 'string' && res.url ? res.url : check.url;
  const finalCheck = validatePublicHttpUrlForDevice(finalUrl);
  if (!finalCheck.valid) {
    throw new Error(finalCheck.error || '[SECURITY HARDENING] Redirect target blocked.');
  }

  const contentType = getHeader(res.headers, 'content-type');
  const disposition = getHeader(res.headers, 'content-disposition');
  const detectedFilename = parseContentDispositionFilename(disposition);
  const lenRaw = parseInt(getHeader(res.headers, 'content-length'), 10);
  const fileSizeBytes = Number.isFinite(lenRaw) && lenRaw > 0 ? lenRaw : undefined;

  if (isBinaryOrMediaType(contentType, detectedFilename)) {
    return {
      statusCode: res.status || 200,
      finalUrl,
      contentType,
      detectedFilename,
      fileSizeBytes,
      isBinaryMedia: true,
      body: '',
    };
  }

  const rawBody =
    typeof res.data === 'string'
      ? res.data
      : res.data && typeof res.data === 'object'
      ? JSON.stringify(res.data)
      : String(res.data ?? '');

  return {
    statusCode: res.status || 200,
    finalUrl,
    contentType,
    detectedFilename,
    fileSizeBytes,
    isBinaryMedia: false,
    body: rawBody.length > MAX_HTML_BYTES ? rawBody.slice(0, MAX_HTML_BYTES) : rawBody,
  };
}

function createCapacitorDohTransport(httpClient: NativeHttpClient): DohHttpGet {
  return async (url, headers, timeoutMs) => {
    const res = await httpClient.request({
      method: 'GET',
      url,
      headers,
      responseType: 'text',
      connectTimeout: timeoutMs,
      readTimeout: timeoutMs,
    });
    const body =
      typeof res.data === 'string'
        ? res.data
        : res.data && typeof res.data === 'object'
        ? JSON.stringify(res.data)
        : String(res.data ?? '');
    return { status: res.status || 200, body };
  };
}

async function verifyTargetWithDohIfEnabled(
  targetUrl: string,
  dohProvider: DohProvider,
  httpClient: NativeHttpClient
): Promise<void> {
  if (dohProvider === 'system') return;
  try {
    const hostname = new URL(targetUrl).hostname;
    if (isDisallowedHostname(hostname)) {
      throw new Error('[SECURITY HARDENING] Private, local, or metadata hostnames are blocked.');
    }
    const doh = await resolveViaDoH(hostname, dohProvider, createCapacitorDohTransport(httpClient), 3500);
    for (const ip of doh.ips) {
      if (isDisallowedHostname(ip)) {
        throw new Error(`[SECURITY HARDENING] Encrypted DNS resolved ${hostname} to blocked IP ${ip}.`);
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[SECURITY HARDENING]')) {
      throw err;
    }
    // Non-fatal fallback if DoH endpoint is temporarily unreachable
  }
}

/**
 * Runs a same-origin crawl directly on the Android device via CapacitorHttp.
 */
export async function nativeScrapeWebsite(
  params: NativeScrapeParams,
  signal?: AbortSignal,
  httpClient: NativeHttpClient = CapacitorHttp
): Promise<NativeScrapeResponse> {
  const seedCheck = validatePublicHttpUrlForDevice(params.url);
  if (!seedCheck.valid || !seedCheck.url) {
    throw new Error(seedCheck.error || 'Please enter a valid public website URL.');
  }

  const dohProvider = normalizeDohProvider(params.dohProvider);
  await verifyTargetWithDohIfEnabled(seedCheck.url, dohProvider, httpClient);

  const deepCrawl = params.deepCrawl !== false;
  const mp4Only = params.mp4Only !== false;
  const includeCatalog = params.includeCatalog !== false;
  const categoryPagesOnly = params.categoryPagesOnly === true;
  const maxPages = deepCrawl
    ? Math.max(1, Math.min(params.maxPagesInBatch ?? 6, MAX_DEVICE_PAGES_PER_BATCH))
    : 1;

  const baseHeaders: Record<string, string> = {};
  if (params.userAgent) {
    baseHeaders['User-Agent'] = params.userAgent;
  }

  const visited = new Set<string>();
  const seenStreams = new Set<string>();
  const queue: string[] = [];
  const queuedSet = new Set<string>();
  const allItems: MediaItem[] = [];
  const itemIndexByStreamKey = new Map<string, number>();
  const siteCategoriesMap = new Map<string, SiteCategory>();

  const registerSiteCategory = (cat: SiteCategory) => {
    const key = cat.slug.toLowerCase();
    const existing = siteCategoriesMap.get(key);
    if (!existing) {
      siteCategoriesMap.set(key, { ...cat, itemCount: 0 });
    } else if (existing.source === 'section' && cat.source !== 'section' && cat.url) {
      siteCategoriesMap.set(key, { ...cat, itemCount: existing.itemCount });
    }
  };

  const enqueue = (rawUrl: string, front = false) => {
    const cleanUrl = rawUrl.split('#')[0];
    const norm = normalizeCrawlUrl(cleanUrl);
    if (!norm || visited.has(norm) || queuedSet.has(norm)) return;
    if (queue.length >= 150) return;
    queuedSet.add(norm);
    if (front) queue.unshift(cleanUrl);
    else queue.push(cleanUrl);
  };

  enqueue(seedCheck.url, true);
  let finalSeedUrl = seedCheck.url;
  let firstStatusCode = 200;
  let pagesProcessed = 0;

  const processPage = async (pageUrl: string, isSeed: boolean) => {
    const reqHeaders = { ...baseHeaders };
    if (!isSeed && finalSeedUrl) {
      try {
        const seedOrigin = new URL(finalSeedUrl).origin;
        if (seedOrigin === new URL(pageUrl).origin) {
          reqHeaders.Referer = `${seedOrigin}/`;
        }
      } catch {
        // Ignore invalid referer
      }
    }

    let pageRes = await nativeFetchPage(pageUrl, reqHeaders, httpClient, signal);

    if (!isSeed && pageRes.statusCode === 404) {
      try {
        const u = new URL(pageUrl);
        if (u.pathname.length > 1 && !/\.[a-z0-9]{2,5}$/i.test(u.pathname)) {
          u.pathname = u.pathname.endsWith('/') ? u.pathname.slice(0, -1) : `${u.pathname}/`;
          const altRes = await nativeFetchPage(u.toString(), reqHeaders, httpClient, signal);
          if (altRes.statusCode < 400) {
            pageRes = altRes;
          }
        }
      } catch {
        // Keep 404
      }
    }

    pagesProcessed += 1;
    if (isSeed) {
      finalSeedUrl = pageRes.finalUrl;
      firstStatusCode = pageRes.statusCode;
    }

    const normFinal = normalizeCrawlUrl(pageRes.finalUrl);
    if (normFinal) visited.add(normFinal);

    if (pageRes.isBinaryMedia) {
      const allowed =
        !mp4Only ||
        isMp4VideoUrlOrFile(pageRes.finalUrl, pageRes.contentType, pageRes.detectedFilename);
      if (allowed) {
        const direct = buildDirectMediaItem(
          pageRes.finalUrl,
          pageRes.contentType,
          pageRes.detectedFilename,
          pageRes.fileSizeBytes
        );
        if (direct && !seenStreams.has(direct.streamUrl.split('#')[0])) {
          seenStreams.add(direct.streamUrl.split('#')[0]);
          allItems.push(direct);
        }
      }
      return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
    }

    if (pageRes.statusCode >= 400) {
      if (isSeed) {
        throw new Error(`Website returned HTTP ${pageRes.statusCode}.`);
      }
      return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
    }

    const pageCategories = extractSiteCategories(pageRes.body, pageRes.finalUrl, 60);
    for (const cat of pageCategories) {
      registerSiteCategory(cat);
    }

    const extracted = extractMediaFromHtml(pageRes.body, pageRes.finalUrl, {
      mp4Only,
      includeCatalog,
    });
    for (const item of extracted) {
      if (item.siteCategory) {
        const slug = item.siteCategory
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-+|-+$/g, '')
          .slice(0, 60);
        if (slug && !siteCategoriesMap.has(slug)) {
          registerSiteCategory({
            id: `cat-${slug}`,
            name: item.siteCategory,
            slug,
            url: item.siteCategoryUrl || pageRes.finalUrl,
            itemCount: 0,
            source: 'section',
          });
        }
      }
      const key = item.streamUrl.split('#')[0];
      const existingIdx = itemIndexByStreamKey.get(key);
      if (existingIdx !== undefined) {
        const prev = allItems[existingIdx];
        const prevCats = prev.siteCategories && prev.siteCategories.length > 0
          ? prev.siteCategories
          : prev.siteCategory
          ? [prev.siteCategory]
          : [];
        const nextCats = item.siteCategories && item.siteCategories.length > 0
          ? item.siteCategories
          : item.siteCategory
          ? [item.siteCategory]
          : [];
        const mergedCats = Array.from(new Set([...prevCats, ...nextCats]));
        const prevIsGeneric = !prev.siteCategory || /^(?:latest|recent|new|home|featured|all|videos|general)$/i.test(prev.siteCategory.trim());
        const nextIsSpecific = Boolean(item.siteCategory) && !/^(?:latest|recent|new|home|featured|all|videos|general)$/i.test(item.siteCategory!.trim());
        const preferredCat = prevIsGeneric && nextIsSpecific ? item.siteCategory : (prev.siteCategory || item.siteCategory);
        const preferredCatUrl = preferredCat === item.siteCategory
          ? (item.siteCategoryUrl || prev.siteCategoryUrl)
          : (prev.siteCategoryUrl || item.siteCategoryUrl);
        allItems[existingIdx] = {
          ...prev,
          thumbnail: prev.thumbnail || item.thumbnail,
          backdrop: prev.backdrop || item.backdrop || prev.thumbnail || item.thumbnail,
          previewVideoUrl: prev.previewVideoUrl || item.previewVideoUrl,
          duration: prev.duration || item.duration,
          durationFormatted: prev.durationFormatted || item.durationFormatted,
          description: prev.description || item.description,
          siteCategory: preferredCat,
          siteCategoryUrl: preferredCatUrl,
          siteCategories: mergedCats.length > 0 ? mergedCats : prev.siteCategories,
        };
      } else if (!seenStreams.has(key)) {
        seenStreams.add(key);
        itemIndexByStreamKey.set(key, allItems.length);
        allItems.push(item);
      }
    }

    if (!deepCrawl) {
      return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
    }
    return discoverCrawlLinks(pageRes.body, pageRes.finalUrl, visited, 35);
  };

  if (queue.length > 0) {
    const seed = queue.shift()!;
    const normSeed = normalizeCrawlUrl(seed);
    if (normSeed) visited.add(normSeed);
    const links = await processPage(seed, true);
    if (categoryPagesOnly) {
      for (const u of links.paginationLinks) enqueue(u, true);
    } else {
      for (const u of links.categoryLinks) enqueue(u);
      for (const u of links.downloadLinks) enqueue(u);
      for (const u of links.paginationLinks) enqueue(u);
      for (const u of links.detailLinks) enqueue(u);
      for (const u of links.otherLinks) enqueue(u);
    }
  }

  while (pagesProcessed < maxPages && queue.length > 0) {
    throwIfAborted(signal);
    const next = queue.shift();
    const normNext = next ? normalizeCrawlUrl(next) : null;
    if (!next || !normNext || visited.has(normNext)) continue;
    visited.add(normNext);

    try {
      const links = await processPage(next, false);
      if (categoryPagesOnly) {
        for (const u of links.paginationLinks) enqueue(u, true);
      } else {
        for (const u of links.categoryLinks) enqueue(u, true);
        for (const u of links.downloadLinks) enqueue(u, true);
        for (const u of links.paginationLinks) enqueue(u, true);
        for (const u of links.detailLinks) enqueue(u);
        for (const u of links.otherLinks) enqueue(u);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') throw err;
      // Continue crawling remaining pages if a secondary page fails
    }
  }

  const countBySlug = new Map<string, number>();
  for (const item of allItems) {
    if (!item.siteCategory) continue;
    const slug = item.siteCategory
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 60);
    if (slug) countBySlug.set(slug, (countBySlug.get(slug) || 0) + 1);
  }

  const siteCategories = Array.from(siteCategoriesMap.values())
    .map((cat) => ({
      ...cat,
      itemCount: countBySlug.get(cat.slug.toLowerCase()) || 0,
    }))
    .sort((a, b) => (b.itemCount !== a.itemCount ? b.itemCount - a.itemCount : a.name.localeCompare(b.name)));

  return {
    success: true,
    targetUrl: seedCheck.url,
    finalUrl: finalSeedUrl,
    statusCode: firstStatusCode,
    items: allItems,
    visitedUrls: Array.from(visited),
    pagesCrawledCount: pagesProcessed,
    siteCategories,
  };
}

/**
 * Resolves a catalog item page to playable MP4 / HLS / DASH / embed links directly on Android via CapacitorHttp.
 */
export async function nativeResolveMediaItem(
  params: { url: string; mp4Only?: boolean; userAgent?: string; dohProvider?: DohProvider; proxyUrl?: string },
  signal?: AbortSignal,
  httpClient: NativeHttpClient = CapacitorHttp
): Promise<NativeResolveResponse> {
  const check = validatePublicHttpUrlForDevice(params.url);
  if (!check.valid || !check.url) {
    throw new Error(check.error || 'Invalid video page URL.');
  }

  const dohProvider = normalizeDohProvider(params.dohProvider);
  await verifyTargetWithDohIfEnabled(check.url, dohProvider, httpClient);

  const mp4Only = params.mp4Only !== false;
  const headers: Record<string, string> = {};
  if (params.userAgent) headers['User-Agent'] = params.userAgent;

  const pageRes = await nativeFetchPage(check.url, headers, httpClient, signal);
  let items: MediaItem[] = [];
  let pageMeta: { thumbnail?: string; previewVideoUrl?: string; description?: string; title?: string } = {};

  if (pageRes.isBinaryMedia) {
    const direct = buildDirectMediaItem(
      pageRes.finalUrl,
      pageRes.contentType,
      pageRes.detectedFilename,
      pageRes.fileSizeBytes
    );
    const allowDirect =
      !mp4Only ||
      direct?.format === 'hls' ||
      direct?.format === 'dash' ||
      isMp4VideoUrlOrFile(pageRes.finalUrl, pageRes.contentType, pageRes.detectedFilename);
    if (direct && allowDirect) {
      items = [direct];
    }
  } else if (pageRes.statusCode < 400) {
    pageMeta = extractPageVisualMetadata(pageRes.body, pageRes.finalUrl);
    items = extractMediaFromHtml(pageRes.body, pageRes.finalUrl, {
      mp4Only,
      includeCatalog: false,
    });

    if (!items.some((i) => i.playMode !== 'external') && mp4Only) {
      const fallbackItems = extractMediaFromHtml(pageRes.body, pageRes.finalUrl, {
        mp4Only: false,
        includeCatalog: false,
      }).filter(
        (i) =>
          i.mediaType === 'video' &&
          ['mp4', 'hls', 'dash', 'webm', 'm4v', 'mov', 'ogv', 'mkv', 'avi', 'flv', 'ts'].includes(i.format.toLowerCase())
      );
      if (fallbackItems.length > 0) {
        items = fallbackItems;
      }
    }

    if (items.length === 0) {
      const discovered = discoverCrawlLinks(pageRes.body, pageRes.finalUrl, new Set([pageRes.finalUrl]), 8);
      const hopCandidates = [
        ...discovered.downloadLinks,
        ...discovered.detailLinks.filter((u) => /\/(?:player|embed|play|watch|download|dl|stream|mirror|file)\b/i.test(u)),
      ].slice(0, 2);

      if (hopCandidates.length > 0) {
        const hopHeaders = { ...headers };
        try {
          hopHeaders.Referer = `${new URL(pageRes.finalUrl).origin}/`;
        } catch {}

        for (const hopUrl of hopCandidates) {
          try {
            const hopRes = await nativeFetchPage(hopUrl, hopHeaders, httpClient, signal);
            if (hopRes.isBinaryMedia) {
              const hopDirect = buildDirectMediaItem(
                hopRes.finalUrl,
                hopRes.contentType,
                hopRes.detectedFilename,
                hopRes.fileSizeBytes
              );
              if (hopDirect && hopDirect.mediaType === 'video') {
                items.push(hopDirect);
                break;
              }
            } else if (hopRes.statusCode < 400) {
              const hopExtracted = extractMediaFromHtml(hopRes.body, hopRes.finalUrl, {
                mp4Only: false,
                includeCatalog: false,
              }).filter((i) => i.mediaType === 'video');
              if (hopExtracted.length > 0) {
                items.push(...hopExtracted);
                break;
              }
            }
          } catch (err) {
            if (err instanceof DOMException && err.name === 'AbortError') throw err;
          }
        }
      }
    }

    const toProbe = items
      .filter(
        (i) =>
          i.sourceKind === 'download' &&
          i.playMode !== 'external' &&
          i.verificationStatus === 'unchecked'
      )
      .slice(0, 3);

    if (toProbe.length > 0) {
      const probes = await Promise.all(
        toProbe.map((item) => nativeProbeHead(item.streamUrl, headers, httpClient, signal))
      );
      probes.forEach((probe, idx) => {
        const item = toProbe[idx];
        const accepted = probe.isDownloadableFile;
        item.downloadAvailable = accepted;
        item.verificationStatus = probe.blocked
          ? 'blocked'
          : accepted
          ? 'verified'
          : probe.statusCode >= 200 && probe.statusCode < 400
          ? 'html-page'
          : 'unreachable';
        if (accepted && probe.finalUrl) {
          item.streamUrl = probe.finalUrl;
          item.playMode = 'direct';
        }
        if (probe.fileSizeBytes) {
          item.fileSizeBytes = probe.fileSizeBytes;
          item.fileSizeFormatted = formatFileSize(probe.fileSizeBytes);
        }
      });
    }
  }

  const rankItem = (i: MediaItem): number => {
    if (i.verificationStatus === 'html-page' || i.verificationStatus === 'blocked') return -1;
    if (i.playMode !== 'external' && i.verificationStatus === 'verified' && i.format === 'mp4') return 6;
    if (i.playMode !== 'external' && i.format === 'mp4') return 5;
    if (i.playMode !== 'external' && (i.format === 'hls' || i.format === 'dash')) return 4;
    if (i.playMode !== 'external' && ['webm', 'm4v', 'mov', 'ogv'].includes(i.format)) return 3;
    if (i.playMode !== 'external') return 2;
    if (i.sourceKind === 'online-player') return 1;
    return 0;
  };
  const bestItem = items.length > 0 ? [...items].sort((a, b) => rankItem(b) - rankItem(a))[0] : null;
  const resolvedPageThumb = pageMeta.thumbnail || items.find((i) => i.thumbnail)?.thumbnail;
  const resolvedPagePreview = pageMeta.previewVideoUrl || items.find((i) => i.previewVideoUrl)?.previewVideoUrl;
  if (bestItem) {
    const thumbMatch = items.find((i) => i.thumbnail)?.thumbnail || pageMeta.thumbnail;
    const previewMatch = items.find((i) => i.previewVideoUrl)?.previewVideoUrl || pageMeta.previewVideoUrl;
    if (!bestItem.thumbnail && thumbMatch) bestItem.thumbnail = thumbMatch;
    if (!bestItem.previewVideoUrl && previewMatch) bestItem.previewVideoUrl = previewMatch;
    if (!bestItem.description && pageMeta.description) bestItem.description = pageMeta.description;
  }

  return {
    success: true,
    resolvedUrl: pageRes.finalUrl,
    statusCode: pageRes.statusCode,
    items,
    bestItem,
    pageThumbnail: resolvedPageThumb,
    pagePreviewVideoUrl: resolvedPagePreview,
    pageDescription: pageMeta.description,
    mp4Only,
  };
}

export async function nativeTestVpnConnection(
  dohProvider: DohProvider,
  httpClient: NativeHttpClient = CapacitorHttp
): Promise<{
  success: boolean;
  dohProvider: DohProvider;
  dohLatencyMs: number | null;
  proxyActive: boolean;
  routeLatencyMs: number;
  exitIp: string;
}> {
  let dohLatencyMs: number | null = null;
  if (dohProvider !== 'system') {
    const doh = await resolveViaDoH('example.com', dohProvider, createCapacitorDohTransport(httpClient), 4000);
    dohLatencyMs = doh.latencyMs;
  }

  const startIp = Date.now();
  const res = await httpClient.request({
    method: 'GET',
    url: 'https://api.ipify.org?format=json',
    headers: { Accept: 'application/json' },
    responseType: 'text',
    connectTimeout: 4500,
    readTimeout: 4500,
  });
  const routeLatencyMs = Math.max(1, Date.now() - startIp);

  let exitIp = '';
  try {
    const parsed =
      typeof res.data === 'string'
        ? (JSON.parse(res.data) as { ip?: unknown })
        : (res.data as { ip?: unknown });
    if (parsed && typeof parsed.ip === 'string') {
      exitIp = parsed.ip;
    }
  } catch {
    // Ignore parse error
  }

  return {
    success: true,
    dohProvider,
    dohLatencyMs,
    proxyActive: false,
    routeLatencyMs,
    exitIp,
  };
}
