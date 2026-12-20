import { MediaItem, DownloadCheckSummary, SiteCategory, DohProvider } from '../types/index.ts';
import { sandboxedFetch, probeDownloadLink } from './sandboxedFetcher.ts';
import {
  extractMediaFromHtml,
  extractSiteCategories,
  discoverCrawlLinks,
  normalizeCrawlUrl,
  buildDirectMediaItem,
  isDirectMediaUrl,
  isMp4VideoUrlOrFile,
  formatFileSize,
} from './htmlSanitizer.ts';

export interface CrawledPageReport {
  url: string;
  statusCode: number;
  mediaFound: number;
  timeTakenMs: number;
  skippedReason?: string;
}

export interface CrawlBatchOptions {
  seedUrl: string;
  queueUrls?: string[];
  visitedUrls?: string[];
  seenStreamUrls?: string[];
  deepCrawl?: boolean;
  mp4Only?: boolean;
  includeCatalog?: boolean;
  categoryPagesOnly?: boolean;
  maxPagesInBatch?: number;
  perPageTimeoutMs?: number;
  totalBatchBudgetMs?: number;
  userAgent?: string;
  dohProvider?: DohProvider;
  proxyUrl?: string;
}

export interface CrawlBatchResult {
  seedUrl: string;
  finalSeedUrl: string;
  items: MediaItem[];
  pagesCrawled: CrawledPageReport[];
  remainingQueue: string[];
  visitedUrls: string[];
  seenStreamUrls: string[];
  hasMore: boolean;
  timeTakenMs: number;
  bytesReceived: number;
  downloadCheck: DownloadCheckSummary;
  siteCategories: SiteCategory[];
  securityBlockedSeed?: string;
}

/**
 * Pure summary builder reporting whether a scanned site actually exposes
 * downloadable media files vs online-play-only links.
 */
export function buildDownloadCheckSummary(items: MediaItem[], mp4Only = false): DownloadCheckSummary {
  const isAllowedDownload = (i: MediaItem) =>
    !mp4Only || i.format === 'mp4' || isMp4VideoUrlOrFile(i.streamUrl);

  const verifiedDownloadFiles = items.filter(
    (i) => i.downloadAvailable === true && i.sourceKind !== 'catalog' && isAllowedDownload(i)
  ).length;
  const candidateDownloadLinks = items.filter(
    (i) =>
      i.sourceKind === 'download' &&
      i.verificationStatus !== 'html-page' &&
      i.verificationStatus !== 'blocked' &&
      isAllowedDownload(i)
  ).length;
  const catalogCount = items.filter((i) => i.sourceKind === 'catalog').length;
  const directStreamCount = items.filter(
    (i) => i.playMode !== 'external' && i.sourceKind !== 'online-player' && i.sourceKind !== 'catalog'
  ).length;
  const onlinePlayerCount = items.filter(
    (i) => i.playMode === 'external' || i.sourceKind === 'online-player'
  ).length;
  const checkedCount = items.filter((i) => i.verificationStatus && i.verificationStatus !== 'unchecked').length;
  const hasDownloadLinks = verifiedDownloadFiles > 0 || candidateDownloadLinks > 0;

  let note = 'No downloadable MP4 files, embedded players, or content titles detected on the scanned pages.';
  if (verifiedDownloadFiles > 0) {
    note = `${verifiedDownloadFiles} downloadable ${mp4Only ? 'MP4 ' : ''}video file(s) verified live.${
      catalogCount > 0 ? ` ${catalogCount} content title(s) also loaded — tap any preview to play.` : ''
    }`;
  } else if (candidateDownloadLinks > 0) {
    note = `${candidateDownloadLinks} candidate ${mp4Only ? 'MP4 ' : ''}download link(s) found. Tap Verify to confirm file availability.`;
  } else if (directStreamCount > 0 || onlinePlayerCount > 0) {
    note = `Found ${directStreamCount} direct stream(s) and ${onlinePlayerCount} embedded player(s), with no verified direct download links yet.`;
  } else if (catalogCount > 0) {
    note = `Found ${catalogCount} content title(s) with previews. Tap any preview card to resolve and play its MP4 or embedded stream.`;
  }

  return {
    hasDownloadLinks,
    verifiedDownloadFiles,
    candidateDownloadLinks,
    directStreamCount,
    onlinePlayerCount,
    catalogCount,
    checkedCount,
    note,
  };
}

const HARD_MAX_PAGES_PER_BATCH = 8;
const MAX_QUEUE_SIZE = 400;
const MAX_VISITED_SIZE = 1500;
const MAX_SEEN_STREAMS = 2500;
const CONCURRENCY = 2;

function isMediaContentType(contentType: string): boolean {
  const lower = contentType.toLowerCase();
  return (
    lower.startsWith('video/') ||
    lower.startsWith('audio/') ||
    lower.includes('mpegurl') ||
    lower.includes('dash+xml')
  );
}

/**
 * Performs a bounded, same-origin, SSRF-hardened multi-page crawl batch.
 * Every single fetched page and redirect goes through sandboxedFetch.
 */
export async function crawlMediaBatch(options: CrawlBatchOptions): Promise<CrawlBatchResult> {
  const startTime = Date.now();
  const deepCrawl = options.deepCrawl !== false;
  const mp4Only = options.mp4Only !== false;
  const includeCatalog = options.includeCatalog !== false;
  const categoryPagesOnly = options.categoryPagesOnly === true;
  const maxPagesInBatch = deepCrawl
    ? Math.max(1, Math.min(options.maxPagesInBatch ?? 6, HARD_MAX_PAGES_PER_BATCH))
    : 1;
  const perPageTimeoutMs = Math.max(1500, Math.min(options.perPageTimeoutMs ?? 5500, 10000));
  const totalBatchBudgetMs = Math.max(4000, Math.min(options.totalBatchBudgetMs ?? 18000, 22000));

  const visited = new Set<string>();
  for (const u of options.visitedUrls || []) {
    if (typeof u !== 'string') continue;
    const norm = normalizeCrawlUrl(u);
    if (norm) visited.add(norm);
  }
  const seenStreams = new Set<string>(
    (options.seenStreamUrls || []).slice(0, MAX_SEEN_STREAMS).filter((u) => typeof u === 'string')
  );

  // Initialize queue with exact original URLs (deduped via normalizeCrawlUrl key)
  const queue: string[] = [];
  const queuedSet = new Set<string>();
  const enqueue = (url: string, front = false) => {
    const cleanUrl = url.split('#')[0];
    const norm = normalizeCrawlUrl(cleanUrl);
    if (!norm || visited.has(norm) || queuedSet.has(norm)) return;
    if (queue.length >= MAX_QUEUE_SIZE) return;
    queuedSet.add(norm);
    if (front) queue.unshift(cleanUrl);
    else queue.push(cleanUrl);
  };

  if (options.queueUrls && options.queueUrls.length > 0) {
    // Only keep same-origin URLs relative to seedUrl
    let seedDomain = '';
    try {
      seedDomain = new URL(options.seedUrl).hostname.toLowerCase().replace(/^www\./, '');
    } catch {
      throw new Error('Invalid seed URL');
    }
    for (const candidate of options.queueUrls.slice(0, MAX_QUEUE_SIZE)) {
      if (typeof candidate !== 'string') continue;
      try {
        const cDomain = new URL(candidate).hostname.toLowerCase().replace(/^www\./, '');
        if (cDomain === seedDomain) {
          enqueue(candidate);
        }
      } catch {
        // Ignore invalid URL in client-provided queue
      }
    }
  } else {
    enqueue(options.seedUrl, true);
  }

  const allItems: MediaItem[] = [];
  const itemIndexByStreamKey = new Map<string, number>();
  const pagesCrawled: CrawledPageReport[] = [];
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
  let totalBytes = 0;
  let finalSeedUrl = options.seedUrl;
  let isFirstFetch = !(options.visitedUrls && options.visitedUrls.length > 0);

  // Special case: user directly pasted a video/audio file URL
  if (isFirstFetch && isDirectMediaUrl(options.seedUrl)) {
    const directItem = buildDirectMediaItem(options.seedUrl);
    if (directItem) {
      // Still run SSRF check via sandboxedFetch (abort body if binary media)
      const checkRes = await sandboxedFetch(options.seedUrl, {
        timeoutMs: perPageTimeoutMs,
        maxSizeBytes: 64 * 1024,
        userAgent: options.userAgent,
        dohProvider: options.dohProvider,
        proxyUrl: options.proxyUrl,
        stopOnBinaryMedia: true,
      });
      const verifiedDirect = buildDirectMediaItem(
        checkRes.finalUrl,
        String(checkRes.headers['content-type'] || ''),
        checkRes.detectedFilename || '',
        checkRes.fileSizeBytes
      );
      const allowDirect =
        !mp4Only ||
        verifiedDirect?.format === 'hls' ||
        verifiedDirect?.format === 'dash' ||
        isMp4VideoUrlOrFile(
          checkRes.finalUrl,
          String(checkRes.headers['content-type'] || ''),
          checkRes.detectedFilename || ''
        );
      if (verifiedDirect && allowDirect) {
        const directKey = verifiedDirect.streamUrl.split('#')[0];
        itemIndexByStreamKey.set(directKey, allItems.length);
        allItems.push(verifiedDirect);
        seenStreams.add(directKey);
      }
      pagesCrawled.push({
        url: checkRes.finalUrl,
        statusCode: checkRes.statusCode,
        mediaFound: verifiedDirect && allowDirect ? 1 : 0,
        timeTakenMs: checkRes.timeTakenMs,
        skippedReason: verifiedDirect && !allowDirect ? 'Non-MP4 file skipped' : undefined,
      });
      return {
        seedUrl: options.seedUrl,
        finalSeedUrl: checkRes.finalUrl,
        items: allItems,
        pagesCrawled,
        remainingQueue: [],
        visitedUrls: [normalizeCrawlUrl(checkRes.finalUrl) || options.seedUrl],
        seenStreamUrls: Array.from(seenStreams),
        hasMore: false,
        timeTakenMs: Date.now() - startTime,
        bytesReceived: checkRes.contentLength,
        downloadCheck: buildDownloadCheckSummary(allItems, mp4Only),
        siteCategories: [],
      };
    }
  }

  // Helper to fetch and extract a single page safely
  const processPage = async (pageUrl: string, isSeed: boolean): Promise<{
    paginationLinks: string[];
    categoryLinks: string[];
    downloadLinks: string[];
    detailLinks: string[];
    otherLinks: string[];
  }> => {
    const pageStart = Date.now();
    try {
      const sameOriginHeaders: Record<string, string> = {};
      if (!isSeed && finalSeedUrl) {
        try {
          const seedOrigin = new URL(finalSeedUrl).origin;
          const pageOrigin = new URL(pageUrl).origin;
          if (seedOrigin === pageOrigin) {
            sameOriginHeaders.Referer = `${seedOrigin}/`;
          }
        } catch {
          // Ignore invalid referer URL
        }
      }

      let fetchRes = await sandboxedFetch(pageUrl, {
        timeoutMs: Math.min(perPageTimeoutMs, Math.max(1500, totalBatchBudgetMs - (Date.now() - startTime))),
        maxSizeBytes: 3 * 1024 * 1024, // 3MB per page
        userAgent: options.userAgent,
        dohProvider: options.dohProvider,
        proxyUrl: options.proxyUrl,
        customHeaders: sameOriginHeaders,
        stopOnBinaryMedia: true,
      });

      // Some servers strictly require (or forbid) a trailing slash; retry the alternate form once on 404
      if (!isSeed && fetchRes.statusCode === 404 && Date.now() - startTime < totalBatchBudgetMs - 1800) {
        try {
          const u = new URL(pageUrl);
          if (u.pathname.length > 1 && !/\.[a-z0-9]{2,5}$/i.test(u.pathname)) {
            u.pathname = u.pathname.endsWith('/') ? u.pathname.slice(0, -1) : `${u.pathname}/`;
            const altUrl = u.toString();
            const altRes = await sandboxedFetch(altUrl, {
              timeoutMs: Math.min(3500, Math.max(1500, totalBatchBudgetMs - (Date.now() - startTime))),
              maxSizeBytes: 3 * 1024 * 1024,
              userAgent: options.userAgent,
              dohProvider: options.dohProvider,
              proxyUrl: options.proxyUrl,
              customHeaders: sameOriginHeaders,
              stopOnBinaryMedia: true,
            });
            if (altRes.statusCode < 400) {
              fetchRes = altRes;
            }
          }
        } catch {
          // Keep original 404 result if alternate retry fails
        }
      }

      totalBytes += fetchRes.contentLength;
      if (isSeed) finalSeedUrl = fetchRes.finalUrl;

      // Mark final URL as visited too to prevent redirect loops
      const normFinal = normalizeCrawlUrl(fetchRes.finalUrl);
      if (normFinal) visited.add(normFinal);

      const contentType = String(fetchRes.headers['content-type'] || '');

      // Handle server responding with a direct video/audio file OR Content-Disposition attachment download
      if (fetchRes.isBinaryMedia || isMediaContentType(contentType) || fetchRes.detectedFilename) {
        const isAllowedMp4 =
          !mp4Only ||
          isMp4VideoUrlOrFile(fetchRes.finalUrl, contentType, fetchRes.detectedFilename || '');
        if (!isAllowedMp4) {
          pagesCrawled.push({
            url: fetchRes.finalUrl,
            statusCode: fetchRes.statusCode,
            mediaFound: 0,
            timeTakenMs: Date.now() - pageStart,
            skippedReason: 'Non-MP4 file skipped',
          });
          return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
        }
        const direct = buildDirectMediaItem(
          fetchRes.finalUrl,
          contentType,
          fetchRes.detectedFilename || '',
          fetchRes.fileSizeBytes
        );
        let added = 0;
        if (direct && !seenStreams.has(direct.streamUrl.split('#')[0])) {
          seenStreams.add(direct.streamUrl.split('#')[0]);
          allItems.push(direct);
          added = 1;
        }
        pagesCrawled.push({
          url: fetchRes.finalUrl,
          statusCode: fetchRes.statusCode,
          mediaFound: added,
          timeTakenMs: Date.now() - pageStart,
        });
        return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
      }

      // On HTTP 4xx/5xx error pages, record clear reason and skip crawling links from the error template
      if (fetchRes.statusCode >= 400) {
        pagesCrawled.push({
          url: fetchRes.finalUrl,
          statusCode: fetchRes.statusCode,
          mediaFound: 0,
          timeTakenMs: Date.now() - pageStart,
          skippedReason: fetchRes.statusCode === 404 ? 'Page not found (404)' : `HTTP ${fetchRes.statusCode}`,
        });
        return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
      }

      // Extract all website-defined categories from navs, taxonomy URLs, and current URL (unlimited)
      const pageCategories = extractSiteCategories(fetchRes.body, fetchRes.finalUrl, 0);
      for (const cat of pageCategories) {
        registerSiteCategory(cat);
      }

      const extracted = extractMediaFromHtml(fetchRes.body, fetchRes.finalUrl, {
        mp4Only,
        includeCatalog,
      });
      let newFound = 0;
      for (const item of extracted) {
        if (item.siteCategory) {
          const slug = item.siteCategory.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
          if (slug && !siteCategoriesMap.has(slug)) {
            registerSiteCategory({
              id: `cat-${slug}`,
              name: item.siteCategory,
              slug,
              url: item.siteCategoryUrl || fetchRes.finalUrl,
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
          newFound++;
        } else {
          // Was seen in a previous pagination batch; still include so dedupeVideoItems can enrich client library
          itemIndexByStreamKey.set(key, allItems.length);
          allItems.push(item);
        }
      }

      pagesCrawled.push({
        url: fetchRes.finalUrl,
        statusCode: fetchRes.statusCode,
        mediaFound: newFound,
        timeTakenMs: Date.now() - pageStart,
      });

      if (!deepCrawl) {
        return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
      }

      return discoverCrawlLinks(fetchRes.body, fetchRes.finalUrl, visited, 60);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Fetch error';
      // If the seed URL itself fails security policy, propagate immediately so UI shows the SSRF block banner
      if (isSeed && msg.startsWith('[SECURITY HARDENING]')) {
        throw err;
      }
      pagesCrawled.push({
        url: pageUrl,
        statusCode: 0,
        mediaFound: 0,
        timeTakenMs: Date.now() - pageStart,
        skippedReason: msg.startsWith('[SECURITY HARDENING]')
          ? 'Blocked by security policy'
          : msg.includes('TIMEOUT')
          ? 'Timed out'
          : 'Unreachable page',
      });
      return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
    }
  };

  // Fetch seed page first if this is the first batch so pagination & category links are prioritized immediately
  if (isFirstFetch && queue.length > 0) {
    const seed = queue.shift()!;
    const normSeed = normalizeCrawlUrl(seed);
    if (normSeed) visited.add(normSeed);
    const links = await processPage(seed, true);
    isFirstFetch = false;

    // In categoryPagesOnly mode (Stage 2), only follow pagination pages within this category
    if (categoryPagesOnly) {
      for (const u of links.paginationLinks) enqueue(u, true);
    } else {
      // Enqueue category pages, pagination, and download-probe links first, detail pages next, general pages last
      for (const u of links.categoryLinks) enqueue(u);
      for (const u of links.downloadLinks) enqueue(u);
      for (const u of links.paginationLinks) enqueue(u);
      for (const u of links.detailLinks) enqueue(u);
      for (const u of links.otherLinks) enqueue(u);
    }
  }

  // Continue crawling up to maxPagesInBatch with bounded concurrency=2
  while (
    pagesCrawled.length < maxPagesInBatch &&
    queue.length > 0 &&
    Date.now() - startTime < totalBatchBudgetMs - 1500
  ) {
    const remainingSlots = maxPagesInBatch - pagesCrawled.length;
    const waveSize = Math.min(CONCURRENCY, remainingSlots, queue.length);
    const waveUrls: string[] = [];

    for (let i = 0; i < waveSize; i++) {
      const next = queue.shift();
      const normNext = next ? normalizeCrawlUrl(next) : null;
      if (next && normNext && !visited.has(normNext)) {
        visited.add(normNext);
        waveUrls.push(next);
      }
    }

    if (waveUrls.length === 0) break;

    const waveResults = await Promise.all(waveUrls.map((u) => processPage(u, false)));
    for (const links of waveResults) {
      if (categoryPagesOnly) {
        for (const u of links.paginationLinks) enqueue(u, true);
      } else {
        for (const u of links.categoryLinks) enqueue(u, true);
        for (const u of links.downloadLinks) enqueue(u, true);
        for (const u of links.paginationLinks) enqueue(u, true);
        for (const u of links.detailLinks) enqueue(u);
        for (const u of links.otherLinks) enqueue(u);
      }
    }
  }

  // Safely verify up to 6 download-link candidates (prioritizing MP4 & download-symbol hints)
  const toVerify = allItems
    .filter(
      (i) =>
        i.sourceKind === 'download' &&
        i.playMode !== 'external' &&
        i.verificationStatus === 'unchecked'
    )
    .sort((a, b) => {
      const score = (x: MediaItem) =>
        (x.format === 'mp4' || isMp4VideoUrlOrFile(x.streamUrl) ? 2 : 0) + (x.hasDownloadHint ? 1 : 0);
      return score(b) - score(a);
    })
    .slice(0, 6);

  if (toVerify.length > 0 && Date.now() - startTime < totalBatchBudgetMs - 1000) {
    for (let i = 0; i < toVerify.length; i += 2) {
      if (Date.now() - startTime >= totalBatchBudgetMs - 800) break;
      const chunk = toVerify.slice(i, i + 2);
      const probes = await Promise.all(
        chunk.map((item) =>
          probeDownloadLink(item.streamUrl, {
            timeoutMs: Math.min(3500, Math.max(1500, totalBatchBudgetMs - (Date.now() - startTime))),
            userAgent: options.userAgent,
            dohProvider: options.dohProvider,
            proxyUrl: options.proxyUrl,
          })
        )
      );
      probes.forEach((probe, idx) => {
        const item = chunk[idx];
        const isMp4Probe = isMp4VideoUrlOrFile(
          probe.finalUrl,
          probe.contentType,
          probe.detectedFilename
        );
        const acceptedFile = probe.isDownloadableFile && (!mp4Only || isMp4Probe);
        item.downloadAvailable = acceptedFile;
        item.verificationStatus = probe.blocked
          ? 'blocked'
          : acceptedFile
          ? 'verified'
          : probe.statusCode >= 200 && probe.statusCode < 400
          ? 'html-page'
          : 'unreachable';
        if (acceptedFile && probe.finalUrl) {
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

  // Compute accurate item counts per website category
  const countBySlug = new Map<string, number>();
  for (const item of allItems) {
    if (!item.siteCategory) continue;
    const slug = item.siteCategory.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
    if (slug) countBySlug.set(slug, (countBySlug.get(slug) || 0) + 1);
  }
  const siteCategories = Array.from(siteCategoriesMap.values())
    .map((cat) => ({
      ...cat,
      itemCount: countBySlug.get(cat.slug.toLowerCase()) || 0,
    }))
    .sort((a, b) => {
      if (b.itemCount !== a.itemCount) return b.itemCount - a.itemCount;
      return a.name.localeCompare(b.name);
    });

  return {
    seedUrl: options.seedUrl,
    finalSeedUrl,
    items: allItems,
    pagesCrawled,
    remainingQueue: queue.slice(0, MAX_QUEUE_SIZE),
    visitedUrls: Array.from(visited).slice(-MAX_VISITED_SIZE),
    seenStreamUrls: Array.from(seenStreams).slice(-MAX_SEEN_STREAMS),
    hasMore: queue.length > 0,
    timeTakenMs: Date.now() - startTime,
    bytesReceived: totalBytes,
    downloadCheck: buildDownloadCheckSummary(allItems, mp4Only),
    siteCategories,
  };
}
