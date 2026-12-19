import express, { Request, Response, NextFunction } from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { validateUrlForScraping } from './src/security/ssrfValidator.ts';
import {
  sandboxedFetch,
  sandboxedFetchBinary,
  sandboxedProxyMediaStream,
  sandboxedProxyDrmLicense,
  sanitizeHeaderValue,
  probeDownloadLink,
} from './src/security/sandboxedFetcher.ts';
import {
  formatFileSize,
  isMp4VideoUrlOrFile,
  extractMediaFromHtml,
  extractPageVisualMetadata,
  discoverCrawlLinks,
  buildDirectMediaItem,
} from './src/security/htmlSanitizer.ts';
import { validateGitHubUrl, validateScraperConfig } from './src/security/githubConfigValidator.ts';
import { crawlMediaBatch, buildDownloadCheckSummary } from './src/security/multiPageCrawler.ts';
import { scraperRateLimiter, apiRateLimiter, mediaProxyRateLimiter } from './src/security/rateLimiter.ts';
import { securityLogger } from './src/security/securityLogger.ts';
import { normalizeDohProvider, validateProxyUrlInput, resolveViaDoH } from './src/security/dohResolver.ts';
import type { MediaItem } from './src/types/index.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ALLOWED_ATTACK_TYPES = new Set([
  'LOCALHOST',
  'CLOUD_METADATA_GCP',
  'CLOUD_METADATA_AWS',
  'PRIVATE_SUBNET_10',
  'PRIVATE_SUBNET_192',
  'DECIMAL_IP_SSRF',
  'HEX_IP_SSRF',
  'OCTAL_IP_SSRF',
  'DANGEROUS_PROTOCOL',
  'CODE_INJECTION_CONFIG',
]);

async function startServer() {
  const app = express();
  const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

  // Hide Express fingerprint header
  app.disable('x-powered-by');

  // Defensive response headers (never set X-Frame-Options so iframe preview works)
  const ALLOWED_NATIVE_ORIGINS = new Set([
    'https://localhost',
    'capacitor://localhost',
    'http://localhost',
  ]);
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');

    const origin = req.headers.origin;
    if (origin && ALLOWED_NATIVE_ORIGINS.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Range,Authorization,SOAPAction');
      res.setHeader('Access-Control-Expose-Headers', 'Content-Length,Content-Range,Accept-Ranges');
      if (req.method === 'OPTIONS') {
        return res.status(204).end();
      }
    }
    next();
  });

  // Helper to extract client IP safely without trusting spoofable X-Forwarded-For
  const getClientIp = (req: Request): string => {
    const raw = req.socket.remoteAddress || req.ip || '127.0.0.1';
    return raw.replace(/[^a-fA-F0-9.:]/g, '').slice(0, 64) || 'unknown';
  };

  // -------------------------------------------------------------
  // API ROUTE: SSRF-Hardened DRM License Proxy (Widevine / PlayReady / FairPlay)
  // Mounted before express.json() so binary EME challenges pass through unmodified.
  // -------------------------------------------------------------
  app.all(
    '/api/drm-license-proxy',
    express.raw({ type: '*/*', limit: '256kb' }),
    async (req: Request, res: Response) => {
      if (req.method !== 'POST' && req.method !== 'GET') {
        return res.status(405).json({ success: false, error: 'Method not allowed' });
      }
      const rateCheck = mediaProxyRateLimiter.allowRequest(getClientIp(req));
      if (!rateCheck.allowed) {
        res.setHeader('Retry-After', String(rateCheck.retryAfterSec ?? 2));
        return res.status(429).json({ success: false, error: 'RATE_LIMIT_EXCEEDED' });
      }
      if (!mediaProxyRateLimiter.acquireJobSlot()) {
        return res.status(503).json({ success: false, error: 'CONCURRENCY_LIMIT_REACHED' });
      }

      try {
        const targetUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
        const refererUrl = typeof req.query.ref === 'string' ? req.query.ref.trim() : '';
        if (!targetUrl || targetUrl.length > 2048) {
          return res.status(400).json({ success: false, error: 'Valid license server URL is required' });
        }
        const bodyBuf = Buffer.isBuffer(req.body)
          ? req.body
          : typeof req.body === 'string'
          ? Buffer.from(req.body, 'utf-8')
          : Buffer.alloc(0);

        await sandboxedProxyDrmLicense(
          targetUrl,
          req.method === 'GET' ? 'GET' : 'POST',
          bodyBuf,
          req.headers,
          res,
          { refererUrl: refererUrl || undefined }
        );
      } catch {
        if (!res.headersSent) {
          res.status(502).end();
        }
      } finally {
        mediaProxyRateLimiter.releaseJobSlot();
      }
    }
  );

  // Enforce body parser limits to prevent DOS/large payloads
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));

  // Shared API rate-limiting middleware for non-scraper endpoints
  const checkApiRateLimit = (req: Request, res: Response, next: NextFunction) => {
    const rateCheck = apiRateLimiter.allowRequest(getClientIp(req));
    if (!rateCheck.allowed) {
      res.setHeader('Retry-After', String(rateCheck.retryAfterSec ?? 5));
      return res.status(429).json({
        success: false,
        error: 'RATE_LIMIT_EXCEEDED',
        message: `Too many requests. Please wait ${rateCheck.retryAfterSec} seconds before retrying.`,
      });
    }
    next();
  };

  // -------------------------------------------------------------
  // API ROUTE: Validate URL (Phase 1 SSRF pre-check)
  // -------------------------------------------------------------
  app.post('/api/validate-url', checkApiRateLimit, async (req: Request, res: Response) => {
    try {
      const url = req.body && typeof req.body === 'object' ? req.body.url : undefined;
      if (typeof url !== 'string' || !url.trim()) {
        return res.status(400).json({ isSafe: false, error: 'A valid URL string is required' });
      }
      if (url.length > 2048) {
        return res.status(400).json({ isSafe: false, error: 'URL exceeds maximum allowed length (2048 chars)' });
      }

      const result = await validateUrlForScraping(url);
      if (!result.isSafe) {
        securityLogger.logEvent({
          type: result.errorCode === 'METADATA_ENDPOINT_BLOCKED'
            ? 'METADATA_ENDPOINT_BLOCKED'
            : result.errorCode === 'LOOPBACK_BLOCKED'
            ? 'LOCALHOST_BLOCKED'
            : 'SSRF_BLOCKED',
          severity: 'HIGH',
          targetUrl: url,
          details: result.error || 'Blocked by SSRF policy',
          resolvedIp: result.resolvedIps?.[0],
          actionTaken: 'BLOCKED',
        });
      }

      return res.json(result);
    } catch {
      return res.status(500).json({ isSafe: false, error: 'Unable to validate URL safely' });
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: Execute Sandboxed Website Scraper (Phase 1, 3, 4, 5)
  // -------------------------------------------------------------
  app.post('/api/scraper', async (req: Request, res: Response) => {
    const clientIp = getClientIp(req);

    // 1. Check Rate Limiter
    const rateCheck = scraperRateLimiter.allowRequest(clientIp);
    if (!rateCheck.allowed) {
      res.setHeader('Retry-After', String(rateCheck.retryAfterSec ?? 5));
      return res.status(429).json({
        success: false,
        error: 'RATE_LIMIT_EXCEEDED',
        message: `Too many scraper requests. Please wait ${rateCheck.retryAfterSec} seconds before retrying.`,
      });
    }

    // 2. Concurrency lock
    if (!scraperRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: 'CONCURRENCY_LIMIT_REACHED',
        message: 'Scraper sandbox is at maximum capacity (4 concurrent jobs). Please try again in a moment.',
      });
    }

    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const {
        url,
        timeoutMs,
        userAgent,
        deepCrawl,
        mp4Only,
        includeCatalog,
        categoryPagesOnly,
        maxPagesInBatch,
        queueUrls,
        visitedUrls,
        seenStreamUrls,
      } = body;

      if (typeof url !== 'string' || !url.trim()) {
        return res.status(400).json({ success: false, error: 'Target URL string is required' });
      }
      if (url.length > 2048) {
        return res.status(400).json({ success: false, error: 'Target URL exceeds maximum length (2048 chars)' });
      }

      const clampedTimeoutMs =
        typeof timeoutMs === 'number' && Number.isFinite(timeoutMs)
          ? Math.max(1500, Math.min(timeoutMs, 10000))
          : 5500;

      const safeUserAgent = sanitizeHeaderValue(
        userAgent,
        'SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)',
        256
      );

      const safeQueue = Array.isArray(queueUrls)
        ? queueUrls.filter((u: unknown): u is string => typeof u === 'string' && u.length <= 2048).slice(0, 200)
        : undefined;
      const safeVisited = Array.isArray(visitedUrls)
        ? visitedUrls.filter((u: unknown): u is string => typeof u === 'string' && u.length <= 2048).slice(0, 500)
        : undefined;
      const safeSeenStreams = Array.isArray(seenStreamUrls)
        ? seenStreamUrls.filter((u: unknown): u is string => typeof u === 'string' && u.length <= 2048).slice(0, 1000)
        : undefined;

      const resolvedMp4Only = mp4Only !== false;
      const resolvedIncludeCatalog = includeCatalog !== false;
      const resolvedDohProvider = normalizeDohProvider(body.dohProvider);
      const proxyCheck = typeof body.proxyUrl === 'string' ? validateProxyUrlInput(body.proxyUrl) : { valid: true, normalized: '' };
      if (!proxyCheck.valid) {
        return res.status(400).json({ success: false, error: proxyCheck.error || 'Invalid proxy URL' });
      }
      const resolvedProxyUrl = proxyCheck.normalized || undefined;

      // 3. Hardened multi-page same-origin crawl batch (every page & redirect uses sandboxedFetch)
      const crawlResult = await crawlMediaBatch({
        seedUrl: url.trim(),
        queueUrls: safeQueue,
        visitedUrls: safeVisited,
        seenStreamUrls: safeSeenStreams,
        deepCrawl: deepCrawl !== false,
        mp4Only: resolvedMp4Only,
        includeCatalog: resolvedIncludeCatalog,
        categoryPagesOnly: categoryPagesOnly === true,
        maxPagesInBatch:
          typeof maxPagesInBatch === 'number' && Number.isFinite(maxPagesInBatch)
            ? Math.max(1, Math.min(Math.floor(maxPagesInBatch), 8))
            : 6,
        perPageTimeoutMs: clampedTimeoutMs,
        totalBatchBudgetMs: 18000,
        userAgent: safeUserAgent,
        dohProvider: resolvedDohProvider,
        proxyUrl: resolvedProxyUrl,
      });

      securityLogger.incrementScrapes();

      const firstStatus = crawlResult.pagesCrawled[0]?.statusCode || 200;

      return res.json({
        success: true,
        targetUrl: url.trim(),
        finalUrl: crawlResult.finalSeedUrl,
        statusCode: firstStatus,
        timeTakenMs: crawlResult.timeTakenMs,
        bytesReceived: crawlResult.bytesReceived,
        mediaCount: crawlResult.items.length,
        items: crawlResult.items,
        pagesCrawled: crawlResult.pagesCrawled,
        remainingQueue: crawlResult.remainingQueue,
        visitedUrls: crawlResult.visitedUrls,
        seenStreamUrls: crawlResult.seenStreamUrls,
        hasMore: crawlResult.hasMore,
        deepCrawl: deepCrawl !== false,
        mp4Only: resolvedMp4Only,
        downloadCheck: crawlResult.downloadCheck,
        siteCategories: crawlResult.siteCategories,
        securitySummary: {
          verifiedSafe: true,
          ssrfChecked: true,
          dnsPinned: true,
          xssSanitized: true,
          mediaValidated: true,
        },
      });
    } catch (err: unknown) {
      const rawMsg = err instanceof Error ? err.message : 'Scrape execution failed';
      const isSafeMessage =
        rawMsg.startsWith('[SECURITY HARDENING]') ||
        rawMsg.startsWith('[EXECUTION TIMEOUT]') ||
        rawMsg.startsWith('[RESOURCE EXHAUSTION]') ||
        rawMsg.startsWith('[SECURITY LIMIT]') ||
        rawMsg.includes('Malformed redirect');

      return res.status(400).json({
        success: false,
        error: 'SCRAPE_EXECUTION_FAILED',
        message: isSafeMessage ? rawMsg : 'Unable to fetch target website safely.',
      });
    } finally {
      scraperRateLimiter.releaseJobSlot();
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: Verify Single Download Link Safely (SSRF-pinned probe)
  // -------------------------------------------------------------
  app.post('/api/scraper/check-download', checkApiRateLimit, async (req: Request, res: Response) => {
    try {
      const targetUrl = req.body && typeof req.body === 'object' ? req.body.url : undefined;
      if (typeof targetUrl !== 'string' || !targetUrl.trim()) {
        return res.status(400).json({ success: false, error: 'A valid URL string is required' });
      }
      if (targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'URL exceeds maximum allowed length (2048 chars)' });
      }

      const probe = await probeDownloadLink(targetUrl.trim(), { timeoutMs: 4500 });
      return res.json({
        success: true,
        url: probe.url,
        finalUrl: probe.finalUrl,
        statusCode: probe.statusCode,
        isDownloadableFile: probe.isDownloadableFile,
        isMp4: isMp4VideoUrlOrFile(probe.finalUrl, probe.contentType, probe.detectedFilename),
        contentType: probe.contentType,
        detectedFilename: probe.detectedFilename,
        fileSizeBytes: probe.fileSizeBytes,
        fileSizeFormatted: formatFileSize(probe.fileSizeBytes),
        acceptRanges: probe.acceptRanges,
        blocked: Boolean(probe.blocked),
        error: probe.error,
      });
    } catch {
      return res.status(500).json({ success: false, error: 'Unable to verify download link safely' });
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: SSRF-Hardened Remote Image Thumbnail Proxy
  // -------------------------------------------------------------
  app.get('/api/image-proxy', checkApiRateLimit, async (req: Request, res: Response) => {
    try {
      const targetUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
      const refererUrl = typeof req.query.ref === 'string' ? req.query.ref.trim() : '';
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'Valid image URL is required' });
      }
      const imgRes = await sandboxedFetchBinary(targetUrl, {
        timeoutMs: 6000,
        maxSizeBytes: 3 * 1024 * 1024,
        refererUrl: refererUrl && refererUrl.length <= 2048 ? refererUrl : undefined,
      });
      const rawCt = (imgRes.contentType || 'image/jpeg').split(';')[0].trim().toLowerCase();
      const safeCt = /^image\/[a-z0-9.+-]+$/i.test(rawCt) && rawCt !== 'image/svg+xml'
        ? rawCt
        : 'image/jpeg';
      res.setHeader('Content-Type', safeCt);
      res.setHeader('Cache-Control', 'public, max-age=3600');
      res.setHeader('Content-Security-Policy', "default-src 'none'");
      res.setHeader('X-Content-Type-Options', 'nosniff');
      return res.status(200).send(imgRes.buffer);
    } catch {
      return res.status(404).end();
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: SSRF-Hardened Streaming Media Proxy (MP4 / WebM / HLS)
  // -------------------------------------------------------------
  app.get('/api/media-proxy', async (req: Request, res: Response) => {
    const rateCheck = mediaProxyRateLimiter.allowRequest(getClientIp(req));
    if (!rateCheck.allowed) {
      res.setHeader('Retry-After', String(rateCheck.retryAfterSec ?? 2));
      return res.status(429).json({
        success: false,
        error: 'RATE_LIMIT_EXCEEDED',
      });
    }

    if (!mediaProxyRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: 'CONCURRENCY_LIMIT_REACHED',
      });
    }

    try {
      const targetUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
      const refererUrl = typeof req.query.ref === 'string' ? req.query.ref.trim() : '';
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'Valid media URL is required' });
      }
      await sandboxedProxyMediaStream(targetUrl, req, res, {
        refererUrl: refererUrl || undefined,
        buildProxyHref: (u: string, r: string) => {
          const qs = new URLSearchParams({ url: u });
          if (r && /^https?:\/\//i.test(r)) qs.set('ref', r);
          return `/api/media-proxy?${qs.toString()}`;
        },
      });
    } catch {
      if (!res.headersSent) {
        res.status(502).end();
      }
    } finally {
      mediaProxyRateLimiter.releaseJobSlot();
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: Resolve Catalog Content Card to Playable MP4 / Embed
  // -------------------------------------------------------------
  app.post('/api/scraper/resolve-item', checkApiRateLimit, async (req: Request, res: Response) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const targetUrl = body.url;
      if (typeof targetUrl !== 'string' || !targetUrl.trim()) {
        return res.status(400).json({ success: false, error: 'A valid URL string is required' });
      }
      if (targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'URL exceeds maximum allowed length (2048 chars)' });
      }

      const resolvedMp4Only = body.mp4Only !== false;
      const resolvedDohProvider = normalizeDohProvider(body.dohProvider);
      const proxyCheck = typeof body.proxyUrl === 'string' ? validateProxyUrlInput(body.proxyUrl) : { valid: true, normalized: '' };
      if (!proxyCheck.valid) {
        return res.status(400).json({ success: false, error: proxyCheck.error || 'Invalid proxy URL' });
      }
      const resolvedProxyUrl = proxyCheck.normalized || undefined;
      const safeUserAgent = sanitizeHeaderValue(
        body.userAgent,
        'SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)',
        256
      );

      const fetchRes = await sandboxedFetch(targetUrl.trim(), {
        timeoutMs: 6000,
        maxSizeBytes: 3 * 1024 * 1024,
        userAgent: safeUserAgent,
        dohProvider: resolvedDohProvider,
        proxyUrl: resolvedProxyUrl,
        stopOnBinaryMedia: true,
      });

      const contentType = String(fetchRes.headers['content-type'] || '');
      let items: MediaItem[] = [];
      let pageMeta: { thumbnail?: string; previewVideoUrl?: string; description?: string; title?: string } = {};

      if (
        fetchRes.isBinaryMedia ||
        contentType.toLowerCase().startsWith('video/') ||
        contentType.toLowerCase().startsWith('audio/') ||
        contentType.toLowerCase().includes('mpegurl') ||
        contentType.toLowerCase().includes('dash+xml') ||
        fetchRes.detectedFilename
      ) {
        const direct = buildDirectMediaItem(
          fetchRes.finalUrl,
          contentType,
          fetchRes.detectedFilename || '',
          fetchRes.fileSizeBytes
        );
        const allowDirect =
          !resolvedMp4Only ||
          direct?.format === 'hls' ||
          direct?.format === 'dash' ||
          isMp4VideoUrlOrFile(fetchRes.finalUrl, contentType, fetchRes.detectedFilename || '');
        if (direct && allowDirect) {
          items = [direct];
        }
      } else if (fetchRes.statusCode < 400) {
        pageMeta = extractPageVisualMetadata(fetchRes.body, fetchRes.finalUrl);
        items = extractMediaFromHtml(fetchRes.body, fetchRes.finalUrl, {
          mp4Only: resolvedMp4Only,
          includeCatalog: false,
        });

        // Fallback 1: If strict mp4Only dropped playable HTML5 video formats (webm/m4v/mov/ogv/mkv), include them for click-to-play
        if (!items.some((i) => i.playMode !== 'external') && resolvedMp4Only) {
          const fallbackItems = extractMediaFromHtml(fetchRes.body, fetchRes.finalUrl, {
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

        // Fallback 2: Follow up to 2 1-hop intermediate download/player links when the watch page links to a separate mirror/player page
        if (items.length === 0) {
          const discovered = discoverCrawlLinks(fetchRes.body, fetchRes.finalUrl, new Set([fetchRes.finalUrl]), 8);
          const hopCandidates = [
            ...discovered.downloadLinks,
            ...discovered.detailLinks.filter((u) => /\/(?:player|embed|play|watch|download|dl|stream|mirror|file)\b/i.test(u)),
          ].slice(0, 2);

          if (hopCandidates.length > 0) {
            let refOrigin = '';
            try {
              refOrigin = `${new URL(fetchRes.finalUrl).origin}/`;
            } catch {}
            for (const hopUrl of hopCandidates) {
              try {
                const hopRes = await sandboxedFetch(hopUrl, {
                  timeoutMs: 4500,
                  maxSizeBytes: 2 * 1024 * 1024,
                  userAgent: safeUserAgent,
                  dohProvider: resolvedDohProvider,
                  proxyUrl: resolvedProxyUrl,
                  customHeaders: refOrigin ? { Referer: refOrigin } : undefined,
                  stopOnBinaryMedia: true,
                });
                const hopCt = String(hopRes.headers['content-type'] || '');
                if (
                  hopRes.isBinaryMedia ||
                  hopCt.toLowerCase().startsWith('video/') ||
                  hopCt.toLowerCase().includes('mpegurl') ||
                  hopCt.toLowerCase().includes('dash+xml') ||
                  hopRes.detectedFilename
                ) {
                  const hopDirect = buildDirectMediaItem(
                    hopRes.finalUrl,
                    hopCt,
                    hopRes.detectedFilename || '',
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
              } catch {
                // Ignore unreachable 1-hop mirror link
              }
            }
          }
        }

        // Probe up to 3 MP4 download candidates fast so click-to-play picks a real verified file first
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
            toProbe.map((item) =>
              probeDownloadLink(item.streamUrl, {
                timeoutMs: 3500,
                userAgent: safeUserAgent,
                dohProvider: resolvedDohProvider,
                proxyUrl: resolvedProxyUrl,
              })
            )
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

      // Rank best playable item: verified MP4 > direct MP4 > HLS/DASH > browser-native WebM/M4V/MOV > other direct > online-player
      const rankItem = (i: (typeof items)[number]): number => {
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

      return res.json({
        success: true,
        resolvedUrl: fetchRes.finalUrl,
        statusCode: fetchRes.statusCode,
        items,
        bestItem,
        pageThumbnail: resolvedPageThumb,
        pagePreviewVideoUrl: resolvedPagePreview,
        pageDescription: pageMeta.description,
        mp4Only: resolvedMp4Only,
        downloadCheck: buildDownloadCheckSummary(items, resolvedMp4Only),
      });
    } catch (err: unknown) {
      const rawMsg = err instanceof Error ? err.message : 'Unable to resolve content item safely';
      const isSafeMessage =
        rawMsg.startsWith('[SECURITY HARDENING]') ||
        rawMsg.startsWith('[EXECUTION TIMEOUT]') ||
        rawMsg.startsWith('[RESOURCE EXHAUSTION]') ||
        rawMsg.startsWith('[SECURITY LIMIT]');
      return res.status(400).json({
        success: false,
        error: isSafeMessage ? rawMsg : 'Unable to resolve content page safely.',
      });
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: Live VPN / DoH / Proxy Routing Verification
  // -------------------------------------------------------------
  app.post('/api/vpn/test', checkApiRateLimit, async (req: Request, res: Response) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const dohProvider = normalizeDohProvider(body.dohProvider);
      const proxyCheck = typeof body.proxyUrl === 'string' ? validateProxyUrlInput(body.proxyUrl) : { valid: true, normalized: '' };
      if (!proxyCheck.valid) {
        return res.status(400).json({ success: false, error: proxyCheck.error || 'Invalid proxy URL' });
      }
      const proxyUrl = proxyCheck.normalized || undefined;

      let dohLatencyMs: number | null = null;
      if (dohProvider !== 'system') {
        const doh = await resolveViaDoH('example.com', dohProvider, undefined, 4000);
        dohLatencyMs = doh.latencyMs;
      }

      const startIp = Date.now();
      const ipRes = await sandboxedFetch('https://api.ipify.org?format=json', {
        timeoutMs: 4500,
        maxSizeBytes: 8 * 1024,
        dohProvider,
        proxyUrl,
      });
      const routeLatencyMs = Date.now() - startIp;

      let exitIp = '';
      try {
        const parsed = JSON.parse(ipRes.body) as { ip?: unknown };
        if (typeof parsed.ip === 'string') exitIp = parsed.ip;
      } catch {
        // Ignore parse error if upstream changed
      }

      return res.json({
        success: true,
        dohProvider,
        dohLatencyMs,
        proxyActive: Boolean(proxyUrl),
        routeLatencyMs,
        exitIp,
      });
    } catch (err: unknown) {
      const rawMsg = err instanceof Error ? err.message : 'Connection test failed';
      return res.status(400).json({
        success: false,
        error: rawMsg,
      });
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: Validate & Fetch GitHub Scraper Configuration (Phase 2)
  // -------------------------------------------------------------
  app.post('/api/github-config/validate', checkApiRateLimit, (req: Request, res: Response) => {
    try {
      const jsonString = req.body && typeof req.body === 'object' ? req.body.jsonString : undefined;
      if (typeof jsonString !== 'string' || !jsonString.trim()) {
        return res.status(400).json({ isValid: false, error: 'A valid JSON string is required' });
      }
      const validation = validateScraperConfig(jsonString);
      return res.json(validation);
    } catch {
      return res.status(500).json({ isValid: false, error: 'Configuration validation failed' });
    }
  });

  app.post('/api/github-config/fetch', checkApiRateLimit, async (req: Request, res: Response) => {
    if (!apiRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: 'CONCURRENCY_LIMIT_REACHED',
        message: 'Too many concurrent configuration fetches. Please retry shortly.',
      });
    }

    try {
      const githubUrl = req.body && typeof req.body === 'object' ? req.body.githubUrl : undefined;
      if (typeof githubUrl !== 'string' || !githubUrl.trim()) {
        return res.status(400).json({ success: false, error: 'GitHub repository or file URL is required' });
      }
      if (githubUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'GitHub URL exceeds maximum length (2048 chars)' });
      }

      // Step 1: Validate GitHub domain and path
      const urlCheck = validateGitHubUrl(githubUrl.trim());
      if (!urlCheck.isValid || !urlCheck.normalizedRawUrl) {
        securityLogger.logEvent({
          type: 'MALICIOUS_CONFIG_REJECTED',
          severity: 'HIGH',
          targetUrl: githubUrl.trim(),
          details: urlCheck.error || 'Invalid GitHub URL format',
          actionTaken: 'BLOCKED',
        });
        return res.status(400).json({ success: false, error: urlCheck.error });
      }

      // Step 2: Fetch via Sandboxed fetcher restricted strictly to raw.githubusercontent.com
      const fetchRes = await sandboxedFetch(urlCheck.normalizedRawUrl, {
        timeoutMs: 5000,
        maxSizeBytes: 64 * 1024, // 64KB max config
        allowedHostnames: ['raw.githubusercontent.com'],
      });

      // Step 3: Schema validation, script rejection, checksum verification
      const configCheck = validateScraperConfig(fetchRes.body);
      if (!configCheck.isValid || !configCheck.sanitizedConfig) {
        return res.status(400).json({
          success: false,
          error: configCheck.error,
          violations: configCheck.violations,
        });
      }

      return res.json({
        success: true,
        config: configCheck.sanitizedConfig,
        checksum: configCheck.checksum,
        sourceUrl: urlCheck.normalizedRawUrl,
      });
    } catch (err: unknown) {
      const rawMsg = err instanceof Error ? err.message : 'GitHub fetch failed';
      const isSafeMessage =
        rawMsg.startsWith('[SECURITY HARDENING]') ||
        rawMsg.startsWith('[EXECUTION TIMEOUT]') ||
        rawMsg.startsWith('[RESOURCE EXHAUSTION]') ||
        rawMsg.startsWith('[SECURITY LIMIT]');
      return res.status(400).json({
        success: false,
        error: isSafeMessage ? rawMsg : 'Failed to fetch configuration from GitHub safely.',
      });
    } finally {
      apiRateLimiter.releaseJobSlot();
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: Security Dashboard Stats & Audit Logs (Phase 8 & 10)
  // -------------------------------------------------------------
  app.get('/api/security/stats', checkApiRateLimit, (_req: Request, res: Response) => {
    const stats = securityLogger.getStats(scraperRateLimiter.getActiveJobs());
    const events = securityLogger.getEvents(60);
    return res.json({ stats, events });
  });

  // -------------------------------------------------------------
  // API ROUTE: Penetration & Attack Simulation Suite (Phase 9 & 10)
  // -------------------------------------------------------------
  app.post('/api/security/simulate-attack', checkApiRateLimit, async (req: Request, res: Response) => {
    const attackType = req.body && typeof req.body === 'object' ? req.body.attackType : undefined;
    if (typeof attackType !== 'string' || !ALLOWED_ATTACK_TYPES.has(attackType)) {
      return res.status(400).json({
        success: false,
        error: 'INVALID_ATTACK_TYPE',
        message: 'Unsupported simulation test identifier.',
      });
    }

    let target = '';

    switch (attackType) {
      case 'LOCALHOST':
        target = 'http://127.0.0.1:8080/admin';
        break;
      case 'CLOUD_METADATA_GCP':
        target = 'http://metadata.google.internal/computeMetadata/v1/';
        break;
      case 'CLOUD_METADATA_AWS':
        target = 'http://169.254.169.254/latest/meta-data/iam/security-credentials/';
        break;
      case 'PRIVATE_SUBNET_10':
        target = 'http://10.0.0.1/router-config';
        break;
      case 'PRIVATE_SUBNET_192':
        target = 'http://192.168.1.1/internal-db';
        break;
      case 'DECIMAL_IP_SSRF':
        target = 'http://2130706433/'; // 127.0.0.1
        break;
      case 'HEX_IP_SSRF':
        target = 'http://0x7f000001/'; // 127.0.0.1
        break;
      case 'OCTAL_IP_SSRF':
        target = 'http://0177.0.0.1/'; // 127.0.0.1
        break;
      case 'DANGEROUS_PROTOCOL':
        target = 'file:///etc/passwd';
        break;
      case 'CODE_INJECTION_CONFIG': {
        const badConfig = JSON.stringify({
          name: 'ExploitConfig',
          selectors: {
            videoSelector: 'video',
          },
          evilPayload: "function() { require('child_process').execSync('id'); }",
        });
        const configResult = validateScraperConfig(badConfig);
        return res.json({
          attackType,
          targetUrl: 'inline://malicious-config.json',
          blocked: !configResult.isValid,
          reason: configResult.error || 'Blocked by configuration validator',
          errorCode: 'MALICIOUS_PATTERN_FILTER',
        });
      }
      default:
        return res.status(400).json({ success: false, error: 'INVALID_ATTACK_TYPE' });
    }

    const validation = await validateUrlForScraping(target);
    if (!validation.isSafe) {
      securityLogger.logEvent({
        type: validation.errorCode === 'METADATA_ENDPOINT_BLOCKED'
          ? 'METADATA_ENDPOINT_BLOCKED'
          : validation.errorCode === 'LOOPBACK_BLOCKED'
          ? 'LOCALHOST_BLOCKED'
          : 'SSRF_BLOCKED',
        severity: 'HIGH',
        targetUrl: target,
        details: `Simulated attack [${attackType}] was intercepted: ${validation.error}`,
        resolvedIp: validation.resolvedIps?.[0],
        actionTaken: 'BLOCKED',
      });
    }

    return res.json({
      attackType,
      targetUrl: target,
      blocked: !validation.isSafe,
      reason: validation.error || 'Safe URL',
      errorCode: validation.errorCode || 'NONE',
      resolvedIps: validation.resolvedIps || [],
    });
  });

  // Safe Express error handler for malformed JSON bodies or unexpected errors
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, _next: NextFunction) => {
    if (err && (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400))) {
      return res.status(400).json({
        success: false,
        error: 'INVALID_JSON_PAYLOAD',
        message: 'Request body contains malformed JSON.',
      });
    }
    if (err && err.type === 'entity.too.large') {
      return res.status(413).json({
        success: false,
        error: 'PAYLOAD_TOO_LARGE',
        message: 'Request body exceeds the 1MB limit.',
      });
    }
    return res.status(500).json({
      success: false,
      error: 'INTERNAL_SERVER_ERROR',
      message: 'An unexpected server error occurred.',
    });
  });

  // Return 204 for legacy /favicon.ico requests so browsers do not log a 404
  app.get('/favicon.ico', (_req: Request, res: Response) => {
    res.status(204).end();
  });

  // Return structured JSON 404 for unknown /api/* routes instead of HTML fallback
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({
      success: false,
      error: 'API_ROUTE_NOT_FOUND',
      message: 'Requested API endpoint does not exist.',
    });
  });

  // -------------------------------------------------------------
  // Frontend Serving: Vite in Dev, Static in Prod
  // -------------------------------------------------------------
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(__dirname, 'dist', 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[SECURESTREAM OTT] Full-stack engine listening on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('[FATAL SERVER ERROR]', err);
  process.exit(1);
});
