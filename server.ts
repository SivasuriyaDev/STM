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
  deriveSafeOriginHeader,
} from './src/security/sandboxedFetcher.ts';
import {
  formatFileSize,
  isMp4VideoUrlOrFile,
} from './src/security/htmlSanitizer.ts';
import { resolvePlayableLinkWithHops } from './src/security/linkPicker.ts';
import { validateGitHubUrl, validateScraperConfig } from './src/security/githubConfigValidator.ts';
import {
  parseGitHubTargetUrl,
  isValidRepoPlaylistPath,
  selectCandidateRepoFiles,
  deriveScraperConfigFromRepoFiles,
  type RepoFileInput,
  type RepoMetadataInput,
} from './src/security/githubRepoIntegrator.ts';
import { crawlMediaBatch, buildDownloadCheckSummary } from './src/security/multiPageCrawler.ts';
import { scraperRateLimiter, apiRateLimiter, mediaProxyRateLimiter, mediaTranscodeRateLimiter } from './src/security/rateLimiter.ts';
import { securityLogger } from './src/security/securityLogger.ts';
import { normalizeDohProvider, validateProxyUrlInput, resolveViaDoH } from './src/security/dohResolver.ts';
import { sandboxedProbeMediaStream, sandboxedTranscodeMediaStream } from './src/security/mediaTranscoder.ts';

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
        ? queueUrls.filter((u: unknown): u is string => typeof u === 'string' && u.length <= 2048).slice(0, 400)
        : undefined;
      const safeVisited = Array.isArray(visitedUrls)
        ? visitedUrls.filter((u: unknown): u is string => typeof u === 'string' && u.length <= 2048).slice(0, 1500)
        : undefined;
      const safeSeenStreams = Array.isArray(seenStreamUrls)
        ? seenStreamUrls.filter((u: unknown): u is string => typeof u === 'string' && u.length <= 2048).slice(0, 2500)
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
  // API ROUTE: SSRF-Hardened Media Format Probe (Magic-Byte Sniff)
  // -------------------------------------------------------------
  app.get('/api/media-probe', checkApiRateLimit, async (req: Request, res: Response) => {
    try {
      const targetUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
      const refererUrl = typeof req.query.ref === 'string' ? req.query.ref.trim() : '';
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ ok: false, error: 'Valid media URL is required' });
      }
      const probe = await sandboxedProbeMediaStream(targetUrl, {
        refererUrl: refererUrl || undefined,
      });
      return res.status(200).json(probe);
    } catch {
      return res.status(502).json({ ok: false, error: 'Unable to probe media stream' });
    }
  });

  // -------------------------------------------------------------
  // API ROUTE: SSRF-Hardened Live Compatibility Transcoder (FFmpeg)
  // Streams MKV/AVI/WMV/FLV/TS/HEVC/AC3/DTS as browser-safe fMP4 (H.264/AAC)
  // -------------------------------------------------------------
  app.get('/api/media-transcode', async (req: Request, res: Response) => {
    const rateCheck = mediaTranscodeRateLimiter.allowRequest(getClientIp(req));
    if (!rateCheck.allowed) {
      res.setHeader('Retry-After', String(rateCheck.retryAfterSec ?? 5));
      return res.status(429).json({
        success: false,
        error: 'RATE_LIMIT_EXCEEDED',
      });
    }

    if (!mediaTranscodeRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: 'CONCURRENCY_LIMIT_REACHED',
        message: 'Compatibility transcoder is busy. Please try again in a moment.',
      });
    }

    try {
      const targetUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
      const refererUrl = typeof req.query.ref === 'string' ? req.query.ref.trim() : '';
      const rawStart = typeof req.query.start === 'string' ? parseFloat(req.query.start) : 0;
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'Valid media URL is required' });
      }
      await sandboxedTranscodeMediaStream(targetUrl, req, res, {
        refererUrl: refererUrl || undefined,
        startSeconds: Number.isFinite(rawStart) && rawStart > 0 ? rawStart : 0,
      });
    } catch {
      if (!res.headersSent) {
        res.status(502).end();
      }
    } finally {
      mediaTranscodeRateLimiter.releaseJobSlot();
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
        maxRedirects: 6,
        userAgent: safeUserAgent,
        dohProvider: resolvedDohProvider,
        proxyUrl: resolvedProxyUrl,
        stopOnBinaryMedia: true,
      });

      const resolved = await resolvePlayableLinkWithHops({
        initialPage: fetchRes,
        mp4Only: resolvedMp4Only,
        maxHops: 4,
        maxFetches: 7,
        totalBudgetMs: 11500,
        fetchPage: (hopUrl, refererUrl) => {
          const refOrigin = deriveSafeOriginHeader(refererUrl);
          return sandboxedFetch(hopUrl, {
            timeoutMs: 4200,
            maxSizeBytes: 2 * 1024 * 1024,
            maxRedirects: 6,
            userAgent: safeUserAgent,
            dohProvider: resolvedDohProvider,
            proxyUrl: resolvedProxyUrl,
            customHeaders: refOrigin ? { Referer: refOrigin } : undefined,
            stopOnBinaryMedia: true,
          });
        },
        probeHead: (probeUrl, refererUrl) =>
          probeDownloadLink(probeUrl, {
            timeoutMs: 3200,
            userAgent: safeUserAgent,
            dohProvider: resolvedDohProvider,
            proxyUrl: resolvedProxyUrl,
            refererUrl,
          }),
      });

      return res.json({
        success: true,
        resolvedUrl: fetchRes.finalUrl,
        statusCode: fetchRes.statusCode,
        items: resolved.items,
        bestItem: resolved.bestItem,
        pageThumbnail: resolved.pageThumbnail,
        pagePreviewVideoUrl: resolved.pagePreviewVideoUrl,
        pageDescription: resolved.pageDescription,
        hopsCount: resolved.hopsVisited.length,
        mp4Only: resolvedMp4Only,
        downloadCheck: buildDownloadCheckSummary(resolved.items, resolvedMp4Only),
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
  // API ROUTE: Automated GitHub Repository / Playlist / Config Analyzer
  // Accepts repo root, /tree/, /blob/, /raw/, or raw.githubusercontent.com links.
  // Never executes untrusted code from repositories.
  // -------------------------------------------------------------
  app.post('/api/github-repo/analyze', checkApiRateLimit, async (req: Request, res: Response) => {
    if (!apiRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: 'Too many concurrent GitHub analyses. Please retry shortly.',
      });
    }

    try {
      const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
      const githubUrl = typeof body.githubUrl === 'string' ? body.githubUrl : undefined;
      const rawPreferredPath = typeof body.preferredPlaylistPath === 'string' ? body.preferredPlaylistPath.trim() : '';
      const preferredPlaylistPath =
        rawPreferredPath && isValidRepoPlaylistPath(rawPreferredPath) ? rawPreferredPath : undefined;

      if (rawPreferredPath && !preferredPlaylistPath) {
        return res.status(400).json({ success: false, error: 'Invalid playlist path selected.' });
      }
      if (!githubUrl || !githubUrl.trim()) {
        return res.status(400).json({ success: false, error: 'GitHub link is required.' });
      }
      if (githubUrl.length > 2048) {
        return res.status(400).json({ success: false, error: 'GitHub URL exceeds maximum length.' });
      }

      const target = parseGitHubTargetUrl(githubUrl.trim());
      if (!target.isValid || !target.kind || !target.owner || !target.repo || !target.canonicalUrl) {
        securityLogger.logEvent({
          type: 'MALICIOUS_CONFIG_REJECTED',
          severity: 'HIGH',
          targetUrl: githubUrl.trim(),
          details: target.error || 'Invalid GitHub target URL',
          actionTaken: 'BLOCKED',
        });
        return res.status(400).json({ success: false, error: target.error || 'Invalid GitHub URL.' });
      }

      const ghApiHeaders = {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
      };

      const fetchRepoMeta = async (): Promise<RepoMetadataInput | undefined> => {
        try {
          const metaUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner!)}/${encodeURIComponent(target.repo!)}`;
          const metaRes = await sandboxedFetch(metaUrl, {
            timeoutMs: 6000,
            maxSizeBytes: 128 * 1024,
            allowedHostnames: ['api.github.com'],
            customHeaders: ghApiHeaders,
          });
          if (metaRes.statusCode === 404) {
            throw new Error('NOT_FOUND:Repository not found or is private.');
          }
          if (metaRes.statusCode === 403 || metaRes.statusCode === 429) {
            throw new Error('RATE_LIMIT:GitHub API rate limit reached. Try pasting a direct raw/blob file link instead.');
          }
          if (metaRes.statusCode < 200 || metaRes.statusCode >= 300) {
            return undefined;
          }
          const json = JSON.parse(metaRes.body) as Record<string, unknown>;
          return {
            fullName: typeof json.full_name === 'string' ? json.full_name : `${target.owner}/${target.repo}`,
            description: typeof json.description === 'string' ? json.description : '',
            defaultBranch: typeof json.default_branch === 'string' ? json.default_branch : 'main',
            stars: typeof json.stargazers_count === 'number' ? json.stargazers_count : 0,
            language: typeof json.language === 'string' ? json.language : '',
            topics: Array.isArray(json.topics) ? json.topics.filter((t): t is string => typeof t === 'string').slice(0, 12) : [],
            homepage: typeof json.homepage === 'string' && json.homepage.trim() ? json.homepage.trim() : undefined,
          };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : '';
          if (msg.startsWith('NOT_FOUND:') || msg.startsWith('RATE_LIMIT:')) {
            throw err;
          }
          return undefined;
        }
      };

      const fetchRawFileSafe = async (branch: string, filePath: string): Promise<RepoFileInput | null> => {
        const isPlaylist = /\.m3u8?$/i.test(filePath);
        const isJson = /\.json$/i.test(filePath);
        const encodedPath = filePath.split('/').map((s) => encodeURIComponent(s)).join('/');
        const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(target.owner!)}/${encodeURIComponent(target.repo!)}/${encodeURIComponent(branch)}/${encodedPath}`;
        try {
          const fileRes = await sandboxedFetch(rawUrl, {
            timeoutMs: 6500,
            maxSizeBytes: isPlaylist ? 1024 * 1024 : isJson ? 512 * 1024 : 64 * 1024,
            allowedHostnames: ['raw.githubusercontent.com'],
          });
          if (fileRes.statusCode < 200 || fileRes.statusCode >= 300 || !fileRes.body) return null;
          return { path: filePath, content: fileRes.body };
        } catch {
          return null;
        }
      };

      const files: RepoFileInput[] = [];
      let allTreePaths: string[] = [];
      let repoMeta: RepoMetadataInput | undefined;
      let resolvedSelectedPath: string | undefined = preferredPlaylistPath;

      if (target.kind === 'github-pages' && target.normalizedRawUrl && target.allowedHost && target.path) {
        const isPlaylist = /\.m3u8?$/i.test(target.path);
        const fileRes = await sandboxedFetch(target.normalizedRawUrl, {
          timeoutMs: 7000,
          maxSizeBytes: isPlaylist ? 1024 * 1024 : 512 * 1024,
          allowedHostnames: [target.allowedHost],
        });
        if (fileRes.statusCode === 404) {
          return res.status(404).json({ success: false, error: 'Streaming playlist not found at this GitHub Pages URL.' });
        }
        if (fileRes.statusCode < 200 || fileRes.statusCode >= 300) {
          return res.status(400).json({ success: false, error: `GitHub Pages returned HTTP ${fileRes.statusCode}.` });
        }
        files.push({ path: target.path, content: fileRes.body });
        allTreePaths = [target.path];
        resolvedSelectedPath = target.path;
      } else if (target.kind === 'file' && target.normalizedRawUrl && target.path) {
        const isPlaylist = /\.m3u8?$/i.test(target.path);
        const isJson = /\.json$/i.test(target.path);
        const fileRes = await sandboxedFetch(target.normalizedRawUrl, {
          timeoutMs: 7000,
          maxSizeBytes: isPlaylist ? 1024 * 1024 : isJson ? 512 * 1024 : 64 * 1024,
          allowedHostnames: ['raw.githubusercontent.com'],
        });
        if (fileRes.statusCode === 404) {
          return res.status(404).json({ success: false, error: 'GitHub file not found or repository is private.' });
        }
        if (fileRes.statusCode < 200 || fileRes.statusCode >= 300) {
          return res.status(400).json({ success: false, error: `GitHub returned HTTP ${fileRes.statusCode} for this file.` });
        }
        files.push({ path: target.path, content: fileRes.body });
        allTreePaths = [target.path];
        resolvedSelectedPath = target.path;

        // Best-effort repo metadata lookup (never blocks direct file integration)
        try {
          repoMeta = await fetchRepoMeta();
        } catch {
          repoMeta = undefined;
        }
      } else {
        repoMeta = await fetchRepoMeta();
        if (!repoMeta) {
          return res.status(400).json({
            success: false,
            error: 'Could not read repository metadata from GitHub. Verify the link is public and try again.',
          });
        }

        const branch = target.branch || repoMeta.defaultBranch || 'main';
        const treeUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`;
        const treeRes = await sandboxedFetch(treeUrl, {
          timeoutMs: 6500,
          maxSizeBytes: 512 * 1024,
          allowedHostnames: ['api.github.com'],
          customHeaders: ghApiHeaders,
        });

        if (treeRes.statusCode === 404) {
          return res.status(404).json({ success: false, error: `Branch '${branch}' was not found in ${target.owner}/${target.repo}.` });
        }
        if (treeRes.statusCode === 403 || treeRes.statusCode === 429) {
          return res.status(429).json({
            success: false,
            error: 'GitHub API rate limit reached. Try pasting a direct raw/blob file link instead.',
          });
        }
        if (treeRes.statusCode >= 200 && treeRes.statusCode < 300) {
          try {
            const treeJson = JSON.parse(treeRes.body) as { tree?: Array<{ path?: string; type?: string }> };
            if (Array.isArray(treeJson.tree)) {
              allTreePaths = treeJson.tree
                .filter((n) => n && n.type === 'blob' && typeof n.path === 'string')
                .map((n) => n.path as string);
            }
          } catch {
            allTreePaths = [];
          }
        }

        if (preferredPlaylistPath) {
          const picked = await fetchRawFileSafe(branch, preferredPlaylistPath);
          if (!picked) {
            return res.status(404).json({
              success: false,
              error: `Could not load '${preferredPlaylistPath}' from ${target.owner}/${target.repo}.`,
            });
          }
          files.push(picked);
        } else {
          const candidates = selectCandidateRepoFiles(allTreePaths, target.path || '', 8);
          for (let i = 0; i < candidates.length; i += 4) {
            const batch = candidates.slice(i, i + 4);
            const fetched = await Promise.all(batch.map((p) => fetchRawFileSafe(branch, p)));
            for (const item of fetched) {
              if (item) files.push(item);
            }
          }
          const firstPlaylist = candidates.find((p) => /\.m3u8?$/i.test(p));
          if (firstPlaylist) resolvedSelectedPath = firstPlaylist;
        }
      }

      const analysis = deriveScraperConfigFromRepoFiles({
        target: {
          kind: target.kind,
          owner: target.owner,
          repo: target.repo,
          branch: target.branch || repoMeta?.defaultBranch,
          path: target.path,
          canonicalUrl: target.canonicalUrl,
        },
        repoMeta,
        files,
        allTreePaths,
        selectedPlaylistPath: resolvedSelectedPath,
      });

      return res.json(analysis);
    } catch (err: unknown) {
      const rawMsg = err instanceof Error ? err.message : 'GitHub analysis failed';
      if (rawMsg.startsWith('NOT_FOUND:')) {
        return res.status(404).json({ success: false, error: rawMsg.replace('NOT_FOUND:', '') });
      }
      if (rawMsg.startsWith('RATE_LIMIT:')) {
        return res.status(429).json({ success: false, error: rawMsg.replace('RATE_LIMIT:', '') });
      }
      const isSafeMessage =
        rawMsg.startsWith('[SECURITY HARDENING]') ||
        rawMsg.startsWith('[EXECUTION TIMEOUT]') ||
        rawMsg.startsWith('[RESOURCE EXHAUSTION]') ||
        rawMsg.startsWith('[SECURITY LIMIT]');
      return res.status(400).json({
        success: false,
        error: isSafeMessage ? rawMsg : 'Failed to inspect GitHub link safely.',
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
