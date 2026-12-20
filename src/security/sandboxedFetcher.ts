import http from 'http';
import https from 'https';
import dns from 'dns';
import net from 'net';
import tls from 'tls';
import type { Request as ExpressRequest, Response as ExpressResponse } from 'express';
import { validateUrlForScraping } from './ssrfValidator.ts';
import { validateProxyUrlInput } from './dohResolver.ts';
import { securityLogger } from './securityLogger.ts';
import {
  isAllowedMediaProxyContentType,
  rewriteHlsManifestForProxy,
  sniffMediaStreamFormat,
} from '../utils/playbackRecovery.ts';
import type { DohProvider } from '../types/index.ts';

export interface SandboxedFetchOptions {
  timeoutMs?: number;
  maxSizeBytes?: number;
  maxRedirects?: number;
  customHeaders?: Record<string, string>;
  userAgent?: string;
  allowedHostnames?: string[];
  stopOnBinaryMedia?: boolean;
  dohProvider?: DohProvider;
  proxyUrl?: string;
}

export interface SandboxedFetchResponse {
  statusCode: number;
  statusText: string;
  headers: Record<string, string | string[] | undefined>;
  body: string;
  finalUrl: string;
  contentLength: number;
  timeTakenMs: number;
  isBinaryMedia?: boolean;
  detectedFilename?: string;
  fileSizeBytes?: number;
}

const DEFAULT_TIMEOUT_MS = 6000;
const DEFAULT_MAX_SIZE = 5 * 1024 * 1024; // 5 MB
const DEFAULT_MAX_REDIRECTS = 6;
const DEFAULT_USER_AGENT = 'SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)';

/**
 * Strips CR/LF and control characters to prevent HTTP header injection.
 */
export function sanitizeHeaderValue(value: unknown, fallback = '', maxLen = 256): string {
  if (typeof value !== 'string') return fallback;
  const cleaned = value.replace(/[\r\n\x00-\x1f\x7f]/g, '').trim().slice(0, maxLen);
  return cleaned || fallback;
}

const BINARY_MEDIA_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)$/i;

/**
 * Safely parses RFC 5987 / RFC 6266 Content-Disposition filename parameters.
 */
export function parseContentDispositionFilename(headerValue?: string | string[]): string {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw || typeof raw !== 'string') return '';

  // Prefer RFC 5987 filename*=UTF-8''...
  const extMatch = /filename\*\s*=\s*[^']*'[^']*'([^;\r\n]+)/i.exec(raw);
  if (extMatch && extMatch[1]) {
    try {
      const decoded = decodeURIComponent(extMatch[1].trim().replace(/^["']|["']$/g, ''));
      const base = decoded.split(/[\\/]/).pop() || '';
      return base.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 180);
    } catch {
      // Fall through to standard filename=
    }
  }

  const stdMatch = /filename\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^;\s\r\n]+))/i.exec(raw);
  const candidate = (stdMatch?.[1] || stdMatch?.[2] || stdMatch?.[3] || '').trim();
  if (!candidate) return '';
  const base = candidate.split(/[\\/]/).pop() || '';
  return base.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 180);
}

/**
 * Sandboxed fetcher with strict SSRF defense, DNS-rebinding protection,
 * redirect verification, total wall-clock timeout control, and max-size boundary checks.
 */
export async function sandboxedFetch(
  targetUrl: string,
  options: SandboxedFetchOptions = {}
): Promise<SandboxedFetchResponse> {
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs)
      ? Math.max(1000, Math.min(options.timeoutMs, 15000))
      : DEFAULT_TIMEOUT_MS;
  const maxSizeBytes =
    typeof options.maxSizeBytes === 'number' && Number.isFinite(options.maxSizeBytes) && options.maxSizeBytes > 0
      ? options.maxSizeBytes
      : DEFAULT_MAX_SIZE;
  const maxRedirects =
    typeof options.maxRedirects === 'number' && Number.isFinite(options.maxRedirects)
      ? Math.max(0, Math.min(options.maxRedirects, 6))
      : DEFAULT_MAX_REDIRECTS;
  const allowedHosts = options.allowedHostnames?.map((h) => h.toLowerCase().replace(/\.+$/, ''));

  const startTime = Date.now();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, DEFAULT_USER_AGENT, 256);

  // Sanitize any custom headers
  const safeCustomHeaders: Record<string, string> = {};
  if (options.customHeaders) {
    for (const [k, v] of Object.entries(options.customHeaders)) {
      if (/^[a-zA-Z0-9-]+$/.test(k) && k.toLowerCase() !== 'host') {
        safeCustomHeaders[k] = sanitizeHeaderValue(v, '', 512);
      }
    }
  }

  // Pre-validate optional proxy URL once (SSRF check on proxy host too)
  let pinnedProxy: {
    host: string;
    port: number;
    isHttps: boolean;
    ip: string;
    family: 4 | 6;
  } | null = null;

  if (options.proxyUrl && options.proxyUrl.trim()) {
    const proxyCheck = validateProxyUrlInput(options.proxyUrl);
    if (!proxyCheck.valid || !proxyCheck.normalized) {
      throw new Error(`[SECURITY HARDENING] ${proxyCheck.error || 'Invalid proxy URL'}`);
    }
    const proxyParsed = new URL(proxyCheck.normalized);
    const proxyValidation = await validateUrlForScraping(proxyCheck.normalized, {
      dohProvider: options.dohProvider,
    });
    if (!proxyValidation.isSafe || !proxyValidation.resolvedIps?.length) {
      throw new Error(`[SECURITY HARDENING] Proxy host blocked: ${proxyValidation.error || 'unsafe proxy target'}`);
    }
    const proxyIp = proxyValidation.resolvedIps[0];
    pinnedProxy = {
      host: proxyParsed.hostname,
      port: proxyParsed.port ? parseInt(proxyParsed.port, 10) : proxyParsed.protocol === 'https:' ? 443 : 80,
      isHttps: proxyParsed.protocol === 'https:',
      ip: proxyIp,
      family: proxyIp.includes(':') ? 6 : 4,
    };
  }

  let currentUrl = targetUrl;
  let redirectsRemaining = maxRedirects;

  while (true) {
    // Phase 1: Validate URL and resolve DNS (via DoH if enabled) against SSRF/private IPs
    const validation = await validateUrlForScraping(currentUrl, {
      dohProvider: options.dohProvider,
    });
    if (!validation.isSafe || !validation.sanitizedUrl) {
      securityLogger.logEvent({
        type:
          validation.errorCode === 'METADATA_ENDPOINT_BLOCKED'
            ? 'METADATA_ENDPOINT_BLOCKED'
            : validation.errorCode === 'LOOPBACK_BLOCKED'
            ? 'LOCALHOST_BLOCKED'
            : 'SSRF_BLOCKED',
        severity: 'CRITICAL',
        targetUrl: currentUrl,
        details: validation.error || 'SSRF violation detected',
        resolvedIp: validation.resolvedIps?.[0],
        actionTaken: 'BLOCKED',
      });

      throw new Error(`[SECURITY HARDENING] Request blocked: ${validation.error}`);
    }

    const parsed = new URL(validation.sanitizedUrl);
    const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');

    // Enforce optional host allowlist on BOTH initial request and every redirect
    if (allowedHosts && allowedHosts.length > 0 && !allowedHosts.includes(normalizedHost)) {
      securityLogger.logEvent({
        type: 'SSRF_BLOCKED',
        severity: 'HIGH',
        targetUrl: validation.sanitizedUrl,
        details: `Host '${normalizedHost}' is outside the allowed host policy`,
        actionTaken: 'BLOCKED',
      });
      throw new Error(`[SECURITY HARDENING] Host '${normalizedHost}' is not permitted for this operation`);
    }

    const isHttps = parsed.protocol === 'https:';
    const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
    const chosenIp = validation.resolvedIps![0];
    const chosenFamily = chosenIp.includes(':') ? 6 : 4;

    const elapsedSoFar = Date.now() - startTime;
    const remainingBudgetMs = timeoutMs - elapsedSoFar;
    if (remainingBudgetMs <= 0) {
      throw new Error(`[EXECUTION TIMEOUT] Scraper request exceeded total budget of ${timeoutMs}ms`);
    }

    let tunnelSocket: net.Socket | tls.TLSSocket | undefined;
    if (pinnedProxy) {
      tunnelSocket = await new Promise<net.Socket | tls.TLSSocket>((resolveTunnel, rejectTunnel) => {
        const proxyClient = pinnedProxy!.isHttps ? https : http;
        const authority = `${normalizedHost}:${targetPort}`;
        const connectReq = proxyClient.request({
          hostname: pinnedProxy!.host,
          port: pinnedProxy!.port,
          method: 'CONNECT',
          path: authority,
          servername: pinnedProxy!.isHttps ? pinnedProxy!.host : undefined,
          headers: { Host: authority },
          timeout: Math.min(remainingBudgetMs, 5000),
          lookup: (_h, opts, cb) => {
            if (opts && opts.all) {
              cb(null, [{ address: pinnedProxy!.ip, family: pinnedProxy!.family }]);
            } else {
              cb(null, pinnedProxy!.ip, pinnedProxy!.family);
            }
          },
        });
        connectReq.on('connect', (connectRes, socket) => {
          if (connectRes.statusCode !== 200) {
            socket.destroy();
            rejectTunnel(new Error(`Proxy server refused tunnel (HTTP ${connectRes.statusCode})`));
            return;
          }
          if (isHttps) {
            const tlsSock = tls.connect({ socket, servername: normalizedHost });
            tlsSock.once('error', rejectTunnel);
            resolveTunnel(tlsSock);
          } else {
            resolveTunnel(socket);
          }
        });
        connectReq.on('timeout', () => {
          connectReq.destroy(new Error('[EXECUTION TIMEOUT] Proxy connection timed out'));
        });
        connectReq.on('error', rejectTunnel);
        connectReq.end();
      });
    }

    // Connect directly to the pinned safe IP (or through validated proxy tunnel) to prevent DNS Rebinding TOCTOU attacks
    const response = await new Promise<{
      statusCode: number;
      headers: http.IncomingHttpHeaders;
      body: string;
      redirectLocation?: string;
      isBinaryMedia?: boolean;
      detectedFilename?: string;
      fileSizeBytes?: number;
    }>((resolve, reject) => {
      let isSettled = false;

      const reqOptions: https.RequestOptions = {
        hostname: normalizedHost,
        port: targetPort,
        path: parsed.pathname + parsed.search,
        method: 'GET',
        // Explicitly preserve TLS SNI hostname when connecting via pinned IP
        servername: isHttps ? normalizedHost : undefined,
        headers: {
          Host: parsed.host,
          'User-Agent': safeUserAgent,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.5',
          'Accept-Language': 'en-US,en;q=0.5',
          ...safeCustomHeaders,
        },
        timeout: remainingBudgetMs,
        ...(tunnelSocket
          ? {
              agent: false,
              createConnection: () => tunnelSocket!,
            }
          : {
              // Handle both standard and Node 20+ { all: true } lookup signatures
              lookup: (
                _hostname: string,
                opts: dns.LookupOptions,
                callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
              ) => {
                if (opts && opts.all) {
                  callback(null, [{ address: chosenIp, family: chosenFamily }]);
                } else {
                  callback(null, chosenIp, chosenFamily);
                }
              },
            }),
      };

      const client = isHttps ? https : http;
      const req = client.request(reqOptions, (res) => {
        const statusCode = res.statusCode || 200;

        // Check for redirects (301, 302, 303, 307, 308)
        if ([301, 302, 303, 307, 308].includes(statusCode) && res.headers.location) {
          res.resume();
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            resolve({
              statusCode,
              headers: res.headers,
              body: '',
              redirectLocation: Array.isArray(res.headers.location)
                ? res.headers.location[0]
                : res.headers.location,
            });
          }
          return;
        }

        // Detect binary video/audio streams AND download links (including application/octet-stream with Content-Disposition filename)
        const contentType = String(res.headers['content-type'] || '').toLowerCase();
        const detectedFilename = parseContentDispositionFilename(res.headers['content-disposition']);
        const rawContentLen = parseInt(String(res.headers['content-length'] || ''), 10);
        const fileSizeBytes = Number.isFinite(rawContentLen) && rawContentLen > 0 ? rawContentLen : undefined;

        const isBinaryMedia =
          contentType.startsWith('video/') ||
          contentType.startsWith('audio/') ||
          contentType.includes('mpegurl') ||
          contentType.includes('dash+xml') ||
          (detectedFilename ? BINARY_MEDIA_EXT_RE.test(detectedFilename) : false) ||
          ((contentType.includes('octet-stream') || contentType.includes('force-download')) &&
            BINARY_MEDIA_EXT_RE.test(parsed.pathname));
        if (options.stopOnBinaryMedia && isBinaryMedia) {
          res.destroy();
          req.destroy();
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            resolve({
              statusCode,
              headers: res.headers,
              body: '',
              isBinaryMedia: true,
              detectedFilename: detectedFilename || undefined,
              fileSizeBytes,
            });
          }
          return;
        }

        let totalBytes = 0;
        const chunks: Buffer[] = [];

        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > maxSizeBytes) {
            res.destroy();
            req.destroy();
            if (!isSettled) {
              isSettled = true;
              clearTimeout(wallClockTimer);
              reject(new Error(`[RESOURCE EXHAUSTION] Scraper response exceeded size limit of ${maxSizeBytes} bytes`));
            }
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            const body = Buffer.concat(chunks).toString('utf-8');
            resolve({
              statusCode,
              headers: res.headers,
              body,
            });
          }
        });

        res.on('error', (err) => {
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            reject(err);
          }
        });
      });

      // Overall wall-clock timeout defends against slow-drip / slowloris responses
      const wallClockTimer = setTimeout(() => {
        req.destroy();
        if (!isSettled) {
          isSettled = true;
          reject(new Error(`[EXECUTION TIMEOUT] Scraper request timed out after ${timeoutMs}ms`));
        }
      }, remainingBudgetMs);

      req.on('timeout', () => {
        req.destroy();
        if (!isSettled) {
          isSettled = true;
          clearTimeout(wallClockTimer);
          reject(new Error(`[EXECUTION TIMEOUT] Scraper request timed out after ${timeoutMs}ms`));
        }
      });

      req.on('error', (err) => {
        if (!isSettled) {
          isSettled = true;
          clearTimeout(wallClockTimer);
          reject(err);
        }
      });

      req.end();
    });

    if (response.redirectLocation) {
      if (redirectsRemaining <= 0) {
        throw new Error(`[SECURITY LIMIT] Exceeded maximum allowed redirects (${maxRedirects})`);
      }

      let nextUrl: string;
      try {
        nextUrl = new URL(response.redirectLocation, validation.sanitizedUrl).toString();
      } catch {
        throw new Error('Malformed redirect Location header received');
      }

      securityLogger.logEvent({
        type: 'REDIRECT_REVALIDATED',
        severity: 'INFO',
        targetUrl: nextUrl,
        details: `Redirect ${maxRedirects - redirectsRemaining + 1}/${maxRedirects} revalidated`,
        actionTaken: 'ALLOWED',
      });

      currentUrl = nextUrl;
      redirectsRemaining--;
      continue;
    }

    const timeTakenMs = Date.now() - startTime;
    const byteLength = Buffer.byteLength(response.body, 'utf8');
    securityLogger.logEvent({
      type: 'SAFE_EXTRACTION',
      severity: 'INFO',
      targetUrl: validation.sanitizedUrl,
      details: `Successfully fetched ${byteLength} bytes in ${timeTakenMs}ms (HTTP ${response.statusCode})`,
      resolvedIp: chosenIp,
      actionTaken: 'ALLOWED',
    });

    return {
      statusCode: response.statusCode,
      statusText: http.STATUS_CODES[response.statusCode] || 'OK',
      headers: response.headers as Record<string, string | string[] | undefined>,
      body: response.body,
      finalUrl: validation.sanitizedUrl,
      contentLength: byteLength,
      timeTakenMs,
      isBinaryMedia: response.isBinaryMedia,
      detectedFilename: response.detectedFilename,
      fileSizeBytes: response.fileSizeBytes,
    };
  }
}

export interface DownloadProbeResult {
  url: string;
  finalUrl: string;
  statusCode: number;
  isDownloadableFile: boolean;
  contentType: string;
  detectedFilename?: string;
  fileSizeBytes?: number;
  acceptRanges: boolean;
  blocked?: boolean;
  error?: string;
}

/**
 * Pure classifier checking HTTP response headers to determine whether a link
 * actually serves a downloadable video/audio file rather than an HTML page.
 */
export function isProbableDownloadResponse(
  statusCode: number,
  contentType = '',
  detectedFilename = '',
  finalUrl = ''
): boolean {
  if (statusCode < 200 || statusCode >= 400) return false;
  const lowerType = contentType.toLowerCase();
  if (
    lowerType.startsWith('video/') ||
    lowerType.startsWith('audio/') ||
    lowerType.includes('mpegurl') ||
    lowerType.includes('dash+xml')
  ) {
    return true;
  }
  if (detectedFilename && BINARY_MEDIA_EXT_RE.test(detectedFilename)) {
    return true;
  }
  if (lowerType.includes('text/html') || lowerType.includes('application/xhtml')) {
    return false;
  }
  if (lowerType.includes('octet-stream') || lowerType.includes('force-download')) {
    if (finalUrl && BINARY_MEDIA_EXT_RE.test(finalUrl.split(/[?#]/)[0])) return true;
    return Boolean(detectedFilename);
  }
  return false;
}

/**
 * Safely probes a candidate download URL via sandboxedFetch (SSRF + DNS pinning + redirect checks)
 * without buffering large binary files into memory.
 */
export async function probeDownloadLink(
  targetUrl: string,
  options: { timeoutMs?: number; userAgent?: string; dohProvider?: DohProvider; proxyUrl?: string; refererUrl?: string } = {}
): Promise<DownloadProbeResult> {
  const safeReferer = deriveSafeOriginHeader(options.refererUrl);
  try {
    const res = await sandboxedFetch(targetUrl, {
      timeoutMs: Math.max(1500, Math.min(options.timeoutMs ?? 3800, 6000)),
      maxSizeBytes: 128 * 1024,
      maxRedirects: 6,
      userAgent: options.userAgent,
      dohProvider: options.dohProvider,
      proxyUrl: options.proxyUrl,
      customHeaders: safeReferer ? { Referer: safeReferer } : undefined,
      stopOnBinaryMedia: true,
    });
    const contentType = String(res.headers['content-type'] || '');
    const acceptRanges = String(res.headers['accept-ranges'] || '').toLowerCase().includes('bytes');
    const isDownloadableFile =
      Boolean(res.isBinaryMedia) ||
      isProbableDownloadResponse(res.statusCode, contentType, res.detectedFilename, res.finalUrl);

    return {
      url: targetUrl,
      finalUrl: res.finalUrl,
      statusCode: res.statusCode,
      isDownloadableFile,
      contentType,
      detectedFilename: res.detectedFilename,
      fileSizeBytes: res.fileSizeBytes,
      acceptRanges,
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Probe failed';
    // If resource exceeded 128KB on a non-HTML octet-stream, treat gracefully as unreachable/page rather than crashing
    const blocked = msg.startsWith('[SECURITY HARDENING]');
    return {
      url: targetUrl,
      finalUrl: targetUrl,
      statusCode: 0,
      isDownloadableFile: false,
      contentType: '',
      acceptRanges: false,
      blocked,
      error: blocked ? msg : 'Unable to verify link',
    };
  }
}

export interface SandboxedBinaryResponse {
  statusCode: number;
  contentType: string;
  buffer: Buffer;
  finalUrl: string;
}

const BROWSER_IMAGE_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const IMAGE_FILE_EXT_RE = /\.(?:jpe?g|png|webp|avif|gif|bmp|ico)(?:[?#]|$)/i;

/**
 * Fetches binary image assets safely through SSRF validation, DNS pinning,
 * ordered Referer fallback for hotlink-protected CDNs, and strict redirect re-validation,
 * rejecting HTML/SVG payloads and oversized responses.
 */
export async function sandboxedFetchBinary(
  targetUrl: string,
  options: { timeoutMs?: number; maxSizeBytes?: number; maxRedirects?: number; userAgent?: string; refererUrl?: string } = {}
): Promise<SandboxedBinaryResponse> {
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs)
      ? Math.max(1000, Math.min(options.timeoutMs, 10000))
      : 5500;
  const maxSizeBytes =
    typeof options.maxSizeBytes === 'number' && Number.isFinite(options.maxSizeBytes) && options.maxSizeBytes > 0
      ? options.maxSizeBytes
      : 3 * 1024 * 1024;
  const maxRedirects =
    typeof options.maxRedirects === 'number' && Number.isFinite(options.maxRedirects)
      ? Math.max(0, Math.min(options.maxRedirects, 4))
      : 3;

  const startTime = Date.now();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, BROWSER_IMAGE_USER_AGENT, 256);
  const preferredReferer = deriveSafeOriginHeader(options.refererUrl);

  const attemptBinaryFetch = async (refererMode: 'preferred' | 'self' | 'none'): Promise<SandboxedBinaryResponse> => {
    let currentUrl = targetUrl;
    let redirectsRemaining = maxRedirects;

    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        throw new Error(`[SECURITY HARDENING] Image blocked: ${validation.error || 'unsafe target'}`);
      }

      const parsed = new URL(validation.sanitizedUrl);
      const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
      const isHttps = parsed.protocol === 'https:';
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
      const chosenIp = validation.resolvedIps[0];
      const chosenFamily = chosenIp.includes(':') ? 6 : 4;
      const remainingMs = timeoutMs - (Date.now() - startTime);
      if (remainingMs <= 0) {
        throw new Error('[EXECUTION TIMEOUT] Image fetch timed out');
      }

      const headers: Record<string, string> = {
        Host: parsed.host,
        'User-Agent': safeUserAgent,
        Accept: 'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8,*/*;q=0.5',
      };
      if (refererMode === 'preferred' && preferredReferer) {
        headers.Referer = preferredReferer;
      } else if (refererMode === 'self') {
        headers.Referer = `${parsed.origin}/`;
      }

      const resData = await new Promise<{
        statusCode: number;
        contentType: string;
        buffer: Buffer;
        redirectLocation?: string;
      }>((resolve, reject) => {
        let settled = false;
        const client = isHttps ? https : http;
        const req = client.request(
          {
            hostname: normalizedHost,
            port: targetPort,
            path: parsed.pathname + parsed.search,
            method: 'GET',
            servername: isHttps ? normalizedHost : undefined,
            headers,
            timeout: remainingMs,
            lookup: (_h, opts, cb) => {
              if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
              else cb(null, chosenIp, chosenFamily);
            },
          },
          (res) => {
            const statusCode = res.statusCode || 200;
            if ([301, 302, 303, 307, 308].includes(statusCode) && res.headers.location) {
              res.resume();
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                resolve({
                  statusCode,
                  contentType: '',
                  buffer: Buffer.alloc(0),
                  redirectLocation: Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location,
                });
              }
              return;
            }

            const contentType = String(res.headers['content-type'] || '').toLowerCase();
            if (statusCode >= 400) {
              res.resume();
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                reject(new Error(`Upstream image HTTP ${statusCode}`));
              }
              return;
            }
            const cleanMime = contentType.split(';')[0].trim();
            const isBlockedPayload =
              cleanMime === 'image/svg+xml' ||
              cleanMime.startsWith('text/html') ||
              cleanMime.startsWith('application/xhtml') ||
              cleanMime.startsWith('application/json') ||
              cleanMime.startsWith('text/plain');
            const hasImageExtension = IMAGE_FILE_EXT_RE.test(parsed.pathname);
            const isAllowedMime =
              !cleanMime ||
              cleanMime.startsWith('image/') ||
              cleanMime.includes('octet-stream') ||
              (hasImageExtension && cleanMime === 'binary/octet-stream');

            if (isBlockedPayload || !isAllowedMime) {
              res.destroy();
              req.destroy();
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                reject(new Error('[SECURITY HARDENING] Upstream URL did not return an image'));
              }
              return;
            }

            let total = 0;
            const chunks: Buffer[] = [];
            res.on('data', (chunk: Buffer) => {
              total += chunk.length;
              if (total > maxSizeBytes) {
                res.destroy();
                req.destroy();
                if (!settled) {
                  settled = true;
                  clearTimeout(timer);
                  reject(new Error('[RESOURCE EXHAUSTION] Image exceeded 3MB limit'));
                }
                return;
              }
              chunks.push(chunk);
            });
            res.on('end', () => {
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                resolve({
                  statusCode,
                  contentType: cleanMime || 'image/jpeg',
                  buffer: Buffer.concat(chunks),
                });
              }
            });
            res.on('error', (err) => {
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                reject(err);
              }
            });
          }
        );

        const timer = setTimeout(() => {
          req.destroy();
          if (!settled) {
            settled = true;
            reject(new Error('[EXECUTION TIMEOUT] Image fetch timed out'));
          }
        }, remainingMs);

        req.on('error', (err) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(err);
          }
        });
        req.end();
      });

      if (resData.redirectLocation) {
        if (redirectsRemaining <= 0) {
          throw new Error('[SECURITY LIMIT] Too many image redirects');
        }
        currentUrl = new URL(resData.redirectLocation, validation.sanitizedUrl).toString();
        redirectsRemaining--;
        continue;
      }

      return {
        statusCode: resData.statusCode,
        contentType: resData.contentType,
        buffer: resData.buffer,
        finalUrl: validation.sanitizedUrl,
      };
    }
  };

  const modes: Array<'preferred' | 'self' | 'none'> = preferredReferer
    ? ['preferred', 'self', 'none']
    : ['self', 'none'];

  let lastError: unknown;
  for (let i = 0; i < modes.length; i++) {
    try {
      return await attemptBinaryFetch(modes[i]);
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : '';
      const isRetryableAuth = /HTTP (?:401|403)\b/.test(msg);
      if (!isRetryableAuth || i === modes.length - 1 || Date.now() - startTime >= timeoutMs - 400) {
        throw err;
      }
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Upstream image fetch failed');
}

function sanitizeRangeHeader(rawRange: unknown): string | undefined {
  if (typeof rawRange !== 'string') return undefined;
  const trimmed = rawRange.trim();
  if (/^bytes=\d*-\d*(?:,\s*\d*-\d*)*$/i.test(trimmed) && trimmed.length <= 64) {
    return trimmed;
  }
  return undefined;
}

export function deriveSafeOriginHeader(rawUrl?: string): string | undefined {
  if (!rawUrl || typeof rawUrl !== 'string') return undefined;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return `${parsed.origin}/`;
    }
  } catch {
    // Ignore invalid referer URL
  }
  return undefined;
}

/**
 * Streams a public video/audio/HLS asset safely through SSRF validation, DNS pinning,
 * redirect re-validation, Range forwarding, Referer recovery, and strict media MIME allowlisting.
 */
export async function sandboxedProxyMediaStream(
  targetUrl: string,
  clientReq: ExpressRequest,
  clientRes: ExpressResponse,
  options: {
    refererUrl?: string;
    userAgent?: string;
    buildProxyHref: (u: string, ref: string) => string;
  }
): Promise<void> {
  const safeRange = sanitizeRangeHeader(clientReq.headers.range);
  const safeUserAgent = sanitizeHeaderValue(
    options.userAgent,
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    256
  );

  const preferredRef = deriveSafeOriginHeader(options.refererUrl);
  // Build ordered Referer candidates for hotlink-protected CDNs
  const refererStrategies: Array<'preferred' | 'self' | 'none'> = preferredRef
    ? ['preferred', 'self', 'none']
    : ['self', 'none'];

  let lastStatus = 502;

  for (let stratIdx = 0; stratIdx < refererStrategies.length; stratIdx++) {
    const strategy = refererStrategies[stratIdx];
    let currentUrl = targetUrl;
    let redirectsRemaining = 4;
    let retryNextStrategy = false;

    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        if (!clientRes.headersSent) {
          clientRes.status(403).json({ success: false, error: '[SECURITY HARDENING] Media host blocked' });
        }
        return;
      }

      const parsed = new URL(validation.sanitizedUrl);
      const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
      const isHttps = parsed.protocol === 'https:';
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
      const chosenIp = validation.resolvedIps[0];
      const chosenFamily = chosenIp.includes(':') ? 6 : 4;

      const reqHeaders: Record<string, string> = {
        Host: parsed.host,
        'User-Agent': safeUserAgent,
        Accept: '*/*',
        'Accept-Language': 'en-US,en;q=0.9',
      };
      if (safeRange) {
        reqHeaders.Range = safeRange;
      }
      if (strategy === 'preferred' && preferredRef) {
        reqHeaders.Referer = preferredRef;
        reqHeaders.Origin = preferredRef.replace(/\/$/, '');
      } else if (strategy === 'self') {
        reqHeaders.Referer = `${parsed.origin}/`;
      }

      const outcome = await new Promise<
        | { kind: 'redirect'; location: string }
        | { kind: 'retry-strategy'; status: number }
        | { kind: 'done' }
      >((resolve, reject) => {
        let settled = false;
        const finish = (val: { kind: 'redirect'; location: string } | { kind: 'retry-strategy'; status: number } | { kind: 'done' }) => {
          if (!settled) {
            settled = true;
            clearTimeout(connectTimer);
            resolve(val);
          }
        };

        const client = isHttps ? https : http;
        const upstreamReq = client.request(
          {
            hostname: normalizedHost,
            port: targetPort,
            path: parsed.pathname + parsed.search,
            method: 'GET',
            servername: isHttps ? normalizedHost : undefined,
            headers: reqHeaders,
            lookup: (_h, opts, cb) => {
              if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
              else cb(null, chosenIp, chosenFamily);
            },
          },
          (upstreamRes) => {
            clearTimeout(connectTimer);
            const statusCode = upstreamRes.statusCode || 200;

            if ([301, 302, 303, 307, 308].includes(statusCode) && upstreamRes.headers.location) {
              const loc = Array.isArray(upstreamRes.headers.location)
                ? upstreamRes.headers.location[0]
                : upstreamRes.headers.location;
              upstreamRes.resume();
              finish({ kind: 'redirect', location: loc });
              return;
            }

            if ((statusCode === 403 || statusCode === 401) && stratIdx < refererStrategies.length - 1) {
              upstreamRes.resume();
              finish({ kind: 'retry-strategy', status: statusCode });
              return;
            }

            lastStatus = statusCode;
            if (statusCode >= 400) {
              upstreamRes.resume();
              if (!clientRes.headersSent) {
                clientRes.status(statusCode).end();
              }
              finish({ kind: 'done' });
              return;
            }

            const rawCt = String(upstreamRes.headers['content-type'] || '');
            const baseRawCt = rawCt.split(';')[0].trim().toLowerCase();
            const mimeCheck = isAllowedMediaProxyContentType(rawCt, validation.sanitizedUrl!);
            const isAmbiguousCt =
              !mimeCheck.allowed ||
              !baseRawCt ||
              baseRawCt === 'application/octet-stream' ||
              baseRawCt === 'binary/octet-stream' ||
              baseRawCt === 'text/plain';
            const needsSniff =
              isAmbiguousCt ||
              (statusCode === 200 && !safeRange && mimeCheck.normalizedType === 'video/mp4');

            const streamAsHlsPlaylist = (initialChunk?: Buffer) => {
              const chunks: Buffer[] = initialChunk && initialChunk.length > 0 ? [initialChunk] : [];
              let total = initialChunk ? initialChunk.length : 0;
              const MAX_PLAYLIST_BYTES = 1024 * 1024;
              const onData = (chunk: Buffer) => {
                total += chunk.length;
                if (total > MAX_PLAYLIST_BYTES) {
                  upstreamRes.destroy();
                  if (!clientRes.headersSent) clientRes.status(413).end();
                  finish({ kind: 'done' });
                  return;
                }
                chunks.push(chunk);
              };
              const onEnd = () => {
                if (settled) return;
                const playlistText = Buffer.concat(chunks).toString('utf-8');
                const rewritten = rewriteHlsManifestForProxy(
                  playlistText,
                  validation.sanitizedUrl!,
                  options.refererUrl || parsed.origin,
                  options.buildProxyHref
                );
                if (!clientRes.headersSent) {
                  clientRes.status(200);
                  clientRes.setHeader('Content-Type', 'application/vnd.apple.mpegurl; charset=utf-8');
                  clientRes.setHeader('X-Detected-Format', 'hls');
                  clientRes.setHeader('Cache-Control', 'no-store');
                  clientRes.setHeader('Access-Control-Allow-Origin', '*');
                  clientRes.setHeader('Access-Control-Expose-Headers', 'Content-Length, Content-Range, Accept-Ranges, X-Detected-Format');
                  clientRes.setHeader('Content-Security-Policy', "default-src 'none'");
                  clientRes.setHeader('X-Content-Type-Options', 'nosniff');
                  clientRes.send(rewritten);
                }
                finish({ kind: 'done' });
              };
              upstreamRes.on('data', onData);
              upstreamRes.on('end', onEnd);
              upstreamRes.on('error', (err) => {
                if (!settled) {
                  settled = true;
                  reject(err);
                }
              });
            };

            const streamBinaryWithHeaders = (contentType: string, detectedFormat: string, firstChunk?: Buffer) => {
              if (!clientRes.headersSent) {
                clientRes.status(statusCode);
                clientRes.setHeader('Content-Type', contentType);
                if (detectedFormat && detectedFormat !== 'unknown') {
                  clientRes.setHeader('X-Detected-Format', detectedFormat);
                }
                clientRes.setHeader('Accept-Ranges', String(upstreamRes.headers['accept-ranges'] || 'bytes'));
                if (upstreamRes.headers['content-length']) {
                  clientRes.setHeader('Content-Length', upstreamRes.headers['content-length']);
                }
                if (upstreamRes.headers['content-range']) {
                  clientRes.setHeader('Content-Range', upstreamRes.headers['content-range']);
                }
                clientRes.setHeader('Cache-Control', 'private, max-age=600');
                clientRes.setHeader('Access-Control-Allow-Origin', '*');
                clientRes.setHeader(
                  'Access-Control-Expose-Headers',
                  'Content-Length, Content-Range, Accept-Ranges, X-Detected-Format'
                );
                clientRes.setHeader('Content-Security-Policy', "default-src 'none'");
                clientRes.setHeader('X-Content-Type-Options', 'nosniff');
              }

              const onClientClose = () => {
                upstreamRes.destroy();
                upstreamReq.destroy();
                finish({ kind: 'done' });
              };
              clientReq.once('close', onClientClose);

              upstreamRes.on('end', () => {
                clientReq.off('close', onClientClose);
                finish({ kind: 'done' });
              });
              upstreamRes.on('error', () => {
                clientReq.off('close', onClientClose);
                upstreamReq.destroy();
                finish({ kind: 'done' });
              });

              if (firstChunk && firstChunk.length > 0) {
                clientRes.write(firstChunk);
              }
              upstreamRes.pipe(clientRes);
            };

            // Explicit HLS playlist by header/URL
            if (mimeCheck.allowed && mimeCheck.normalizedType === 'application/vnd.apple.mpegurl') {
              streamAsHlsPlaylist();
              return;
            }

            // Reject explicitly blocked non-media MIME types immediately unless URL might be a disguised playlist
            if (!mimeCheck.allowed && baseRawCt && (baseRawCt.includes('html') || baseRawCt.includes('svg') || baseRawCt.includes('javascript') || baseRawCt.includes('css') || baseRawCt.includes('json') || baseRawCt.includes('pdf'))) {
              upstreamRes.destroy();
              upstreamReq.destroy();
              if (!clientRes.headersSent) {
                clientRes.status(415).json({
                  success: false,
                  error: '[SECURITY HARDENING] Blocked non-media content type from proxy',
                });
              }
              finish({ kind: 'done' });
              return;
            }

            if (!needsSniff) {
              streamBinaryWithHeaders(mimeCheck.normalizedType, '');
              return;
            }

            // Sniff the first chunk of ambiguous responses (detects extensionless HLS/DASH/FLV/TS/MKV & disguised HTML)
            let sniffResolved = false;
            const onFirstChunk = (chunk: Buffer) => {
              if (sniffResolved) return;
              sniffResolved = true;
              upstreamRes.pause();
              const sniffed = sniffMediaStreamFormat(chunk);
              if (sniffed.kind === 'html') {
                upstreamRes.destroy();
                upstreamReq.destroy();
                if (!clientRes.headersSent) {
                  clientRes.status(415).json({
                    success: false,
                    error: '[SECURITY HARDENING] Upstream returned an HTML page instead of a media stream',
                  });
                }
                finish({ kind: 'done' });
                return;
              }
              if (sniffed.kind === 'hls') {
                streamAsHlsPlaylist(chunk);
                upstreamRes.resume();
                return;
              }
              if (!mimeCheck.allowed && sniffed.kind === 'unknown') {
                upstreamRes.destroy();
                upstreamReq.destroy();
                if (!clientRes.headersSent) {
                  clientRes.status(415).json({
                    success: false,
                    error: '[SECURITY HARDENING] Blocked non-media content type from proxy',
                  });
                }
                finish({ kind: 'done' });
                return;
              }
              const resolvedMime = sniffed.mimeType || mimeCheck.normalizedType || 'video/mp4';
              streamBinaryWithHeaders(resolvedMime, sniffed.kind, chunk);
              upstreamRes.resume();
            };

            upstreamRes.once('data', onFirstChunk);
            upstreamRes.once('end', () => {
              if (sniffResolved) return;
              sniffResolved = true;
              if (!clientRes.headersSent) {
                clientRes.status(mimeCheck.allowed ? statusCode : 415).end();
              }
              finish({ kind: 'done' });
            });
            upstreamRes.once('error', () => {
              if (sniffResolved) return;
              sniffResolved = true;
              upstreamReq.destroy();
              finish({ kind: 'done' });
            });
          }
        );

        const connectTimer = setTimeout(() => {
          upstreamReq.destroy(new Error('[EXECUTION TIMEOUT] Media proxy connect timed out'));
        }, 9000);

        upstreamReq.on('error', (err) => {
          clearTimeout(connectTimer);
          if (!settled) {
            settled = true;
            reject(err);
          }
        });

        upstreamReq.end();
      });

      if (outcome.kind === 'redirect') {
        if (redirectsRemaining <= 0) {
          if (!clientRes.headersSent) clientRes.status(508).end();
          return;
        }
        try {
          currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
        } catch {
          if (!clientRes.headersSent) clientRes.status(400).end();
          return;
        }
        redirectsRemaining--;
        continue;
      }

      if (outcome.kind === 'retry-strategy') {
        lastStatus = outcome.status;
        retryNextStrategy = true;
        break;
      }

      return;
    }

    if (!retryNextStrategy) return;
  }

  if (!clientRes.headersSent) {
    clientRes.status(lastStatus || 502).end();
  }
}

const FORBIDDEN_LICENSE_HDR_RE = /^(?:host|cookie|set-cookie|connection|content-length|transfer-encoding|upgrade|x-forwarded-for|x-forwarded-host|x-forwarded-proto|x-real-ip)$/i;

/**
 * SSRF-hardened DRM license proxy (Widevine / PlayReady / FairPlay / ClearKey).
 * Validates initial URL and every redirect with DNS pinning, enforces payload limits,
 * and relays license challenges cleanly without logging secrets or challenge bytes.
 */
export async function sandboxedProxyDrmLicense(
  targetUrl: string,
  method: 'GET' | 'POST',
  bodyBuffer: Buffer,
  clientReqHeaders: Record<string, string | string[] | undefined>,
  clientRes: ExpressResponse,
  options: { refererUrl?: string; userAgent?: string } = {}
): Promise<void> {
  if (bodyBuffer.length > 256 * 1024) {
    if (!clientRes.headersSent) {
      clientRes.status(413).json({ success: false, error: 'DRM license request exceeds 256KB limit' });
    }
    return;
  }

  const safeUserAgent = sanitizeHeaderValue(options.userAgent, DEFAULT_USER_AGENT, 256);
  let currentUrl = targetUrl;
  let currentMethod: 'GET' | 'POST' = method;
  let redirectsRemaining = 3;

  // Forward only safe license-specific headers from caller
  const extraHeaders: Record<string, string> = {};
  for (const [rawKey, rawVal] of Object.entries(clientReqHeaders)) {
    const key = rawKey.toLowerCase();
    if (FORBIDDEN_LICENSE_HDR_RE.test(key)) continue;
    if (
      key === 'content-type' ||
      key === 'accept' ||
      key === 'authorization' ||
      key === 'soapaction' ||
      key.startsWith('x-')
    ) {
      const valStr = Array.isArray(rawVal) ? rawVal[0] : rawVal;
      const cleanVal = sanitizeHeaderValue(valStr, '', 1024);
      if (cleanVal) extraHeaders[rawKey] = cleanVal;
    }
  }

  let preferredOrigin = '';
  if (options.refererUrl) {
    try {
      const refParsed = new URL(options.refererUrl);
      if (refParsed.protocol === 'http:' || refParsed.protocol === 'https:') {
        preferredOrigin = refParsed.origin;
      }
    } catch {}
  }

  while (true) {
    const validation = await validateUrlForScraping(currentUrl);
    if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
      if (!clientRes.headersSent) {
        clientRes.status(403).json({ success: false, error: '[SECURITY HARDENING] DRM license host blocked' });
      }
      return;
    }

    const parsed = new URL(validation.sanitizedUrl);
    const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    const isHttps = parsed.protocol === 'https:';
    const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
    const chosenIp = validation.resolvedIps[0];
    const chosenFamily = chosenIp.includes(':') ? 6 : 4;

    const reqHeaders: Record<string, string> = {
      Host: parsed.host,
      'User-Agent': safeUserAgent,
      Accept: '*/*',
      ...extraHeaders,
    };
    if (currentMethod === 'POST') {
      reqHeaders['Content-Length'] = String(bodyBuffer.length);
      if (!reqHeaders['content-type'] && !reqHeaders['Content-Type']) {
        reqHeaders['Content-Type'] = 'application/octet-stream';
      }
    }
    if (preferredOrigin) {
      reqHeaders.Referer = `${preferredOrigin}/`;
      reqHeaders.Origin = preferredOrigin;
    }

    const outcome = await new Promise<
      | { kind: 'redirect'; status: number; location: string }
      | { kind: 'done' }
    >((resolve, reject) => {
      let settled = false;
      const finish = (val: { kind: 'redirect'; status: number; location: string } | { kind: 'done' }) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      };

      const client = isHttps ? https : http;
      const upstreamReq = client.request(
        {
          hostname: normalizedHost,
          port: targetPort,
          path: parsed.pathname + parsed.search,
          method: currentMethod,
          servername: isHttps ? normalizedHost : undefined,
          headers: reqHeaders,
          lookup: (_h, opts, cb) => {
            if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
            else cb(null, chosenIp, chosenFamily);
          },
        },
        (upstreamRes) => {
          const statusCode = upstreamRes.statusCode || 200;
          if ([301, 302, 303, 307, 308].includes(statusCode) && upstreamRes.headers.location) {
            const loc = Array.isArray(upstreamRes.headers.location)
              ? upstreamRes.headers.location[0]
              : upstreamRes.headers.location;
            upstreamRes.resume();
            finish({ kind: 'redirect', status: statusCode, location: loc });
            return;
          }

          const chunks: Buffer[] = [];
          let total = 0;
          const MAX_LICENSE_BYTES = 512 * 1024;
          upstreamRes.on('data', (chunk: Buffer) => {
            total += chunk.length;
            if (total > MAX_LICENSE_BYTES) {
              upstreamRes.destroy();
              if (!clientRes.headersSent) clientRes.status(502).end();
              finish({ kind: 'done' });
              return;
            }
            chunks.push(chunk);
          });

          upstreamRes.on('end', () => {
            if (settled) return;
            const payload = Buffer.concat(chunks);
            const rawCt = String(upstreamRes.headers['content-type'] || 'application/octet-stream')
              .split(';')[0]
              .trim()
              .toLowerCase();
            const safeCt = /^(?:application\/octet-stream|application\/json|text\/xml|application\/soap\+xml|text\/plain|application\/vnd\.ms-playready)/i.test(rawCt)
              ? rawCt
              : 'application/octet-stream';

            if (!clientRes.headersSent) {
              clientRes.status(statusCode);
              clientRes.setHeader('Content-Type', safeCt);
              clientRes.setHeader('Cache-Control', 'no-store');
              clientRes.setHeader('Content-Security-Policy', "default-src 'none'");
              clientRes.setHeader('X-Content-Type-Options', 'nosniff');
              clientRes.send(payload);
            }
            finish({ kind: 'done' });
          });

          upstreamRes.on('error', (err) => {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              reject(err);
            }
          });
        }
      );

      const timer = setTimeout(() => {
        upstreamReq.destroy(new Error('[EXECUTION TIMEOUT] DRM license request timed out'));
      }, 8000);

      upstreamReq.on('error', (err) => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          reject(err);
        }
      });

      if (currentMethod === 'POST' && bodyBuffer.length > 0) {
        upstreamReq.write(bodyBuffer);
      }
      upstreamReq.end();
    });

    if (outcome.kind === 'redirect') {
      if (redirectsRemaining <= 0) {
        if (!clientRes.headersSent) clientRes.status(508).end();
        return;
      }
      try {
        currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
      } catch {
        if (!clientRes.headersSent) clientRes.status(400).end();
        return;
      }
      if ([301, 302, 303].includes(outcome.status)) {
        currentMethod = 'GET';
      }
      redirectsRemaining--;
      continue;
    }

    return;
  }
}

