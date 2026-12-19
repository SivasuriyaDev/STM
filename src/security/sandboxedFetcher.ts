import http from 'http';
import https from 'https';
import dns from 'dns';
import net from 'net';
import tls from 'tls';
import { validateUrlForScraping } from './ssrfValidator.ts';
import { validateProxyUrlInput } from './dohResolver.ts';
import { securityLogger } from './securityLogger.ts';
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
const DEFAULT_MAX_REDIRECTS = 3;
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
      ? Math.max(0, Math.min(options.maxRedirects, 5))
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
          (detectedFilename ? BINARY_MEDIA_EXT_RE.test(detectedFilename) : false);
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
  options: { timeoutMs?: number; userAgent?: string; dohProvider?: DohProvider; proxyUrl?: string } = {}
): Promise<DownloadProbeResult> {
  try {
    const res = await sandboxedFetch(targetUrl, {
      timeoutMs: Math.max(1500, Math.min(options.timeoutMs ?? 3800, 6000)),
      maxSizeBytes: 128 * 1024,
      maxRedirects: 4,
      userAgent: options.userAgent,
      dohProvider: options.dohProvider,
      proxyUrl: options.proxyUrl,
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

/**
 * Fetches binary image assets safely through SSRF validation, DNS pinning,
 * and strict redirect re-validation, rejecting non-image payloads and oversized responses.
 */
export async function sandboxedFetchBinary(
  targetUrl: string,
  options: { timeoutMs?: number; maxSizeBytes?: number; maxRedirects?: number; userAgent?: string } = {}
): Promise<SandboxedBinaryResponse> {
  const timeoutMs =
    typeof options.timeoutMs === 'number' && Number.isFinite(options.timeoutMs)
      ? Math.max(1000, Math.min(options.timeoutMs, 10000))
      : 4500;
  const maxSizeBytes =
    typeof options.maxSizeBytes === 'number' && Number.isFinite(options.maxSizeBytes) && options.maxSizeBytes > 0
      ? options.maxSizeBytes
      : 3 * 1024 * 1024;
  const maxRedirects =
    typeof options.maxRedirects === 'number' && Number.isFinite(options.maxRedirects)
      ? Math.max(0, Math.min(options.maxRedirects, 4))
      : 3;

  const startTime = Date.now();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, DEFAULT_USER_AGENT, 256);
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
          headers: {
            Host: parsed.host,
            'User-Agent': safeUserAgent,
            Accept: 'image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8',
            Referer: `${parsed.origin}/`,
          },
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
          if (contentType && !contentType.startsWith('image/') && !contentType.includes('octet-stream')) {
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
                contentType: contentType || 'image/jpeg',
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
}

