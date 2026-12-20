import http from 'http';
import https from 'https';
import { spawn } from 'child_process';
import type { Request as ExpressRequest, Response as ExpressResponse } from 'express';
import { validateUrlForScraping } from './ssrfValidator.ts';
import { deriveSafeOriginHeader, sanitizeHeaderValue } from './sandboxedFetcher.ts';
import { sniffMediaStreamFormat, type SniffedMediaKind } from '../utils/playbackRecovery.ts';

const BROWSER_STREAM_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const MAX_TRANSCODE_DURATION_MS = 30 * 60 * 1000; // 30-minute safety cap per session

let cachedFfmpegAvailable: boolean | null = null;

/**
 * Checks once at runtime whether ffmpeg is installed and executable.
 */
export async function isFfmpegAvailable(): Promise<boolean> {
  if (cachedFfmpegAvailable !== null) return cachedFfmpegAvailable;
  return new Promise<boolean>((resolve) => {
    try {
      const proc = spawn('ffmpeg', ['-version'], { stdio: 'ignore' });
      const timer = setTimeout(() => {
        try {
          proc.kill('SIGKILL');
        } catch {}
        cachedFfmpegAvailable = false;
        resolve(false);
      }, 2500);
      proc.once('error', () => {
        clearTimeout(timer);
        cachedFfmpegAvailable = false;
        resolve(false);
      });
      proc.once('close', (code) => {
        clearTimeout(timer);
        cachedFfmpegAvailable = code === 0;
        resolve(cachedFfmpegAvailable);
      });
    } catch {
      cachedFfmpegAvailable = false;
      resolve(false);
    }
  });
}

export interface MediaProbeResult {
  ok: boolean;
  statusCode: number;
  contentType: string;
  detectedFormat: SniffedMediaKind;
  detectedMime: string;
  acceptRanges: boolean;
  finalUrl: string;
  ffmpegAvailable: boolean;
  error?: string;
}

/**
 * SSRF-hardened DNS-pinned media probe: inspects status, headers, and the first 1KB
 * of a stream so the player can pick the right engine (HLS / DASH / MPEG-TS / FLV / HTML5 / Transcode)
 * or report an expired/HTML error link accurately instead of blaming browser format support.
 */
export async function sandboxedProbeMediaStream(
  targetUrl: string,
  options: { refererUrl?: string; userAgent?: string } = {}
): Promise<MediaProbeResult> {
  const ffmpegAvailable = await isFfmpegAvailable();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, BROWSER_STREAM_UA, 256);
  const preferredRef = deriveSafeOriginHeader(options.refererUrl);
  const refererStrategies: Array<'preferred' | 'self' | 'none'> = preferredRef
    ? ['preferred', 'self', 'none']
    : ['self', 'none'];

  let lastStatus = 0;
  let lastFinalUrl = targetUrl;

  for (let stratIdx = 0; stratIdx < refererStrategies.length; stratIdx++) {
    const strategy = refererStrategies[stratIdx];
    let currentUrl = targetUrl;
    let redirectsRemaining = 4;

    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        return {
          ok: false,
          statusCode: 403,
          contentType: '',
          detectedFormat: 'unknown',
          detectedMime: '',
          acceptRanges: false,
          finalUrl: currentUrl,
          ffmpegAvailable,
          error: '[SECURITY HARDENING] Media host blocked',
        };
      }

      lastFinalUrl = validation.sanitizedUrl;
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
        Range: 'bytes=0-1023',
      };
      if (strategy === 'preferred' && preferredRef) {
        reqHeaders.Referer = preferredRef;
        reqHeaders.Origin = preferredRef.replace(/\/$/, '');
      } else if (strategy === 'self') {
        reqHeaders.Referer = `${parsed.origin}/`;
      }

      const outcome = await new Promise<
        | { kind: 'redirect'; location: string }
        | { kind: 'retry'; status: number }
        | { kind: 'result'; result: MediaProbeResult }
      >((resolve) => {
        let settled = false;
        const finish = (
          val:
            | { kind: 'redirect'; location: string }
            | { kind: 'retry'; status: number }
            | { kind: 'result'; result: MediaProbeResult }
        ) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve(val);
          }
        };

        const client = isHttps ? https : http;
        const req = client.request(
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
          (res) => {
            const statusCode = res.statusCode || 200;
            if ([301, 302, 303, 307, 308].includes(statusCode) && res.headers.location) {
              const loc = Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location;
              res.resume();
              finish({ kind: 'redirect', location: loc });
              return;
            }
            lastStatus = statusCode;
            if ((statusCode === 403 || statusCode === 401) && stratIdx < refererStrategies.length - 1) {
              res.resume();
              finish({ kind: 'retry', status: statusCode });
              return;
            }
            const rawCt = String(res.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
            const acceptRanges = String(res.headers['accept-ranges'] || '').toLowerCase().includes('bytes');
            if (statusCode >= 400) {
              res.resume();
              finish({
                kind: 'result',
                result: {
                  ok: false,
                  statusCode,
                  contentType: rawCt,
                  detectedFormat: 'unknown',
                  detectedMime: '',
                  acceptRanges: false,
                  finalUrl: validation.sanitizedUrl!,
                  ffmpegAvailable,
                  error: `Remote server returned HTTP ${statusCode}`,
                },
              });
              return;
            }

            const chunks: Buffer[] = [];
            let total = 0;
            const finalizeProbe = () => {
              const buf = Buffer.concat(chunks);
              const sniffed = sniffMediaStreamFormat(buf);
              let detectedFormat = sniffed.kind;
              let detectedMime = sniffed.mimeType;

              // Respect explicit manifest MIME headers even if bytes were short
              if (detectedFormat === 'unknown') {
                if (rawCt.includes('mpegurl')) {
                  detectedFormat = 'hls';
                  detectedMime = 'application/vnd.apple.mpegurl';
                } else if (rawCt.includes('dash+xml')) {
                  detectedFormat = 'dash';
                  detectedMime = 'application/dash+xml';
                } else if (rawCt.includes('matroska')) {
                  detectedFormat = 'mkv';
                  detectedMime = 'video/x-matroska';
                } else if (rawCt.includes('x-flv')) {
                  detectedFormat = 'flv';
                  detectedMime = 'video/x-flv';
                } else if (rawCt.includes('mp2t')) {
                  detectedFormat = 'mpegts';
                  detectedMime = 'video/mp2t';
                } else if (rawCt.includes('html') || rawCt.includes('json')) {
                  detectedFormat = 'html';
                  detectedMime = rawCt;
                }
              }

              finish({
                kind: 'result',
                result: {
                  ok: detectedFormat !== 'html',
                  statusCode,
                  contentType: rawCt,
                  detectedFormat,
                  detectedMime: detectedMime || rawCt,
                  acceptRanges,
                  finalUrl: validation.sanitizedUrl!,
                  ffmpegAvailable,
                },
              });
            };

            res.on('data', (chunk: Buffer) => {
              chunks.push(chunk);
              total += chunk.length;
              if (total >= 512) {
                res.destroy();
                req.destroy();
                finalizeProbe();
              }
            });
            res.once('end', finalizeProbe);
            res.once('error', () => finalizeProbe());
          }
        );

        const timer = setTimeout(() => {
          req.destroy();
          finish({
            kind: 'result',
            result: {
              ok: false,
              statusCode: 0,
              contentType: '',
              detectedFormat: 'unknown',
              detectedMime: '',
              acceptRanges: false,
              finalUrl: validation.sanitizedUrl!,
              ffmpegAvailable,
              error: 'Probe timed out',
            },
          });
        }, 5500);

        req.once('error', () => {
          finish({
            kind: 'result',
            result: {
              ok: false,
              statusCode: 0,
              contentType: '',
              detectedFormat: 'unknown',
              detectedMime: '',
              acceptRanges: false,
              finalUrl: validation.sanitizedUrl!,
              ffmpegAvailable,
              error: 'Unable to reach remote stream',
            },
          });
        });

        req.end();
      });

      if (outcome.kind === 'redirect') {
        if (redirectsRemaining <= 0) {
          return {
            ok: false,
            statusCode: 508,
            contentType: '',
            detectedFormat: 'unknown',
            detectedMime: '',
            acceptRanges: false,
            finalUrl: currentUrl,
            ffmpegAvailable,
            error: 'Too many redirects',
          };
        }
        try {
          currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
        } catch {
          return {
            ok: false,
            statusCode: 400,
            contentType: '',
            detectedFormat: 'unknown',
            detectedMime: '',
            acceptRanges: false,
            finalUrl: currentUrl,
            ffmpegAvailable,
            error: 'Invalid redirect URL',
          };
        }
        redirectsRemaining--;
        continue;
      }

      if (outcome.kind === 'retry') {
        continue;
      }

      return outcome.result;
    }
  }

  return {
    ok: false,
    statusCode: lastStatus || 502,
    contentType: '',
    detectedFormat: 'unknown',
    detectedMime: '',
    acceptRanges: false,
    finalUrl: lastFinalUrl,
    ffmpegAvailable,
    error: `Remote server returned HTTP ${lastStatus || 502}`,
  };
}

/**
 * SSRF-hardened live compatibility transcoder:
 * Fetches the remote video exclusively through our DNS-pinned Node.js HTTP client
 * and pipes bytes directly into FFmpeg pipe:0 (so FFmpeg NEVER makes network calls or DNS lookups).
 * Outputs browser-universal fragmented MP4 (H.264 yuv420p + AAC stereo) to support
 * MKV, AVI, WMV, FLV, TS, M2TS, MOV/ProRes, HEVC/H.265, AC3/EAC3, DTS, VOB, 3GP, MPEG-1/2, etc.
 */
export async function sandboxedTranscodeMediaStream(
  targetUrl: string,
  clientReq: ExpressRequest,
  clientRes: ExpressResponse,
  options: { refererUrl?: string; userAgent?: string; startSeconds?: number } = {}
): Promise<void> {
  const available = await isFfmpegAvailable();
  if (!available) {
    if (!clientRes.headersSent) {
      clientRes.status(501).json({
        success: false,
        error: 'TRANSCODER_UNAVAILABLE',
        message: 'Server-side FFmpeg transcoder is not available on this host.',
      });
    }
    return;
  }

  const safeStart =
    typeof options.startSeconds === 'number' && Number.isFinite(options.startSeconds) && options.startSeconds > 0
      ? Math.min(Math.floor(options.startSeconds), 12 * 3600)
      : 0;
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, BROWSER_STREAM_UA, 256);
  const preferredRef = deriveSafeOriginHeader(options.refererUrl);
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
      >((resolve) => {
        let settled = false;
        const finish = (
          val: { kind: 'redirect'; location: string } | { kind: 'retry-strategy'; status: number } | { kind: 'done' }
        ) => {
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
              if (!clientRes.headersSent) clientRes.status(statusCode).end();
              finish({ kind: 'done' });
              return;
            }

            const rawCt = String(upstreamRes.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
            if (rawCt.includes('text/html') || rawCt.includes('application/xhtml') || rawCt.includes('application/json')) {
              upstreamRes.destroy();
              upstreamReq.destroy();
              if (!clientRes.headersSent) {
                clientRes.status(415).json({
                  success: false,
                  error: '[SECURITY HARDENING] Upstream returned non-media content',
                });
              }
              finish({ kind: 'done' });
              return;
            }

            // Strictly array-based spawn with pipe:0 input (no shell, no FFmpeg network access!)
            const ffmpegArgs: string[] = [
              '-hide_banner',
              '-loglevel',
              'error',
              '-i',
              'pipe:0',
            ];
            if (safeStart > 0) {
              ffmpegArgs.push('-ss', String(safeStart));
            }
            ffmpegArgs.push(
              '-map',
              '0:v:0',
              '-map',
              '0:a:0?',
              '-c:v',
              'libx264',
              '-preset',
              'ultrafast',
              '-tune',
              'zerolatency',
              '-pix_fmt',
              'yuv420p',
              '-crf',
              '24',
              '-maxrate',
              '4000k',
              '-bufsize',
              '8000k',
              '-vf',
              "scale='min(1280,iw)':-2",
              '-c:a',
              'aac',
              '-ac',
              '2',
              '-ar',
              '44100',
              '-b:a',
              '128k',
              '-movflags',
              'frag_keyframe+empty_moov+default_base_moof',
              '-f',
              'mp4',
              'pipe:1'
            );

            const ffmpeg = spawn('ffmpeg', ffmpegArgs, {
              stdio: ['pipe', 'pipe', 'ignore'],
            });

            let cleanedUp = false;
            let emittedBytes = false;

            const cleanup = () => {
              if (cleanedUp) return;
              cleanedUp = true;
              clearTimeout(sessionTimer);
              clientReq.off('close', onClientClose);
              try {
                upstreamRes.unpipe(ffmpeg.stdin);
              } catch {}
              try {
                upstreamRes.destroy();
              } catch {}
              try {
                upstreamReq.destroy();
              } catch {}
              try {
                if (!ffmpeg.killed) ffmpeg.kill('SIGKILL');
              } catch {}
            };

            const onClientClose = () => {
              cleanup();
              finish({ kind: 'done' });
            };
            const sessionTimer = setTimeout(() => {
              cleanup();
              finish({ kind: 'done' });
            }, MAX_TRANSCODE_DURATION_MS);

            clientReq.once('close', onClientClose);

            ffmpeg.stdin.on('error', () => {
              // Ignore EPIPE when ffmpeg exits early on client disconnect
            });
            upstreamRes.on('error', () => {
              cleanup();
              finish({ kind: 'done' });
            });
            ffmpeg.once('error', () => {
              cleanup();
              if (!clientRes.headersSent) {
                clientRes.status(502).end();
              }
              finish({ kind: 'done' });
            });

            ffmpeg.stdout.on('data', (chunk: Buffer) => {
              if (!emittedBytes) {
                emittedBytes = true;
                if (!clientRes.headersSent) {
                  clientRes.status(200);
                  clientRes.setHeader('Content-Type', 'video/mp4');
                  clientRes.setHeader('Cache-Control', 'no-store');
                  clientRes.setHeader('Access-Control-Allow-Origin', '*');
                  clientRes.setHeader('X-Transcoded-Stream', 'h264-aac-fmp4');
                  clientRes.setHeader('Access-Control-Expose-Headers', 'X-Transcoded-Stream');
                  clientRes.setHeader('Content-Security-Policy', "default-src 'none'");
                  clientRes.setHeader('X-Content-Type-Options', 'nosniff');
                }
              }
              if (!clientRes.destroyed && clientRes.writable) {
                const ok = clientRes.write(chunk);
                if (!ok) {
                  ffmpeg.stdout.pause();
                  clientRes.once('drain', () => {
                    if (!cleanedUp) ffmpeg.stdout.resume();
                  });
                }
              }
            });

            ffmpeg.once('close', (code) => {
              cleanup();
              if (!emittedBytes && !clientRes.headersSent) {
                clientRes.status(code === 0 ? 415 : 502).json({
                  success: false,
                  error: 'Unable to transcode this media stream.',
                });
              } else if (!clientRes.destroyed && !clientRes.writableEnded) {
                clientRes.end();
              }
              finish({ kind: 'done' });
            });

            // Pipe DNS-pinned upstream directly into FFmpeg stdin
            upstreamRes.pipe(ffmpeg.stdin);
          }
        );

        const connectTimer = setTimeout(() => {
          upstreamReq.destroy();
          if (!clientRes.headersSent) {
            clientRes.status(504).end();
          }
          finish({ kind: 'done' });
        }, 9000);

        upstreamReq.once('error', () => {
          clearTimeout(connectTimer);
          if (!clientRes.headersSent) {
            clientRes.status(502).end();
          }
          finish({ kind: 'done' });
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
