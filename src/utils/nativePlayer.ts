import { VideoPlayer } from '@capgo/capacitor-video-player';
import type { MediaItem, PlayerEnginePreference } from '../types/index.ts';
import { hasDrmConfiguration } from './drmSupport.ts';
import { getSafeMediaUrl } from './safeUrl.ts';

export const PLAYER_ENGINE_STORAGE_KEY = 'securestream_player_engine';
export const NATIVE_PLAYER_ID = 'securestream_native_player';

export interface NativePlayerLaunchOptions {
  mode: 'fullscreen';
  url: string;
  playerId: string;
  componentTag: string;
  title: string;
  smallTitle?: string;
  accentColor: string;
  chromecast: boolean;
  pipEnabled: boolean;
  bkmodeEnabled: boolean;
  exitOnEnd: boolean;
  displayMode: 'all' | 'landscape' | 'portrait';
  headers?: Record<string, string>;
}

const BROWSER_UNSUPPORTED_FORMATS = new Set([
  'mkv',
  'avi',
  'flv',
  'ts',
  'wmv',
  'mpeg',
  'mpg',
  'm2ts',
  'vob',
  '3gp',
  'rmvb',
]);

export function loadStoredPlayerEngine(): PlayerEnginePreference {
  try {
    const raw = localStorage.getItem(PLAYER_ENGINE_STORAGE_KEY);
    if (raw === 'auto' || raw === 'native' || raw === 'web') return raw;
  } catch {
    // Ignore storage read failures
  }
  return 'auto';
}

export function saveStoredPlayerEngine(pref: PlayerEnginePreference): void {
  try {
    localStorage.setItem(PLAYER_ENGINE_STORAGE_KEY, pref);
  } catch {
    // Ignore storage write failures
  }
}

export function isAndroidBrowserOrDevice(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /android/i.test(navigator.userAgent || '');
}

export function isBrowserUnsupportedFormat(url?: string, format?: string): boolean {
  const fmt = (format || '').trim().toLowerCase();
  if (fmt && BROWSER_UNSUPPORTED_FORMATS.has(fmt)) return true;
  const cleanUrl = (url || '').split(/[?#]/)[0].toLowerCase();
  for (const ext of BROWSER_UNSUPPORTED_FORMATS) {
    if (cleanUrl.endsWith(`.${ext}`)) return true;
  }
  return false;
}

export function isBrowserUnsupportedMediaError(
  errCode?: number,
  errorMsg?: string | null,
  url?: string,
  format?: string
): boolean {
  if (errCode === 4) return true;
  if (isBrowserUnsupportedFormat(url, format)) return true;
  const msg = (errorMsg || '').toLowerCase();
  return (
    msg.includes('not supported') ||
    msg.includes('format') ||
    msg.includes('codec') ||
    msg.includes('decode') ||
    msg.includes('src_not_supported')
  );
}

/**
 * Determines whether playback should invoke Native Android ExoPlayer automatically.
 * Encrypted DRM streams keep Shaka EME unless unencrypted because the ExoPlayer plugin
 * does not configure Widevine/ClearKey license URIs natively.
 */
export function shouldUseNativeExoPlayer(
  media: MediaItem | null | undefined,
  isNativeAndroid: boolean,
  preference: PlayerEnginePreference
): boolean {
  if (!media || media.mediaType !== 'video') return false;
  if (!isNativeAndroid) return false;
  if (preference === 'web') return false;
  if (media.playMode === 'external' || media.format === 'page' || media.format === 'player') return false;
  if (media.sourceKind === 'catalog' && !media.playLinkAttached) return false;
  if (hasDrmConfiguration(media.drm)) return false;
  return true;
}

/**
 * Builds hardened @capgo/capacitor-video-player initialization options.
 * Always disables chromecast metadata lookup because CI builds generate AndroidManifest dynamically.
 */
export function buildNativePlayerOptions(
  media: MediaItem,
  candidateUrl: string,
  customUserAgent?: string
): NativePlayerLaunchOptions | null {
  const safeUrl = getSafeMediaUrl(candidateUrl || media.streamUrl);
  if (!safeUrl) return null;

  const displayTitle = media.episodeLabel
    ? `${media.seriesTitle || media.title} · ${media.episodeLabel}`
    : media.title || 'SecureStream Video';

  const subtitleParts = [
    media.siteCategory || media.category,
    media.resolution && media.resolution !== 'HD' ? media.resolution : '',
    media.sourceName || '',
  ].filter(Boolean);

  const headers: Record<string, string> = {};
  const rawSource = media.detailPageUrl || media.sourceUrl;
  const safeReferer = getSafeMediaUrl(rawSource);
  if (safeReferer) {
    try {
      headers.Referer = `${new URL(safeReferer).origin}/`;
    } catch {
      // Ignore malformed origin
    }
  }
  if (customUserAgent && customUserAgent.trim() && !/[\r\n]/.test(customUserAgent)) {
    headers['User-Agent'] = customUserAgent.trim().slice(0, 256);
  }

  return {
    mode: 'fullscreen',
    url: safeUrl,
    playerId: NATIVE_PLAYER_ID,
    componentTag: 'div',
    title: displayTitle.slice(0, 120),
    smallTitle: subtitleParts.join(' · ').slice(0, 80) || undefined,
    accentColor: '#1d7bf5',
    chromecast: false,
    pipEnabled: true,
    bkmodeEnabled: true,
    exitOnEnd: true,
    displayMode: 'all',
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
  };
}

/**
 * Builds a safe Android intent:// URL so users in Android WebView or mobile Chrome can hand off
 * unsupported video containers (MKV, AVI, HEVC, TS) directly to VLC, MX Player, or system video player.
 */
export function buildAndroidExternalPlayerIntentUrl(streamUrl: string, title = 'Video'): string {
  const safeUrl = getSafeMediaUrl(streamUrl);
  if (!safeUrl) return '';
  try {
    const parsed = new URL(safeUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    const scheme = parsed.protocol.slice(0, -1); // 'http' | 'https'
    const encodedTitle = encodeURIComponent((title || 'Video').slice(0, 80));
    const fallbackParam = `;S.browser_fallback_url=${encodeURIComponent(safeUrl)}`;
    return `intent://${parsed.host}${parsed.pathname}${parsed.search}#Intent;scheme=${scheme};action=android.intent.action.VIEW;type=video/*;S.title=${encodedTitle}${fallbackParam};end`;
  } catch {
    return '';
  }
}

export interface NativePlayerHandlers {
  onReady?: () => void;
  onEnded?: () => void;
  onExit?: (currentTime?: number) => void;
}

export interface NativePlayerSession {
  ok: boolean;
  error?: string;
  cleanup: () => Promise<void>;
}

/**
 * Launches Android Native ExoPlayer in fullscreen with safe listener lifecycle cleanup.
 */
export async function launchNativeVideoPlayer(
  options: NativePlayerLaunchOptions,
  handlers: NativePlayerHandlers = {}
): Promise<NativePlayerSession> {
  const plugin = VideoPlayer as unknown as {
    initPlayer: (opts: NativePlayerLaunchOptions) => Promise<{ result: boolean; method?: string; message?: string }>;
    stopAllPlayers: () => Promise<{ result: boolean }>;
    exitPlayer: () => Promise<{ result: boolean }>;
    addListener?: (
      eventName: string,
      cb: (data: { fromPlayerId?: string; currentTime?: number }) => void
    ) => Promise<{ remove: () => Promise<void> }>;
  };

  const listenerHandles: Array<{ remove: () => Promise<void> }> = [];
  const cleanup = async () => {
    for (const h of listenerHandles) {
      try {
        await h.remove();
      } catch {
        // Ignore listener cleanup errors
      }
    }
    listenerHandles.length = 0;
    try {
      await plugin.stopAllPlayers();
    } catch {
      // Ignore stop errors if already exited
    }
  };

  try {
    if (typeof plugin.addListener === 'function') {
      if (handlers.onReady) {
        const readyHandle = await plugin.addListener('jeepCapVideoPlayerReady', (data) => {
          if (!data?.fromPlayerId || data.fromPlayerId === options.playerId) {
            handlers.onReady?.();
          }
        });
        listenerHandles.push(readyHandle);
      }
      if (handlers.onEnded) {
        const endedHandle = await plugin.addListener('jeepCapVideoPlayerEnded', (data) => {
          if (!data?.fromPlayerId || data.fromPlayerId === options.playerId) {
            handlers.onEnded?.();
          }
        });
        listenerHandles.push(endedHandle);
      }
      if (handlers.onExit) {
        const exitHandle = await plugin.addListener('jeepCapVideoPlayerExit', (data) => {
          if (!data?.fromPlayerId || data.fromPlayerId === options.playerId) {
            handlers.onExit?.(data?.currentTime);
          }
        });
        listenerHandles.push(exitHandle);
      }
    }

    await plugin.stopAllPlayers().catch(() => {});
    const res = await plugin.initPlayer(options);
    if (!res?.result) {
      await cleanup();
      return {
        ok: false,
        error: res?.message || 'Native Android ExoPlayer could not initialize this video stream.',
        cleanup,
      };
    }

    return { ok: true, cleanup };
  } catch (err: unknown) {
    await cleanup();
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Native video player is unavailable on this device.',
      cleanup,
    };
  }
}
