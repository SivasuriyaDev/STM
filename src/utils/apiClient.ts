import { Capacitor } from '@capacitor/core';

/**
 * Resolves backend API URLs so the app works seamlessly both:
 * - On Web (same-origin relative '/api/...')
 * - Inside an Android Capacitor APK (built-in on-device CapacitorHttp scraper by default,
 *   or a user-configured HTTPS backend URL / build-time VITE_API_BASE_URL).
 */

const STORAGE_KEY = 'securestream_api_base_url';

function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  } catch {
    return '';
  }
}

export function getApiBaseUrl(): string {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) {
      const clean = normalizeBaseUrl(stored);
      if (clean) return clean;
    }
  } catch {
    // Ignore storage access errors
  }

  const envBase = (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_API_BASE_URL;
  if (typeof envBase === 'string' && envBase.trim()) {
    return normalizeBaseUrl(envBase);
  }

  return '';
}

export function setApiBaseUrl(rawUrl: string): { ok: boolean; normalized: string; error?: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {}
    return { ok: true, normalized: '' };
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { ok: false, normalized: '', error: 'Server URL must start with https:// or http://' };
    }
    const clean = (parsed.origin + parsed.pathname).replace(/\/+$/, '');
    localStorage.setItem(STORAGE_KEY, clean);
    return { ok: true, normalized: clean };
  } catch {
    return { ok: false, normalized: '', error: 'Please enter a valid backend server URL.' };
  }
}

export function apiUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const base = getApiBaseUrl();
  return base ? `${base}${normalizedPath}` : normalizedPath;
}

export function canUseImageProxy(): boolean {
  return !isNativeAndroidApp() || Boolean(getApiBaseUrl());
}

export function buildImageProxyUrl(targetUrl: string, refererUrl?: string): string {
  const params = new URLSearchParams({ url: targetUrl });
  if (refererUrl && /^https?:\/\//i.test(refererUrl)) {
    params.set('ref', refererUrl);
  }
  return apiUrl(`/api/image-proxy?${params.toString()}`);
}

export function canUseMediaProxy(): boolean {
  return !isNativeAndroidApp() || Boolean(getApiBaseUrl());
}

export function buildMediaProxyUrl(targetUrl: string, refererUrl?: string): string {
  const params = new URLSearchParams({ url: targetUrl });
  if (refererUrl && /^https?:\/\//i.test(refererUrl)) {
    params.set('ref', refererUrl);
  }
  return apiUrl(`/api/media-proxy?${params.toString()}`);
}

export function buildMediaProbeUrl(targetUrl: string, refererUrl?: string): string {
  const params = new URLSearchParams({ url: targetUrl });
  if (refererUrl && /^https?:\/\//i.test(refererUrl)) {
    params.set('ref', refererUrl);
  }
  return apiUrl(`/api/media-probe?${params.toString()}`);
}

export function canUseMediaTranscode(): boolean {
  return !isNativeAndroidApp() || Boolean(getApiBaseUrl());
}

export function buildMediaTranscodeUrl(
  targetUrl: string,
  refererUrl?: string,
  startSeconds = 0
): string {
  const params = new URLSearchParams({ url: targetUrl });
  if (refererUrl && /^https?:\/\//i.test(refererUrl)) {
    params.set('ref', refererUrl);
  }
  if (Number.isFinite(startSeconds) && startSeconds > 0.5) {
    params.set('start', String(Math.floor(startSeconds)));
  }
  return apiUrl(`/api/media-transcode?${params.toString()}`);
}

export function canUseDrmLicenseProxy(): boolean {
  return !isNativeAndroidApp() || Boolean(getApiBaseUrl());
}

export function buildDrmLicenseProxyUrl(licenseUrl: string, refererUrl?: string): string {
  const params = new URLSearchParams({ url: licenseUrl });
  if (refererUrl && /^https?:\/\//i.test(refererUrl)) {
    params.set('ref', refererUrl);
  }
  return apiUrl(`/api/drm-license-proxy?${params.toString()}`);
}

export function isNativeAndroidApp(): boolean {
  try {
    if (typeof Capacitor?.isNativePlatform === 'function' && Capacitor.isNativePlatform()) {
      return true;
    }
  } catch {
    // Fall back to window checks in non-browser/test environments
  }
  if (typeof window === 'undefined') return false;
  const win = window as unknown as { Capacitor?: { isNativePlatform?: () => boolean; getPlatform?: () => string } };
  if (typeof win.Capacitor?.isNativePlatform === 'function') {
    return win.Capacitor.isNativePlatform();
  }
  return window.location.protocol === 'capacitor:';
}

export async function safeParseJsonResponse<T = Record<string, unknown>>(res: Response): Promise<T> {
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const rawText = await res.text();
  const trimmed = rawText.trim();

  if (!trimmed) {
    throw new Error(`Empty response from server (HTTP ${res.status}).`);
  }

  if (contentType.includes('text/html') || trimmed.startsWith('<')) {
    throw new Error(
      isNativeAndroidApp()
        ? 'Backend Server URL returned an HTML page instead of API data. Clear Server URL in Websites to use built-in Android loading.'
        : 'Server returned an HTML page instead of API JSON. Please check your Server URL.'
    );
  }

  try {
    return JSON.parse(trimmed) as T;
  } catch {
    throw new Error(`Invalid API response format from server (HTTP ${res.status}).`);
  }
}
