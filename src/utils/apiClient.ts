/**
 * Resolves backend API URLs so the app works seamlessly both:
 * - On Web (same-origin relative '/api/...')
 * - Inside an Android Capacitor APK (pointing to a user-configured HTTPS backend URL
 *   or build-time VITE_API_BASE_URL).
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

export function isNativeAndroidApp(): boolean {
  if (typeof window === 'undefined') return false;
  const win = window as unknown as { Capacitor?: { isNativePlatform?: () => boolean; getPlatform?: () => string } };
  if (typeof win.Capacitor?.isNativePlatform === 'function') {
    return win.Capacitor.isNativePlatform();
  }
  return window.location.protocol === 'capacitor:';
}
