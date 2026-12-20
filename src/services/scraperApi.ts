import { apiUrl, getApiBaseUrl, isNativeAndroidApp, safeParseJsonResponse } from '../utils/apiClient.ts';
import type { DohProvider } from '../types/index.ts';
import {
  nativeScrapeWebsite,
  nativeResolveMediaItem,
  nativeTestVpnConnection,
  NativeScrapeParams,
  NativeScrapeResponse,
  NativeResolveResponse,
} from './nativeAndroidScraper.ts';

function shouldUseNativeDeviceScraper(): boolean {
  return isNativeAndroidApp() && !getApiBaseUrl();
}

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw new DOMException('Aborted', 'AbortError');
  }
  await new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function fetchJsonWithRateRetry<T>(
  endpoint: string,
  payload: unknown,
  signal?: AbortSignal
): Promise<{ res: Response; data: T & { success?: boolean; message?: string; error?: string } }> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const res = await fetch(apiUrl(endpoint), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal,
      body: JSON.stringify(payload),
    });

    if (res.status === 429 && attempt === 0) {
      const retryHeader = parseInt(res.headers.get('Retry-After') || '2', 10);
      const waitMs = Math.max(800, Math.min((Number.isFinite(retryHeader) ? retryHeader : 2) * 1000, 5000));
      await sleepWithAbort(waitMs, signal);
      continue;
    }

    const data = await safeParseJsonResponse<T & { success?: boolean; message?: string; error?: string }>(res);
    return { res, data };
  }
  throw new Error('Request rate limit reached. Please retry shortly.');
}

export async function runScraperRequest(
  params: NativeScrapeParams,
  signal?: AbortSignal
): Promise<NativeScrapeResponse> {
  if (shouldUseNativeDeviceScraper()) {
    return nativeScrapeWebsite(params, signal);
  }

  const { res, data } = await fetchJsonWithRateRetry<NativeScrapeResponse>('/api/scraper', params, signal);
  if (!res.ok || !data?.success) {
    throw new Error(data?.message || data?.error || 'Could not reach this website.');
  }
  return data;
}

export async function resolveItemRequest(
  params: { url: string; mp4Only?: boolean; userAgent?: string; dohProvider?: DohProvider; proxyUrl?: string },
  signal?: AbortSignal
): Promise<NativeResolveResponse> {
  if (shouldUseNativeDeviceScraper()) {
    return nativeResolveMediaItem(params, signal);
  }

  const { res, data } = await fetchJsonWithRateRetry<NativeResolveResponse>(
    '/api/scraper/resolve-item',
    params,
    signal
  );
  if (!res.ok || !data?.success) {
    throw new Error(data?.message || data?.error || 'Unable to resolve video page.');
  }
  return data;
}

export interface VpnTestResult {
  success: boolean;
  dohProvider: DohProvider;
  dohLatencyMs: number | null;
  proxyActive: boolean;
  routeLatencyMs: number;
  exitIp: string;
  error?: string;
}

export async function testVpnRoutingConnection(params: {
  dohProvider: DohProvider;
  proxyUrl?: string;
}): Promise<VpnTestResult> {
  if (shouldUseNativeDeviceScraper()) {
    return nativeTestVpnConnection(params.dohProvider);
  }

  const res = await fetch(apiUrl('/api/vpn/test'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });

  const data = await safeParseJsonResponse<VpnTestResult>(res);
  if (!res.ok || !data?.success) {
    throw new Error(data?.error || 'VPN connection check failed.');
  }
  return data;
}
