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

export async function runScraperRequest(
  params: NativeScrapeParams,
  signal?: AbortSignal
): Promise<NativeScrapeResponse> {
  if (shouldUseNativeDeviceScraper()) {
    return nativeScrapeWebsite(params, signal);
  }

  const res = await fetch(apiUrl('/api/scraper'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal,
    body: JSON.stringify(params),
  });

  const data = await safeParseJsonResponse<NativeScrapeResponse & { message?: string }>(res);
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

  const res = await fetch(apiUrl('/api/scraper/resolve-item'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal,
    body: JSON.stringify(params),
  });

  const data = await safeParseJsonResponse<NativeResolveResponse & { message?: string }>(res);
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
