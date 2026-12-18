import type { DohProvider } from '../types/index.ts';

export interface DohProviderMeta {
  id: DohProvider;
  label: string;
  endpoint: string;
  description: string;
}

export const DOH_PROVIDERS: Record<DohProvider, DohProviderMeta> = {
  system: {
    id: 'system',
    label: 'System DNS',
    endpoint: '',
    description: 'Use device or server default DNS resolver',
  },
  cloudflare: {
    id: 'cloudflare',
    label: 'Cloudflare 1.1.1.1',
    endpoint: 'https://cloudflare-dns.com/dns-query',
    description: 'Encrypted DNS-over-HTTPS via 1.1.1.1',
  },
  google: {
    id: 'google',
    label: 'Google 8.8.8.8',
    endpoint: 'https://dns.google/resolve',
    description: 'Encrypted DNS-over-HTTPS via dns.google',
  },
  quad9: {
    id: 'quad9',
    label: 'Quad9 9.9.9.9',
    endpoint: 'https://dns.quad9.net:5053/dns-query',
    description: 'Security-filtered DNS-over-HTTPS via Quad9',
  },
};

export type DohHttpGet = (url: string, headers: Record<string, string>, timeoutMs: number) => Promise<{
  status: number;
  body: string;
}>;

export function normalizeDohProvider(raw: unknown): DohProvider {
  if (raw === 'cloudflare' || raw === 'google' || raw === 'quad9' || raw === 'system') {
    return raw;
  }
  return 'system';
}

export function validateProxyUrlInput(raw: string): { valid: boolean; normalized: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, normalized: '' };
  if (trimmed.length > 512) {
    return { valid: false, normalized: '', error: 'Proxy URL is too long (max 512 characters).' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, normalized: '', error: 'Proxy URL must start with http:// or https://' };
    }
    if (!parsed.hostname) {
      return { valid: false, normalized: '', error: 'Proxy URL must include a valid host.' };
    }
    return { valid: true, normalized: parsed.origin };
  } catch {
    return { valid: false, normalized: '', error: 'Enter a valid HTTP/HTTPS proxy URL (e.g. http://proxy.example.com:8080).' };
  }
}

/**
 * Extracts IPv4 (type 1) and IPv6 (type 28) answers from an RFC 8484 DNS JSON response.
 */
export function parseDohJsonAnswers(payload: unknown): string[] {
  if (!payload || typeof payload !== 'object') return [];
  const obj = payload as { Status?: unknown; Answer?: unknown };
  if (typeof obj.Status === 'number' && obj.Status !== 0) return [];
  if (!Array.isArray(obj.Answer)) return [];

  const ips: string[] = [];
  for (const ans of obj.Answer) {
    if (!ans || typeof ans !== 'object') continue;
    const rec = ans as { type?: unknown; data?: unknown };
    if ((rec.type === 1 || rec.type === 28) && typeof rec.data === 'string') {
      const ip = rec.data.trim();
      if (ip && !ips.includes(ip)) {
        ips.push(ip);
      }
    }
  }
  return ips;
}

const defaultFetchTransport: DohHttpGet = async (url, headers, timeoutMs) => {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers,
      signal: controller.signal,
    });
    const body = await res.text();
    return { status: res.status, body };
  } finally {
    clearTimeout(timer);
  }
};

export async function resolveViaDoH(
  hostname: string,
  provider: DohProvider,
  httpGet: DohHttpGet = defaultFetchTransport,
  timeoutMs = 3500
): Promise<{ ips: string[]; latencyMs: number; provider: DohProvider; endpoint: string }> {
  const meta = DOH_PROVIDERS[provider] || DOH_PROVIDERS.cloudflare;
  if (!meta.endpoint) {
    return { ips: [], latencyMs: 0, provider: 'system', endpoint: '' };
  }

  const start = Date.now();
  const queryUrl = `${meta.endpoint}?name=${encodeURIComponent(hostname)}&type=A`;
  const res = await httpGet(
    queryUrl,
    { Accept: 'application/dns-json' },
    timeoutMs
  );

  if (res.status < 200 || res.status >= 400) {
    throw new Error(`DNS-over-HTTPS provider returned HTTP ${res.status}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(res.body);
  } catch {
    throw new Error('DNS-over-HTTPS provider returned invalid JSON');
  }

  const ips = parseDohJsonAnswers(parsed);
  return {
    ips,
    latencyMs: Math.max(1, Date.now() - start),
    provider,
    endpoint: meta.endpoint,
  };
}
