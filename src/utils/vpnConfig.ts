import type { DohProvider, VpnConfig, VpnLocation } from '../types/index.ts';
import { normalizeDohProvider, validateProxyUrlInput } from '../security/dohResolver.ts';

export const VPN_STORAGE_KEY = 'securestream_vpn_config_v1';

export const STEALTH_USER_AGENTS: Array<{ value: string; label: string }> = [
  {
    value: 'SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)',
    label: 'SecureStream Hardened Agent',
  },
  {
    value: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    label: 'Desktop Chrome 131 (Windows x64)',
  },
  {
    value: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    label: 'macOS Safari 18',
  },
  {
    value: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
    label: 'Android Mobile Chrome',
  },
];

export const DEFAULT_VPN_LOCATION: VpnLocation = {
  id: 'doh-direct',
  country: 'Encrypted DNS',
  city: 'Cloudflare 1.1.1.1',
  flag: '🛡️',
  pingMs: 0,
  status: 'Optimal',
  ipAddress: '',
};

export const DEFAULT_VPN_CONFIG: VpnConfig = {
  enabled: true,
  currentLocationId: 'doh-direct',
  dnsLeakProtection: true,
  killSwitch: true,
  encryption: 'AES-256-GCM',
  stealthUserAgent: STEALTH_USER_AGENTS[0].value,
  dohProvider: 'cloudflare',
  proxyUrl: '',
};

export function sanitizeStoredVpnConfig(raw: unknown): VpnConfig {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_VPN_CONFIG };
  }
  const obj = raw as Partial<VpnConfig>;
  const enabled = typeof obj.enabled === 'boolean' ? obj.enabled : DEFAULT_VPN_CONFIG.enabled;
  const dohProvider: DohProvider = normalizeDohProvider(obj.dohProvider ?? DEFAULT_VPN_CONFIG.dohProvider);

  let proxyUrl = '';
  if (typeof obj.proxyUrl === 'string' && obj.proxyUrl.trim()) {
    const proxyCheck = validateProxyUrlInput(obj.proxyUrl);
    if (proxyCheck.valid) {
      proxyUrl = proxyCheck.normalized;
    }
  }

  const rawUa = typeof obj.stealthUserAgent === 'string'
    ? obj.stealthUserAgent.replace(/[\r\n\x00-\x1f\x7f]/g, '').trim().slice(0, 256)
    : '';
  const stealthUserAgent = rawUa || DEFAULT_VPN_CONFIG.stealthUserAgent;

  return {
    enabled,
    currentLocationId: dohProvider,
    dnsLeakProtection: dohProvider !== 'system',
    killSwitch: true,
    encryption: 'AES-256-GCM',
    stealthUserAgent,
    dohProvider,
    proxyUrl,
  };
}

export function getEffectiveRoutingParams(config: VpnConfig): {
  dohProvider: DohProvider;
  proxyUrl?: string;
  userAgent: string;
} {
  if (!config.enabled) {
    return {
      dohProvider: 'system',
      proxyUrl: undefined,
      userAgent: DEFAULT_VPN_CONFIG.stealthUserAgent,
    };
  }
  const dohProvider = normalizeDohProvider(config.dohProvider ?? 'cloudflare');
  const proxyCheck = config.proxyUrl ? validateProxyUrlInput(config.proxyUrl) : null;
  return {
    dohProvider,
    proxyUrl: proxyCheck?.valid && proxyCheck.normalized ? proxyCheck.normalized : undefined,
    userAgent: config.stealthUserAgent || DEFAULT_VPN_CONFIG.stealthUserAgent,
  };
}
