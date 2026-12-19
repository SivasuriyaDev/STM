import type { DrmConfig, DrmSystemType } from '../types/index.ts';
import { getSafeMediaUrl } from './safeUrl.ts';

export const DRM_KEY_SYSTEMS = {
  widevine: 'com.widevine.alpha',
  playready: 'com.microsoft.playready',
  clearkey: 'org.w3.clearkey',
  fairplay: 'com.apple.fps.1_0',
} as const;

export interface DeviceDrmCapabilities {
  emeAvailable: boolean;
  widevine: boolean;
  widevineHardware: boolean;
  playready: boolean;
  clearkey: boolean;
  fairplay: boolean;
}

const DASH_URL_RE = /\.mpd(?:[?#&]|$)/i;
const FORBIDDEN_DRM_HEADER_RE = /^(?:host|cookie|set-cookie|connection|content-length|transfer-encoding|upgrade|origin|referer|x-forwarded-for|x-forwarded-host|x-forwarded-proto|x-real-ip)$/i;

export function isDashStreamUrl(url?: string, format?: string): boolean {
  if (format && format.toLowerCase() === 'dash') return true;
  if (!url) return false;
  return DASH_URL_RE.test(url);
}

/**
 * Converts hex (32 chars) or base64url (22-24 chars) DRM key / KID to 32-char lowercase hex.
 */
export function normalizeDrmKeyToken(raw: string): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/^0x/i, '');
  if (!trimmed) return null;

  // UUID / dashed hex format (e.g. eb676abb-cb34-5e96-bbcf-616630f1a3da) or raw 32-char hex
  const hexCandidate = trimmed.replace(/-/g, '').toLowerCase();
  if (/^[0-9a-f]{32}$/.test(hexCandidate)) {
    return hexCandidate;
  }

  // Base64 / base64url 16-byte key (22-24 chars)
  if (/^[A-Za-z0-9+/_-]{22,24}={0,2}$/.test(trimmed)) {
    try {
      const stdB64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const padded = stdB64 + '='.repeat((4 - (stdB64.length % 4)) % 4);
      let bytes: Uint8Array;
      if (typeof atob === 'function') {
        const bin = atob(padded);
        bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      } else {
        bytes = Uint8Array.from(Buffer.from(padded, 'base64'));
      }
      if (bytes.length === 16) {
        return Array.from(bytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
    } catch {
      return null;
    }
  }

  return null;
}

/**
 * Parses ClearKey input from "kid:key" lines, comma/space pairs, or JSON {"kid":"key"} objects.
 */
export function parseClearKeyInput(rawInput: string): Record<string, string> | undefined {
  if (!rawInput || typeof rawInput !== 'string') return undefined;
  const trimmed = rawInput.trim();
  if (!trimmed) return undefined;

  const result: Record<string, string> = {};

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v !== 'string') continue;
          const kid = normalizeDrmKeyToken(k);
          const key = normalizeDrmKeyToken(v);
          if (kid && key) result[kid] = key;
        }
        return Object.keys(result).length > 0 ? result : undefined;
      }
    } catch {
      // Fall through to line/pair parser
    }
  }

  const lines = trimmed.split(/[\r\n,;]+/);
  for (const line of lines) {
    const cleanLine = line.trim();
    if (!cleanLine) continue;
    const sepMatch = /^([^\s:=]+)\s*[:=]\s*([^\s:=]+)$/.exec(cleanLine);
    if (!sepMatch) continue;
    const kid = normalizeDrmKeyToken(sepMatch[1]);
    const key = normalizeDrmKeyToken(sepMatch[2]);
    if (kid && key) {
      result[kid] = key;
    }
  }

  return Object.keys(result).length > 0 ? result : undefined;
}

export function formatClearKeysToText(clearKeys?: Record<string, string>): string {
  if (!clearKeys) return '';
  return Object.entries(clearKeys)
    .map(([k, v]) => `${k}:${v}`)
    .join('\n');
}

export function sanitizeDrmHeaders(rawHeaders?: Record<string, unknown>): Record<string, string> | undefined {
  if (!rawHeaders || typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) return undefined;
  const clean: Record<string, string> = {};
  for (const [rawName, rawVal] of Object.entries(rawHeaders)) {
    if (typeof rawVal !== 'string') continue;
    const name = rawName.replace(/[\r\n\x00-\x1f\x7f]/g, '').trim();
    if (!name || !/^[a-zA-Z0-9-]{2,64}$/.test(name)) continue;
    if (FORBIDDEN_DRM_HEADER_RE.test(name)) continue;
    const val = rawVal.replace(/[\r\n\x00-\x1f\x7f]/g, '').trim().slice(0, 1024);
    if (!val) continue;
    clean[name] = val;
  }
  return Object.keys(clean).length > 0 ? clean : undefined;
}

export function sanitizeDrmConfig(drm?: DrmConfig | null): DrmConfig | undefined {
  if (!drm || typeof drm !== 'object') return undefined;

  const validSystems = new Set<DrmSystemType>(['auto', 'widevine', 'playready', 'clearkey', 'fairplay']);
  const system: DrmSystemType | undefined =
    drm.system && validSystems.has(drm.system) ? drm.system : undefined;

  const licenseUrl = drm.licenseUrl ? getSafeMediaUrl(drm.licenseUrl) : '';
  const certificateUrl = drm.certificateUrl ? getSafeMediaUrl(drm.certificateUrl) : '';

  let clearKeys: Record<string, string> | undefined;
  if (drm.clearKeys && typeof drm.clearKeys === 'object') {
    const cleanCk: Record<string, string> = {};
    for (const [k, v] of Object.entries(drm.clearKeys)) {
      const kid = normalizeDrmKeyToken(k);
      const key = typeof v === 'string' ? normalizeDrmKeyToken(v) : null;
      if (kid && key) cleanCk[kid] = key;
    }
    if (Object.keys(cleanCk).length > 0) clearKeys = cleanCk;
  }

  const headers = sanitizeDrmHeaders(drm.headers);
  const detectedSystems = Array.isArray(drm.detectedSystems)
    ? Array.from(
        new Set(
          drm.detectedSystems
            .filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
            .map((s) => s.trim().slice(0, 32))
        )
      ).slice(0, 6)
    : undefined;

  const hasContent = Boolean(
    system ||
      licenseUrl ||
      certificateUrl ||
      clearKeys ||
      headers ||
      drm.useLicenseProxy ||
      (detectedSystems && detectedSystems.length > 0)
  );
  if (!hasContent) return undefined;

  return {
    ...(system ? { system } : {}),
    ...(licenseUrl ? { licenseUrl } : {}),
    ...(certificateUrl ? { certificateUrl } : {}),
    ...(clearKeys ? { clearKeys } : {}),
    ...(headers ? { headers } : {}),
    ...(drm.useLicenseProxy ? { useLicenseProxy: true } : {}),
    ...(detectedSystems && detectedSystems.length > 0 ? { detectedSystems } : {}),
  };
}

export function hasDrmConfiguration(drm?: DrmConfig | null): boolean {
  const clean = sanitizeDrmConfig(drm);
  if (!clean) return false;
  return Boolean(
    clean.licenseUrl ||
      (clean.clearKeys && Object.keys(clean.clearKeys).length > 0) ||
      (clean.detectedSystems && clean.detectedSystems.length > 0)
  );
}

export function shouldUseShakaEngine(
  url?: string,
  format?: string,
  drm?: DrmConfig | null
): boolean {
  if (isDashStreamUrl(url, format)) return true;
  const clean = sanitizeDrmConfig(drm);
  if (!clean) return false;
  return Boolean(
    clean.licenseUrl ||
      (clean.clearKeys && Object.keys(clean.clearKeys).length > 0)
  );
}

export interface ShakaDrmConfigPayload {
  servers: Record<string, string>;
  clearKeys?: Record<string, string>;
  advanced?: Record<string, Record<string, unknown>>;
}

export function buildShakaDrmConfiguration(
  drm: DrmConfig | null | undefined,
  resolveLicenseEndpoint?: (licenseUrl: string) => string
): ShakaDrmConfigPayload {
  const clean = sanitizeDrmConfig(drm);
  const servers: Record<string, string> = {};
  const payload: ShakaDrmConfigPayload = { servers };

  if (!clean) return payload;

  if (clean.clearKeys && Object.keys(clean.clearKeys).length > 0) {
    payload.clearKeys = { ...clean.clearKeys };
  }

  if (clean.licenseUrl) {
    const endpoint = resolveLicenseEndpoint ? resolveLicenseEndpoint(clean.licenseUrl) : clean.licenseUrl;
    const system = clean.system || 'auto';
    if (system === 'widevine' || system === 'auto') {
      servers[DRM_KEY_SYSTEMS.widevine] = endpoint;
    }
    if (system === 'playready' || system === 'auto') {
      servers[DRM_KEY_SYSTEMS.playready] = endpoint;
    }
    if (system === 'fairplay') {
      servers[DRM_KEY_SYSTEMS.fairplay] = endpoint;
    }
    if (system === 'clearkey' && !payload.clearKeys) {
      servers[DRM_KEY_SYSTEMS.clearkey] = endpoint;
    }
  }

  if (clean.certificateUrl) {
    payload.advanced = {
      [DRM_KEY_SYSTEMS.widevine]: {
        serverCertificateUri: clean.certificateUrl,
      },
      [DRM_KEY_SYSTEMS.fairplay]: {
        serverCertificateUri: clean.certificateUrl,
      },
    };
  }

  return payload;
}

export function getDrmBadgeLabel(drm?: DrmConfig | null): string | null {
  const clean = sanitizeDrmConfig(drm);
  if (!clean) return null;
  if (clean.clearKeys && Object.keys(clean.clearKeys).length > 0) return 'ClearKey DRM';
  if (clean.system && clean.system !== 'auto') {
    if (clean.system === 'widevine') return 'Widevine DRM';
    if (clean.system === 'playready') return 'PlayReady DRM';
    if (clean.system === 'fairplay') return 'FairPlay DRM';
    if (clean.system === 'clearkey') return 'ClearKey DRM';
  }
  if (clean.detectedSystems && clean.detectedSystems.length > 0) {
    return `${clean.detectedSystems[0]} DRM`;
  }
  if (clean.licenseUrl) return 'DRM';
  return null;
}

/**
 * Extracts safe DRM configuration hints (Widevine/PlayReady/FairPlay license URLs, ClearKey key/kid maps,
 * or DASH ContentProtection UUIDs) from scraped HTML, player configs, or MPD manifests.
 */
export function extractDrmHintsFromText(rawText: string, baseUrl: string): DrmConfig | undefined {
  if (!rawText || typeof rawText !== 'string') return undefined;

  const detectedSystems: string[] = [];
  const addDetected = (label: string) => {
    if (!detectedSystems.includes(label)) detectedSystems.push(label);
  };

  // DASH ContentProtection UUIDs & common scheme hints
  if (/edef8ba9-79d6-4ace-a3c8-27dcd51d21ed|com\.widevine\.alpha|widevine/i.test(rawText)) {
    addDetected('Widevine');
  }
  if (/9a04f079-9840-4286-ab92-e65be0885f95|com\.microsoft\.playready|playready/i.test(rawText)) {
    addDetected('PlayReady');
  }
  if (/e2719d58-a985-b3c9-781a-b030af78d30e|1077efec-c0b2-4d02-ace3-3c1e52e2fb4b|org\.w3\.clearkey|clearkey/i.test(rawText)) {
    addDetected('ClearKey');
  }
  if (/94ce86fb-07ff-4f43-adb8-93d2fa968ca2|com\.apple\.fps|fairplay|skd:\/\//i.test(rawText)) {
    addDetected('FairPlay');
  }

  const resolveSafe = (candidate: string): string => {
    if (!candidate) return '';
    const decoded = candidate
      .replace(/\\u002f/gi, '/')
      .replace(/\\\//g, '/')
      .replace(/&amp;/gi, '&')
      .trim();
    try {
      const resolved = new URL(decoded, baseUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return '';
      return getSafeMediaUrl(resolved.toString()) || '';
    } catch {
      return '';
    }
  };

  let licenseUrl = '';
  let certificateUrl = '';
  let system: DrmSystemType | undefined;

  const widevineRe =
    /(?:["']?(?:com\.widevine\.alpha|widevine(?:Url|LicenseUrl|Server)?|wvLicenseUrl)["']?\s*[:=]\s*(?:\{[^}]*?["']?(?:serverURL|licenseUrl|url|laUrl)["']?\s*[:=]\s*)?["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const playreadyRe =
    /(?:["']?(?:com\.microsoft\.playready|playready(?:Url|LicenseUrl|Server)?|prLicenseUrl)["']?\s*[:=]\s*(?:\{[^}]*?["']?(?:serverURL|licenseUrl|url|laUrl)["']?\s*[:=]\s*)?["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const fairplayRe =
    /(?:["']?(?:com\.apple\.fps(?:\.1_0)?|fairplay(?:Url|LicenseUrl|Server)?)["']?\s*[:=]\s*(?:\{[^}]*?["']?(?:serverURL|licenseUrl|url)["']?\s*[:=]\s*)?["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const genericLicenseRe =
    /(?:["']?(?:licenseUrl|licenseServer|laUrl|drmLicenseUrl|license_url|serverURL|serverUrl)["']?\s*[:=]\s*["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const certRe =
    /(?:["']?(?:certificateUrl|serverCertificateUri|certUrl|fairplayCertUrl|certificateUri)["']?\s*[:=]\s*["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;

  const wvMatch = widevineRe.exec(rawText);
  if (wvMatch?.[1]) {
    const safe = resolveSafe(wvMatch[1]);
    if (safe) {
      licenseUrl = safe;
      system = 'widevine';
      addDetected('Widevine');
    }
  }

  if (!licenseUrl) {
    const prMatch = playreadyRe.exec(rawText);
    if (prMatch?.[1]) {
      const safe = resolveSafe(prMatch[1]);
      if (safe) {
        licenseUrl = safe;
        system = 'playready';
        addDetected('PlayReady');
      }
    }
  }

  if (!licenseUrl) {
    const fpMatch = fairplayRe.exec(rawText);
    if (fpMatch?.[1]) {
      const safe = resolveSafe(fpMatch[1]);
      if (safe) {
        licenseUrl = safe;
        system = 'fairplay';
        addDetected('FairPlay');
      }
    }
  }

  if (!licenseUrl) {
    const genMatch = genericLicenseRe.exec(rawText);
    if (genMatch?.[1]) {
      const safe = resolveSafe(genMatch[1]);
      if (safe) {
        licenseUrl = safe;
        system = detectedSystems.includes('Widevine')
          ? 'widevine'
          : detectedSystems.includes('PlayReady')
          ? 'playready'
          : 'auto';
      }
    }
  }

  const certMatch = certRe.exec(rawText);
  if (certMatch?.[1]) {
    certificateUrl = resolveSafe(certMatch[1]);
  }

  // Extract inline ClearKey map: clearKeys: { "kidHex": "keyHex" } or keyId + key
  let clearKeys: Record<string, string> | undefined;
  const clearKeysObjMatch = /["']?clearKeys["']?\s*[:=]\s*\{([^}]{10,1200})\}/i.exec(rawText);
  if (clearKeysObjMatch?.[1]) {
    const pairRe = /["']([A-Za-z0-9+/_=-]{22,36})["']\s*[:=]\s*["']([A-Za-z0-9+/_=-]{22,36})["']/g;
    const ckMap: Record<string, string> = {};
    let pm: RegExpExecArray | null;
    while ((pm = pairRe.exec(clearKeysObjMatch[1])) !== null) {
      const kid = normalizeDrmKeyToken(pm[1]);
      const key = normalizeDrmKeyToken(pm[2]);
      if (kid && key) ckMap[kid] = key;
    }
    if (Object.keys(ckMap).length > 0) {
      clearKeys = ckMap;
      if (!system) system = 'clearkey';
      addDetected('ClearKey');
    }
  }

  if (!clearKeys) {
    const kidMatch = /["']?(?:keyId|kid|clearKeyId)["']?\s*[:=]\s*["']([A-Za-z0-9+/_=-]{22,36})["']/i.exec(rawText);
    const keyMatch = /["']?(?:key|clearKey|keyValue)["']?\s*[:=]\s*["']([A-Za-z0-9+/_=-]{22,36})["']/i.exec(rawText);
    if (kidMatch?.[1] && keyMatch?.[1]) {
      const kid = normalizeDrmKeyToken(kidMatch[1]);
      const key = normalizeDrmKeyToken(keyMatch[1]);
      if (kid && key) {
        clearKeys = { [kid]: key };
        if (!system) system = 'clearkey';
        addDetected('ClearKey');
      }
    }
  }

  return sanitizeDrmConfig({
    system,
    licenseUrl: licenseUrl || undefined,
    certificateUrl: certificateUrl || undefined,
    clearKeys,
    detectedSystems: detectedSystems.length > 0 ? detectedSystems : undefined,
  });
}

/**
 * Probes real browser / Android WebView Encrypted Media Extensions (EME) DRM support.
 */
export async function detectDeviceDrmCapabilities(): Promise<DeviceDrmCapabilities> {
  const nav = typeof navigator !== 'undefined' ? navigator : undefined;
  if (!nav || typeof nav.requestMediaKeySystemAccess !== 'function') {
    return {
      emeAvailable: false,
      widevine: false,
      widevineHardware: false,
      playready: false,
      clearkey: false,
      fairplay: false,
    };
  }

  const probe = async (keySystem: string, robustness?: string): Promise<boolean> => {
    try {
      const accessPromise = nav.requestMediaKeySystemAccess(keySystem, [
        {
          initDataTypes: ['cenc'],
          videoCapabilities: [
            {
              contentType: 'video/mp4; codecs="avc1.42E01E"',
              ...(robustness ? { robustness } : {}),
            },
          ],
          audioCapabilities: [
            {
              contentType: 'audio/mp4; codecs="mp4a.40.2"',
              ...(robustness ? { robustness } : {}),
            },
          ],
        },
      ]);
      const timeoutPromise = new Promise<never>((_, reject) => {
        setTimeout(() => reject(new Error('EME probe timeout')), 1500);
      });
      await Promise.race([accessPromise, timeoutPromise]);
      return true;
    } catch {
      return false;
    }
  };

  const [widevine, widevineHardware, playready, clearkey, fairplay] = await Promise.all([
    probe(DRM_KEY_SYSTEMS.widevine, 'SW_SECURE_CRYPTO'),
    probe(DRM_KEY_SYSTEMS.widevine, 'HW_SECURE_ALL'),
    probe(DRM_KEY_SYSTEMS.playready),
    probe(DRM_KEY_SYSTEMS.clearkey),
    probe(DRM_KEY_SYSTEMS.fairplay),
  ]);

  return {
    emeAvailable: true,
    widevine,
    widevineHardware,
    playready,
    clearkey,
    fairplay,
  };
}
