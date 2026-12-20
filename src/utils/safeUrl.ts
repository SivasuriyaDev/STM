/**
 * Client-side URL protocol safety helpers to prevent javascript:, data:, or vbscript: URLs
 * from entering DOM attributes like src, href, or poster (e.g. from localStorage tampering).
 */
export function isSafeHttpUrl(url?: string): boolean {
  if (!url || typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function getSafeMediaUrl(url?: string, fallback = ''): string {
  return isSafeHttpUrl(url) ? url!.trim() : fallback;
}

const PROGRESSIVE_VIDEO_EXT_RE = /\.(?:mp4|m4v|webm|mov|ogv)(?:[?#]|$)/i;

export function isDirectVideoPreviewUrl(url?: string): boolean {
  if (!isSafeHttpUrl(url)) return false;
  try {
    const parsed = new URL(url!.trim());
    return PROGRESSIVE_VIDEO_EXT_RE.test(parsed.pathname + parsed.search);
  } catch {
    return false;
  }
}

export function getSafePreviewVideoUrl(item: {
  previewVideoUrl?: string;
  streamUrl?: string;
  playMode?: string;
  sourceKind?: string;
}): string {
  if (item.previewVideoUrl && isDirectVideoPreviewUrl(item.previewVideoUrl)) {
    return item.previewVideoUrl.trim();
  }
  if (
    item.playMode !== 'external' &&
    item.sourceKind !== 'catalog' &&
    item.streamUrl &&
    isDirectVideoPreviewUrl(item.streamUrl)
  ) {
    return item.streamUrl.trim();
  }
  return '';
}

const TRACKING_QUERY_KEYS = new Set([
  'fbclid',
  'gclid',
  'gclsrc',
  'gbraid',
  'wbraid',
  'yclid',
  'msclkid',
  'dclid',
  'twclid',
  'ttclid',
  'li_fat_id',
  'igshid',
  'si',
  'ref',
  'ref_src',
  '_hsenc',
  '_hsmi',
  '_ga',
  '_gl',
]);

const TRACKING_QUERY_PREFIX_RE = /^(?:utm_|etm_|gad_|mc_|pk_|mtm_|hsa_)/i;

/**
 * Returns true if a URL query parameter is an ad, analytics, or attribution tracking parameter.
 */
export function isTrackingQueryParam(key: string): boolean {
  const lower = (key || '').trim().toLowerCase();
  if (!lower) return false;
  return TRACKING_QUERY_KEYS.has(lower) || TRACKING_QUERY_PREFIX_RE.test(lower);
}

/**
 * Removes ad/tracking query parameters from a URL object in-place without reordering remaining params.
 */
export function stripTrackingQueryParams(parsed: URL): boolean {
  const toDelete: string[] = [];
  for (const key of parsed.searchParams.keys()) {
    if (isTrackingQueryParam(key)) {
      toDelete.push(key);
    }
  }
  if (toDelete.length === 0) return false;
  for (const key of toDelete) {
    parsed.searchParams.delete(key);
  }
  return true;
}
