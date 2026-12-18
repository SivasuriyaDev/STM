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

