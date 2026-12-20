import { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl } from './safeUrl.ts';

export type QualityTier = 'auto' | '2160p' | '1440p' | '1080p' | '720p' | '480p' | '360p';
export type OrientationMode = 'auto' | 'landscape' | 'portrait';

export const PREFERRED_QUALITY_STORAGE_KEY = 'securestream_preferred_quality_v1';

export interface QualityTierMeta {
  tier: QualityTier;
  label: string;
  shortLabel: string;
  rank: number;
}

export const QUALITY_TIERS: QualityTierMeta[] = [
  { tier: 'auto', label: 'Auto (Best available)', shortLabel: 'Auto', rank: 999 },
  { tier: '2160p', label: '4K UHD (2160p)', shortLabel: '4K', rank: 2160 },
  { tier: '1440p', label: '2K QHD (1440p)', shortLabel: '2K', rank: 1440 },
  { tier: '1080p', label: 'Full HD (1080p)', shortLabel: '1080p', rank: 1080 },
  { tier: '720p', label: 'HD (720p)', shortLabel: '720p', rank: 720 },
  { tier: '480p', label: 'SD (480p)', shortLabel: '480p', rank: 480 },
  { tier: '360p', label: 'Data Saver (360p)', shortLabel: '360p', rank: 360 },
];

export interface ResolvedQualityOption {
  tier: QualityTier;
  label: string;
  shortLabel: string;
  rank: number;
  available: boolean;
  streamUrl?: string;
  format?: string;
  item?: MediaItem;
}

export function normalizeQualityTier(resolution?: string, qualityLabel?: string, url?: string): Exclude<QualityTier, 'auto'> | null {
  const combined = `${qualityLabel || ''} ${resolution || ''} ${url || ''}`.toLowerCase();
  const has = (pattern: string) => new RegExp(`(?:^|[^a-z0-9])(?:${pattern})(?:[^a-z0-9]|$)`).test(combined);
  if (has('4k|uhd|2160p?|3840x2160')) return '2160p';
  if (has('2k|qhd|1440p?|2560x1440')) return '1440p';
  if (has('fhd|full[\\s_-]*hd|1080p?|1920x1080')) return '1080p';
  if (has('720p?|1280x720')) return '720p';
  if (has('480p?|sd|854x480')) return '480p';
  if (has('360p?|240p?|640x360')) return '360p';
  return null;
}

export function isValidQualityTier(value: unknown): value is QualityTier {
  return QUALITY_TIERS.some((t) => t.tier === value);
}

function rankVariant(item: MediaItem): number {
  let score = 0;
  if (item.playMode !== 'external') score += 20;
  if (item.verificationStatus === 'verified') score += 10;
  if (item.format === 'mp4') score += 5;
  if (item.format === 'hls' || item.format === 'dash') score += 4;
  return score;
}

/**
 * Builds the full quality menu up to 4K UHD (2160p).
 * Real playable variants are marked `available: true` with safe http/https URLs;
 * missing source resolutions are honestly marked `available: false` (never fake-upscaled).
 */
export function buildQualityOptions(media: MediaItem, extraVariants: MediaItem[] = []): ResolvedQualityOption[] {
  const candidates: MediaItem[] = [
    ...(Array.isArray(media.qualityVariants) ? media.qualityVariants : []),
    ...extraVariants,
    media,
  ].filter((item) => item && item.mediaType === 'video' && item.playMode !== 'external' && Boolean(getSafeMediaUrl(item.streamUrl)));

  const bestByTier = new Map<Exclude<QualityTier, 'auto'>, MediaItem>();
  let fallbackAutoItem: MediaItem | undefined =
    media.playMode !== 'external' && getSafeMediaUrl(media.streamUrl) ? media : candidates[0];

  for (const item of candidates) {
    const safeUrl = getSafeMediaUrl(item.streamUrl);
    if (!safeUrl) continue;
    const tier = normalizeQualityTier(item.resolution, item.qualityLabel, safeUrl);
    if (!tier) {
      if (!fallbackAutoItem || rankVariant(item) > rankVariant(fallbackAutoItem)) {
        fallbackAutoItem = item;
      }
      continue;
    }
    const existing = bestByTier.get(tier);
    if (!existing || rankVariant(item) > rankVariant(existing)) {
      bestByTier.set(tier, item);
    }
  }

  // Determine the highest available tier for Auto playback
  let highestAvailableItem: MediaItem | undefined;
  for (const meta of QUALITY_TIERS) {
    if (meta.tier === 'auto') continue;
    const found = bestByTier.get(meta.tier);
    if (found) {
      highestAvailableItem = found;
      break;
    }
  }
  const autoItem = highestAvailableItem || fallbackAutoItem;

  return QUALITY_TIERS.map((meta) => {
    if (meta.tier === 'auto') {
      return {
        ...meta,
        available: Boolean(autoItem && getSafeMediaUrl(autoItem.streamUrl)),
        streamUrl: autoItem ? getSafeMediaUrl(autoItem.streamUrl) : undefined,
        format: autoItem?.format,
        item: autoItem,
      };
    }
    const matched = bestByTier.get(meta.tier);
    return {
      ...meta,
      available: Boolean(matched),
      streamUrl: matched ? getSafeMediaUrl(matched.streamUrl) : undefined,
      format: matched?.format,
      item: matched,
    };
  });
}

/**
 * Selects the best available quality option that does not exceed the user's preferred tier.
 * Defaults to highest available when preference is 'auto' or no lower tier exists.
 */
export function selectInitialQualityOption(
  options: ResolvedQualityOption[],
  preferred: QualityTier
): ResolvedQualityOption {
  const autoOpt = options.find((o) => o.tier === 'auto') || options[0];
  const availableSpecific = options.filter((o) => o.tier !== 'auto' && o.available);
  if (availableSpecific.length === 0) return autoOpt;

  if (preferred === 'auto') {
    return availableSpecific[0];
  }

  const prefRank = QUALITY_TIERS.find((t) => t.tier === preferred)?.rank ?? 999;
  const exact = availableSpecific.find((o) => o.tier === preferred);
  if (exact) return exact;

  const atOrBelow = availableSpecific.find((o) => o.rank <= prefRank);
  return atOrBelow || availableSpecific[availableSpecific.length - 1];
}

export function getNextOrientationMode(current: OrientationMode): OrientationMode {
  if (current === 'auto') return 'landscape';
  if (current === 'landscape') return 'portrait';
  return 'auto';
}

export function getNextRotationDeg(current: number): 0 | 90 | 180 | 270 {
  const norm = ((Math.round(current / 90) * 90) % 360 + 360) % 360;
  if (norm === 0) return 90;
  if (norm === 90) return 180;
  if (norm === 180) return 270;
  return 0;
}

export type VideoFitMode = 'contain' | 'cover';

export const AUTO_ROTATE_STORAGE_KEY = 'securestream_auto_rotate_v1';
export const VIDEO_FIT_STORAGE_KEY = 'securestream_video_fit_v1';

export function loadStoredAutoRotate(): boolean {
  try {
    const raw = localStorage.getItem(AUTO_ROTATE_STORAGE_KEY);
    if (raw === 'false' || raw === '0') return false;
    if (raw === 'true' || raw === '1') return true;
  } catch {
    // Ignore storage errors
  }
  return true;
}

export function saveStoredAutoRotate(enabled: boolean): void {
  try {
    localStorage.setItem(AUTO_ROTATE_STORAGE_KEY, enabled ? 'true' : 'false');
  } catch {
    // Ignore storage errors
  }
}

export function loadStoredVideoFit(): VideoFitMode {
  try {
    const raw = localStorage.getItem(VIDEO_FIT_STORAGE_KEY);
    if (raw === 'contain' || raw === 'cover') return raw;
  } catch {
    // Ignore storage errors
  }
  return 'contain';
}

export function saveStoredVideoFit(mode: VideoFitMode): void {
  try {
    localStorage.setItem(VIDEO_FIT_STORAGE_KEY, mode);
  } catch {
    // Ignore storage errors
  }
}

export function isLandscapeViewport(width: number, height: number): boolean {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) return false;
  return width > height;
}

export interface RotatedStageStyle {
  position: 'fixed';
  top: string;
  left: string;
  width: string;
  height: string;
  transform: string;
  zIndex: number;
}

/**
 * Returns full-viewport 90°-rotated container geometry so mobile users in portrait-locked browsers/WebViews
 * still get true horizontal edge-to-edge video playback with aligned overlay controls.
 */
export function getRotatedLandscapeStageStyle(active: boolean): RotatedStageStyle | undefined {
  if (!active) return undefined;
  return {
    position: 'fixed',
    top: '50%',
    left: '50%',
    width: '100dvh',
    height: '100vw',
    transform: 'translate(-50%, -50%) rotate(90deg)',
    zIndex: 90,
  };
}

export interface PlayerControlVisibilityParams {
  showControls: boolean;
  isPlaying: boolean;
  playbackStatus: 'idle' | 'loading' | 'ready' | 'retrying' | 'error';
  showSettingsMenu: boolean;
  showQueue: boolean;
  showDrmPanel: boolean;
  isSeeking: boolean;
  isControlBarHovered: boolean;
}

export function shouldHoldControlsOpen(params: Omit<PlayerControlVisibilityParams, 'showControls' | 'playbackStatus'> & { isPlaying: boolean; playbackStatus?: PlayerControlVisibilityParams['playbackStatus'] }): boolean {
  if (!params.isPlaying) return true;
  if (params.showSettingsMenu || params.showQueue || params.showDrmPanel) return true;
  if (params.isSeeking || params.isControlBarHovered) return true;
  if (params.playbackStatus === 'error') return true;
  return false;
}

export function shouldKeepPlayerControlsVisible(params: PlayerControlVisibilityParams): boolean {
  if (params.showControls) return true;
  return shouldHoldControlsOpen(params);
}

/**
 * Prevents synthetic mousemove/pointermove events right before a tap/click from flipping
 * freshly revealed controls straight back to hidden.
 */
export function resolveStageTapShowControls(params: {
  controlsVisibleBeforeTap: boolean;
  revealedByHoverJustNow: boolean;
}): boolean {
  if (!params.controlsVisibleBeforeTap) return true;
  if (params.revealedByHoverJustNow) return true;
  return false;
}

export function resolveMuteToggleState(
  isMuted: boolean,
  currentVolume: number,
  lastNonZeroVolume = 0.8
): { nextMuted: boolean; nextVolume: number } {
  const safeLast = Number.isFinite(lastNonZeroVolume) && lastNonZeroVolume > 0 ? Math.min(1, lastNonZeroVolume) : 0.8;
  const safeCurrent = Number.isFinite(currentVolume) ? Math.max(0, Math.min(1, currentVolume)) : 0;
  if (!isMuted && safeCurrent > 0) {
    return { nextMuted: true, nextVolume: safeCurrent };
  }
  return {
    nextMuted: false,
    nextVolume: safeCurrent > 0 ? safeCurrent : safeLast,
  };
}

export function computeSeekTimeFromRatio(
  ratio: number,
  mediaDuration: number,
  fallbackDuration = 0
): number | null {
  const maxDur =
    Number.isFinite(mediaDuration) && mediaDuration > 0
      ? mediaDuration
      : Number.isFinite(fallbackDuration) && fallbackDuration > 0
      ? fallbackDuration
      : 0;
  if (maxDur <= 0 || !Number.isFinite(ratio)) return null;
  const clamped = Math.max(0, Math.min(1, ratio));
  return clamped * maxDur;
}

export function computeSkipTargetTime(
  currentTime: number,
  deltaSeconds: number,
  mediaDuration: number,
  fallbackDuration = 0
): number {
  const safeCurrent = Number.isFinite(currentTime) && currentTime >= 0 ? currentTime : 0;
  const maxDur =
    Number.isFinite(mediaDuration) && mediaDuration > 0
      ? mediaDuration
      : Number.isFinite(fallbackDuration) && fallbackDuration > 0
      ? fallbackDuration
      : 0;
  if (maxDur <= 0) return Math.max(0, safeCurrent + deltaSeconds);
  return Math.max(0, Math.min(safeCurrent + deltaSeconds, maxDur));
}
