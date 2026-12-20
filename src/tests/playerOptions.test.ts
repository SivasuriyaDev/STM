import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeQualityTier,
  buildQualityOptions,
  selectInitialQualityOption,
  getNextOrientationMode,
  getNextRotationDeg,
  isLandscapeViewport,
  getRotatedLandscapeStageStyle,
  loadStoredAutoRotate,
  saveStoredAutoRotate,
  loadStoredVideoFit,
  saveStoredVideoFit,
  shouldHoldControlsOpen,
  shouldKeepPlayerControlsVisible,
  resolveStageTapShowControls,
  resolveMuteToggleState,
  computeSeekTimeFromRatio,
  computeSkipTargetTime,
} from '../utils/playerOptions.ts';
import { MediaItem } from '../types/index.ts';

function makeVideo(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: overrides.id || 'v1',
    title: overrides.title || 'Sample',
    sourceUrl: 'https://example.org/',
    streamUrl: overrides.streamUrl || 'https://cdn.example.org/video.mp4',
    mediaType: 'video',
    format: overrides.format || 'mp4',
    duration: 120,
    durationFormatted: '2:00',
    thumbnail: '',
    category: 'Movies & Features',
    tags: [],
    extractedAt: new Date().toISOString(),
    verifiedSafe: true,
    playMode: overrides.playMode || 'direct',
    securityChecks: {
      ssrfClean: true,
      noXss: true,
      validProtocol: true,
      mimeVerified: true,
    },
    ...overrides,
  };
}

test('normalizeQualityTier detects 4K, 2K, 1080p, 720p, 480p, and 360p accurately', () => {
  assert.equal(normalizeQualityTier('4K'), '2160p');
  assert.equal(normalizeQualityTier(undefined, 'UHD', 'https://cdn.org/movie_2160p.mp4'), '2160p');
  assert.equal(normalizeQualityTier('1440p'), '1440p');
  assert.equal(normalizeQualityTier('FHD'), '1080p');
  assert.equal(normalizeQualityTier('720p'), '720p');
  assert.equal(normalizeQualityTier('480p'), '480p');
  assert.equal(normalizeQualityTier(undefined, undefined, 'https://cdn.org/clip_360p.mp4'), '360p');
  assert.equal(normalizeQualityTier('HD'), null);
});

test('buildQualityOptions exposes full menu up to 4K while marking only real safe streams available', () => {
  const v4k = makeVideo({ id: '4k', resolution: '4K', streamUrl: 'https://cdn.org/film_4k.mp4' });
  const v1080 = makeVideo({ id: '1080', resolution: '1080p', streamUrl: 'https://cdn.org/film_1080p.mp4' });
  const v720 = makeVideo({ id: '720', resolution: '720p', streamUrl: 'https://cdn.org/film_720p.mp4' });
  const unsafe = makeVideo({ id: 'bad', resolution: '1440p', streamUrl: 'javascript:alert(1)' });

  const options = buildQualityOptions(v1080, [v4k, v720, unsafe]);
  assert.deepEqual(
    options.map((o) => o.tier),
    ['auto', '2160p', '1440p', '1080p', '720p', '480p', '360p']
  );

  assert.equal(options.find((o) => o.tier === '2160p')?.available, true);
  assert.equal(options.find((o) => o.tier === '1440p')?.available, false); // unsafe rejected
  assert.equal(options.find((o) => o.tier === '1080p')?.available, true);
  assert.equal(options.find((o) => o.tier === '720p')?.available, true);
  assert.equal(options.find((o) => o.tier === '480p')?.available, false);
  assert.equal(options.find((o) => o.tier === 'auto')?.streamUrl, 'https://cdn.org/film_4k.mp4');

  assert.equal(selectInitialQualityOption(options, 'auto').tier, '2160p');
  assert.equal(selectInitialQualityOption(options, '1080p').tier, '1080p');
  assert.equal(selectInitialQualityOption(options, '1440p').tier, '1080p');
  assert.equal(selectInitialQualityOption(options, '360p').tier, '720p');
});

test('orientation and rotation cycle helpers step through every mode cleanly', () => {
  assert.equal(getNextOrientationMode('auto'), 'landscape');
  assert.equal(getNextOrientationMode('landscape'), 'portrait');
  assert.equal(getNextOrientationMode('portrait'), 'auto');

  assert.equal(getNextRotationDeg(0), 90);
  assert.equal(getNextRotationDeg(90), 180);
  assert.equal(getNextRotationDeg(180), 270);
  assert.equal(getNextRotationDeg(270), 0);
});

test('isLandscapeViewport and getRotatedLandscapeStageStyle produce exact viewport geometry', () => {
  assert.equal(isLandscapeViewport(844, 390), true);
  assert.equal(isLandscapeViewport(390, 844), false);
  assert.equal(isLandscapeViewport(800, 800), false);
  assert.equal(isLandscapeViewport(0, 844), false);
  assert.equal(isLandscapeViewport(NaN, 390), false);

  assert.equal(getRotatedLandscapeStageStyle(false), undefined);
  assert.deepEqual(getRotatedLandscapeStageStyle(true), {
    position: 'fixed',
    top: '50%',
    left: '50%',
    width: '100dvh',
    height: '100vw',
    transform: 'translate(-50%, -50%) rotate(90deg)',
    zIndex: 90,
  });
});

test('auto-rotate and video fit storage helpers persist values and fall back safely', () => {
  const store = new Map<string, string>();
  const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, String(v));
      },
    },
  });

  try {
    assert.equal(loadStoredAutoRotate(), true);
    saveStoredAutoRotate(false);
    assert.equal(loadStoredAutoRotate(), false);
    saveStoredAutoRotate(true);
    assert.equal(loadStoredAutoRotate(), true);

    assert.equal(loadStoredVideoFit(), 'contain');
    saveStoredVideoFit('cover');
    assert.equal(loadStoredVideoFit(), 'cover');
    store.set('securestream_video_fit_v1', 'invalid');
    assert.equal(loadStoredVideoFit(), 'contain');
  } finally {
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: prevStorage,
    });
  }
});

test('shouldHoldControlsOpen and shouldKeepPlayerControlsVisible keep controls accessible while hovering, seeking, or viewing drawers', () => {
  assert.equal(
    shouldHoldControlsOpen({
      isPlaying: true,
      showSettingsMenu: false,
      showQueue: false,
      showDrmPanel: false,
      isSeeking: false,
      isControlBarHovered: false,
    }),
    false
  );

  assert.equal(
    shouldHoldControlsOpen({
      isPlaying: true,
      showSettingsMenu: false,
      showQueue: true,
      showDrmPanel: false,
      isSeeking: false,
      isControlBarHovered: false,
    }),
    true
  );

  assert.equal(
    shouldKeepPlayerControlsVisible({
      showControls: false,
      isPlaying: true,
      playbackStatus: 'ready',
      showSettingsMenu: false,
      showQueue: false,
      showDrmPanel: false,
      isSeeking: true,
      isControlBarHovered: false,
    }),
    true
  );

  assert.equal(
    shouldKeepPlayerControlsVisible({
      showControls: false,
      isPlaying: true,
      playbackStatus: 'ready',
      showSettingsMenu: false,
      showQueue: false,
      showDrmPanel: false,
      isSeeking: false,
      isControlBarHovered: true,
    }),
    true
  );
});

test('resolveStageTapShowControls prevents synthetic pointermove from cancelling tap-to-reveal controls', () => {
  assert.equal(
    resolveStageTapShowControls({ controlsVisibleBeforeTap: false, revealedByHoverJustNow: false }),
    true
  );
  assert.equal(
    resolveStageTapShowControls({ controlsVisibleBeforeTap: true, revealedByHoverJustNow: true }),
    true
  );
  assert.equal(
    resolveStageTapShowControls({ controlsVisibleBeforeTap: true, revealedByHoverJustNow: false }),
    false
  );
});

test('resolveMuteToggleState restores non-zero volume on unmute and safe seek helpers clamp durations', () => {
  assert.deepEqual(resolveMuteToggleState(false, 0.7, 0.7), { nextMuted: true, nextVolume: 0.7 });
  assert.deepEqual(resolveMuteToggleState(true, 0, 0.65), { nextMuted: false, nextVolume: 0.65 });
  assert.deepEqual(resolveMuteToggleState(true, 0, 0), { nextMuted: false, nextVolume: 0.8 });

  assert.equal(computeSeekTimeFromRatio(0.5, 120), 60);
  assert.equal(computeSeekTimeFromRatio(1.5, 120), 120);
  assert.equal(computeSeekTimeFromRatio(-0.2, 120), 0);
  assert.equal(computeSeekTimeFromRatio(0.5, Infinity, 200), 100);
  assert.equal(computeSeekTimeFromRatio(0.5, NaN, 0), null);

  assert.equal(computeSkipTargetTime(15, -10, 120), 5);
  assert.equal(computeSkipTargetTime(5, -10, 120), 0);
  assert.equal(computeSkipTargetTime(115, 10, 120), 120);
});

