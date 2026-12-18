import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normalizeQualityTier,
  buildQualityOptions,
  selectInitialQualityOption,
  getNextOrientationMode,
  getNextRotationDeg,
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
