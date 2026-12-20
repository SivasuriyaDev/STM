import test from 'node:test';
import assert from 'node:assert/strict';
import { validateGitHubUrl, validateScraperConfig } from '../security/githubConfigValidator.ts';
import {
  applyCategoryRulesToItems,
  getEffectiveScraperTimeoutMs,
  isSourceAllowedByConfig,
  loadStoredScraperConfig,
  saveStoredScraperConfig,
  SCRAPER_CONFIG_STORAGE_KEY,
} from '../utils/scraperConfig.ts';
import { MediaItem, ScraperConfig } from '../types/index.ts';

function makeItem(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: overrides.id || 'g1',
    title: overrides.title || 'Sample Video',
    description: overrides.description || '',
    sourceUrl: overrides.sourceUrl || 'https://example.org/',
    streamUrl: overrides.streamUrl || 'https://cdn.example.org/video.mp4',
    mediaType: overrides.mediaType || 'video',
    format: overrides.format || 'mp4',
    duration: overrides.duration ?? 600,
    durationFormatted: overrides.durationFormatted || '10:00',
    thumbnail: overrides.thumbnail || '',
    category: overrides.category || 'Movies & Features',
    tags: overrides.tags || [],
    extractedAt: new Date().toISOString(),
    verifiedSafe: true,
    securityChecks: {
      ssrfClean: true,
      noXss: true,
      validProtocol: true,
      mimeVerified: true,
    },
    ...overrides,
  };
}

test('validateGitHubUrl normalizes blob and raw GitHub config URLs safely', () => {
  const blob = validateGitHubUrl('https://github.com/myorg/configs/blob/main/ott/scraper.json');
  assert.equal(blob.isValid, true);
  assert.equal(blob.normalizedRawUrl, 'https://raw.githubusercontent.com/myorg/configs/main/ott/scraper.json');

  const raw = validateGitHubUrl('https://raw.githubusercontent.com/myorg/configs/main/scraper.json');
  assert.equal(raw.isValid, true);

  assert.equal(validateGitHubUrl('http://github.com/myorg/configs/blob/main/scraper.json').isValid, false);
  assert.equal(validateGitHubUrl('https://github.com/myorg/configs').isValid, false);
});

test('validateScraperConfig accepts all OTT MediaCategory values including TV & Web Series, Anime & Animation, and Live & Sports', () => {
  const json = JSON.stringify({
    name: 'OTT Rule Pack',
    version: '1.1.0',
    description: 'Categorizes shows, anime, and live sports.',
    allowedDomains: ['example.org', 'cdn.example.org'],
    selectors: {
      videoSelector: 'video, source',
      titleSelector: 'h1, title',
    },
    categoryRules: [
      { keyword: 'episode', category: 'TV & Web Series' },
      { keyword: 'anime', category: 'Anime & Animation' },
      { keyword: 'cricket', category: 'Live & Sports' },
    ],
    timeoutMs: 8500,
    rateLimit: 25,
  });

  const result = validateScraperConfig(json);
  assert.equal(result.isValid, true);
  assert.equal(result.sanitizedConfig?.categoryRules?.length, 3);
  assert.equal(result.sanitizedConfig?.timeoutMs, 8500);
});

test('applyCategoryRulesToItems, getEffectiveScraperTimeoutMs, and isSourceAllowedByConfig work accurately', () => {
  const config: ScraperConfig = {
    name: 'Custom Rules',
    version: '2.0.0',
    description: 'Rules',
    allowedDomains: ['ott.example.org'],
    selectors: { videoSelector: 'video' },
    extractors: { srcAttribute: 'src', posterAttribute: 'poster' },
    categoryRules: [
      { keyword: 'cricket', category: 'Live & Sports' },
      { keyword: 'naruto', category: 'Anime & Animation' },
      { keyword: 'ep ', category: 'TV & Web Series' },
    ],
    timeoutMs: 9000,
  };

  const items = [
    makeItem({ id: '1', title: 'IPL Cricket Highlights', category: 'Movies & Features' }),
    makeItem({ id: '2', title: 'Naruto Shippuden', category: 'Movies & Features' }),
    makeItem({ id: '3', title: 'Family Drama Ep 12', category: 'Movies & Features' }),
    makeItem({ id: '4', title: 'Classic Film', category: 'Movies & Features' }),
  ];

  const mapped = applyCategoryRulesToItems(items, config);
  assert.deepEqual(
    mapped.map((i) => i.category),
    ['Live & Sports', 'Anime & Animation', 'TV & Web Series', 'Movies & Features']
  );

  assert.equal(getEffectiveScraperTimeoutMs(config), 9000);
  assert.equal(getEffectiveScraperTimeoutMs({ ...config, timeoutMs: 25000 }), 10000);
  assert.equal(getEffectiveScraperTimeoutMs(null, 5500), 5500);

  assert.equal(isSourceAllowedByConfig('https://www.ott.example.org/home', config), true);
  assert.equal(isSourceAllowedByConfig('https://sub.ott.example.org/watch', config), true);
  assert.equal(isSourceAllowedByConfig('https://other.example.net/', config), false);
  assert.equal(isSourceAllowedByConfig('https://other.example.net/', null), true);
});

test('saveStoredScraperConfig and loadStoredScraperConfig persist and reset cleanly', () => {
  const store = new Map<string, string>();
  const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, String(v));
      },
      removeItem: (k: string) => {
        store.delete(k);
      },
    },
  });

  try {
    assert.equal(loadStoredScraperConfig(), null);
    saveStoredScraperConfig({
      name: 'Saved GitHub Config',
      version: '1.0.2',
      description: 'Persisted rule set',
      selectors: { videoSelector: 'video' },
      extractors: { srcAttribute: 'src', posterAttribute: 'poster' },
      timeoutMs: 7000,
    });
    assert.ok(store.has(SCRAPER_CONFIG_STORAGE_KEY));
    const loaded = loadStoredScraperConfig();
    assert.equal(loaded?.name, 'Saved GitHub Config');
    assert.equal(loaded?.timeoutMs, 7000);

    saveStoredScraperConfig(null);
    assert.equal(loadStoredScraperConfig(), null);
  } finally {
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: prevStorage,
    });
  }
});
