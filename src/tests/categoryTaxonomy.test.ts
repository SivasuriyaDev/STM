import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyCategoryShelf,
  compareCategoryShelves,
  extractCategoryFacets,
  filterCategoryShelves,
} from '../utils/categoryTaxonomy.ts';
import { extractSiteCategories, classifyExtractedLink } from '../security/htmlSanitizer.ts';
import { CategoryShelf, MediaItem } from '../types/index.ts';

function makeItem(overrides: Partial<MediaItem>): MediaItem {
  return {
    id: overrides.id || 'v1',
    title: overrides.title || 'Sample Video',
    description: overrides.description || '',
    sourceUrl: overrides.sourceUrl || 'https://ott.example.org/',
    streamUrl: overrides.streamUrl || 'https://cdn.example.org/video.mp4',
    mediaType: overrides.mediaType || 'video',
    format: overrides.format || 'mp4',
    duration: overrides.duration ?? 1800,
    durationFormatted: overrides.durationFormatted || '30:00',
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

function makeShelf(overrides: Partial<CategoryShelf>): CategoryShelf {
  return {
    key: overrides.key || 's1::shelf',
    slug: overrides.slug || 'shelf',
    name: overrides.name || 'Shelf',
    url: overrides.url || 'https://ott.example.org/',
    source: overrides.source || 'url',
    sourceId: overrides.sourceId || 's1',
    sourceName: overrides.sourceName || 'OTT Site',
    items: overrides.items || [],
    ...overrides,
  };
}

test('classifyCategoryShelf detects Hotstar-style hubs, channels, languages, and genres accurately', () => {
  const starVijay = classifyCategoryShelf(
    makeShelf({
      name: 'Star Vijay Serials',
      url: 'https://ott.example.org/channels/star-vijay',
      items: [
        makeItem({ id: 'e1', title: 'Pandian Stores Episode 101', category: 'TV & Web Series', episodeNumber: 101 }),
        makeItem({ id: 'e2', title: 'Baakiyalakshmi Drama Episode 102', category: 'TV & Web Series', episodeNumber: 102 }),
      ],
    })
  );
  assert.equal(starVijay.hub, 'shows');
  assert.equal(starVijay.shelfKind, 'channel');
  assert.equal(starVijay.language, 'Tamil');
  assert.ok(starVijay.genres?.includes('Drama'));

  const cricket = classifyCategoryShelf(
    makeShelf({
      name: 'Live Cricket Highlights',
      url: 'https://ott.example.org/sports/cricket',
      items: [makeItem({ id: 'sp1', title: 'IPL Final Match', category: 'Live & Sports' })],
    })
  );
  assert.equal(cricket.hub, 'sports');

  const specials = classifyCategoryShelf(
    makeShelf({
      name: 'Hotstar Specials',
      url: 'https://ott.example.org/specials/originals',
      items: [
        makeItem({ id: 'o1', title: 'Crime Thriller Original 1', description: 'Detective mystery series' }),
        makeItem({ id: 'o2', title: 'Crime Thriller Original 2', description: 'Police investigation' }),
      ],
    })
  );
  assert.equal(specials.hub, 'specials');
  assert.ok(specials.genres?.includes('Crime'));
  assert.ok(specials.genres?.includes('Thriller'));
});

test('compareCategoryShelves ranks core hubs and channel hubs before generic curated rows', () => {
  const curated = classifyCategoryShelf(
    makeShelf({ name: 'Latest Videos', items: [makeItem({ id: '1' }), makeItem({ id: '2' }), makeItem({ id: '3' })] })
  );
  const channel = classifyCategoryShelf(
    makeShelf({ name: 'Sun TV', items: [makeItem({ id: '4' })] })
  );
  const hub = classifyCategoryShelf(
    makeShelf({ name: 'Movies', items: [makeItem({ id: '5' })] })
  );
  const collection = classifyCategoryShelf(
    makeShelf({ name: 'Weekend Action', items: [makeItem({ id: '6' }), makeItem({ id: '7' })] })
  );

  const sorted = [curated, collection, channel, hub].sort(compareCategoryShelves);
  assert.deepEqual(
    sorted.map((s) => s.name),
    ['Movies', 'Sun TV', 'Weekend Action', 'Latest Videos']
  );
});

test('extractCategoryFacets and filterCategoryShelves slice shelves by hub, language, genre, and query', () => {
  const shelves = [
    classifyCategoryShelf(
      makeShelf({
        key: 's1::vijay',
        name: 'Star Vijay',
        items: [makeItem({ id: '1', title: 'Family Drama Ep 1', category: 'TV & Web Series', episodeNumber: 1 })],
      })
    ),
    classifyCategoryShelf(
      makeShelf({
        key: 's1::hindi-movies',
        name: 'Bollywood Movies',
        items: [makeItem({ id: '2', title: 'Action Blockbuster', category: 'Movies & Features' })],
      })
    ),
    classifyCategoryShelf(
      makeShelf({
        key: 's1::sports',
        name: 'Sports',
        items: [makeItem({ id: '3', title: 'Tamil Cricket Match', category: 'Live & Sports' })],
      })
    ),
  ];

  const facets = extractCategoryFacets(shelves);
  assert.deepEqual(
    facets.hubs.map((h) => h.id),
    ['shows', 'movies', 'sports']
  );
  assert.ok(facets.languages.some((l) => l.name === 'Tamil'));
  assert.ok(facets.languages.some((l) => l.name === 'Hindi'));

  const tamilShows = filterCategoryShelves(shelves, { hub: 'shows', language: 'Tamil' });
  assert.deepEqual(tamilShows.map((s) => s.key), ['s1::vijay']);

  const actionHindi = filterCategoryShelves(shelves, { hub: 'movies', language: 'Hindi', genre: 'Action' });
  assert.deepEqual(actionHindi.map((s) => s.key), ['s1::hindi-movies']);

  const queryMatch = filterCategoryShelves(shelves, { query: 'cricket' });
  assert.deepEqual(queryMatch.map((s) => s.key), ['s1::sports']);
});

test('extractSiteCategories and classifyExtractedLink recognize Hotstar-style hub, studio, sports, and language URLs', () => {
  const html = `
    <nav>
      <a href="/in/shows">TV</a>
      <a href="/in/movies">Movies</a>
      <a href="/in/sports/cricket">Cricket</a>
      <a href="/studios/marvel">Marvel</a>
      <a href="/languages/tamil">Tamil</a>
      <a href="/specials/originals">Specials</a>
    </nav>
  `;
  const cats = extractSiteCategories(html, 'https://ott.example.org/in/home');
  const names = cats.map((c) => c.name);
  assert.ok(names.includes('Cricket'));
  assert.ok(names.includes('Marvel'));
  assert.ok(names.includes('Tamil'));
  assert.ok(names.includes('Specials'));

  assert.equal(
    classifyExtractedLink('https://ott.example.org/in/tv-shows', { baseUrl: 'https://ott.example.org/' }),
    'category-link'
  );
  assert.equal(
    classifyExtractedLink('https://ott.example.org/studios/disney', { baseUrl: 'https://ott.example.org/' }),
    'category-link'
  );
  assert.equal(
    classifyExtractedLink('https://ott.example.org/in/star-vijay/pandian-stores-episode-12', { baseUrl: 'https://ott.example.org/' }),
    'video-title'
  );
});
