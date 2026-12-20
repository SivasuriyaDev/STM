import { CategoryShelf, MediaItem, OttCategoryHub, ShelfKind } from '../types/index.ts';

export const OTT_HUB_LABELS: Record<OttCategoryHub, string> = {
  shows: 'TV Shows & Serials',
  movies: 'Movies',
  free: 'Free & FREE5',
  sports: 'Sports & Live',
  specials: 'Specials & Originals',
  anime: 'Anime & Kids',
  news: 'News & Bulletins',
  shorts: 'Shorts & Clips',
  documentaries: 'Documentaries',
  music: 'Music & Audio',
  channels: 'Channels & More',
};

export const OTT_HUB_ORDER: OttCategoryHub[] = [
  'shows',
  'movies',
  'free',
  'sports',
  'specials',
  'anime',
  'news',
  'shorts',
  'documentaries',
  'music',
  'channels',
];

const CHANNEL_BRAND_RE =
  /\b(?:tv|channel|channels|network|star\s*plus|star\s*vijay|vijay\s*tv|sun\s*tv|zee\s*(?:5|tamil|tv|telugu|bangla|marathi|kannada|keralam|news|cinema|anmol|punjabi|studio|cafe|action|classic|bollywood|yuva|talkies|sarthak)|and\s*tv|&tv|wion|star\s*(?:maa|bharat|jalsha|pravah|suvarna|sports|world)|asianet|colors|sony\s*(?:tv|sab|max)|kalaignar|polimer|jaya\s*tv|gemini|udaya|etv|disney\+?|marvel|pixar|hbo|peacock|showtime|nat\s*geo|national\s*geographic|espn|fox)\b/i;

const CURATED_SHELF_RE =
  /^(?:latest(?:\s+videos|\s+episodes|\s+releases)?|trending(?:\s+now)?|popular(?:\s+today)?|featured(?:\s+videos)?|new\s+releases|top\s+picks|recommended|recent(?:\s+videos)?|all\s+videos|uncategorized)$/i;

const PURE_HUB_NAME_RE =
  /^(?:tv\s*shows?(?:\s*&\s*serials)?|shows?|serials?|web\s*series|before\s*tv|movies?(?:\s*&\s*features)?|films?|free(?:5)?(?:\s+(?:shows?|movies?))?|sports?(?:\s*&\s*live)?|live\s*(?:tv|sports?|news)|global\s*channels?|news(?:\s*&\s*bulletins?)?|specials?|originals?|zee5\s*originals?|anime(?:\s*&\s*kids)?|kids|shorts?(?:\s*&\s*clips)?|trailers?(?:\s*&\s*teasers)?|documentar(?:y|ies)|music(?:\s*&\s*audio)?)$/i;

const LANGUAGE_RULES: Array<{ language: string; re: RegExp }> = [
  {
    language: 'Tamil',
    re: /\b(?:tamil|kollywood|vijay\s*tv|star\s*vijay|sun\s*tv|zee\s*tamil|kalaignar|polimer|jaya\s*tv|tamildhool)\b/i,
  },
  {
    language: 'Hindi',
    re: /\b(?:hindi|bollywood|star\s*plus|starplus|star\s*bharat|colors\s*tv|sony\s*(?:tv|sab)|zee\s*(?:tv|cinema|anmol|bollywood)|and\s*tv|&tv)\b/i,
  },
  {
    language: 'Telugu',
    re: /\b(?:telugu|tollywood|star\s*maa|etv\s*telugu|zee\s*telugu|gemini\s*tv)\b/i,
  },
  {
    language: 'Malayalam',
    re: /\b(?:malayalam|mollywood|asianet|mazhavil|surya\s*tv|zee\s*keralam)\b/i,
  },
  {
    language: 'Kannada',
    re: /\b(?:kannada|sandalwood|star\s*suvarna|colors\s*kannada|zee\s*kannada|udaya\s*tv)\b/i,
  },
  {
    language: 'Bengali',
    re: /\b(?:bengali|bangla|star\s*jalsha|zee\s*bangla)\b/i,
  },
  {
    language: 'Marathi',
    re: /\b(?:marathi|star\s*pravah|zee\s*(?:marathi|yuva|talkies))\b/i,
  },
  { language: 'Punjabi', re: /\b(?:punjabi|zee\s*punjabi)\b/i },
  { language: 'Gujarati', re: /\bgujarati\b/i },
  { language: 'Bhojpuri', re: /\bbhojpuri\b/i },
  { language: 'Odia', re: /\b(?:odia|oriya|zee\s*sarthak)\b/i },
  { language: 'English', re: /\b(?:english|hollywood|star\s*world|hbo|peacock|showtime)\b/i },
  { language: 'Korean', re: /\b(?:korean|k-?drama|kdrama)\b/i },
  { language: 'Japanese', re: /\b(?:japanese|j-?drama)\b/i },
];

const GENRE_RULES: Array<{ genre: string; re: RegExp }> = [
  { genre: 'Drama', re: /\b(?:drama|serial|serials|soap|family\s*drama|melodrama)\b/i },
  { genre: 'Action', re: /\b(?:action|martial\s*arts|combat|superhero|adventure|stunt)\b/i },
  { genre: 'Comedy', re: /\b(?:comedy|sitcom|stand[-\s]?up|humor|funny|parody|satire)\b/i },
  { genre: 'Thriller', re: /\b(?:thriller|suspense|mystery|horror|psychological)\b/i },
  { genre: 'Crime', re: /\b(?:crime|detective|investigation|police|mafia|gangster)\b/i },
  { genre: 'Romance', re: /\b(?:romance|romantic|love\s*story)\b/i },
  { genre: 'Sci-Fi', re: /\b(?:sci[-\s]?fi|scifi|cyberpunk|space|futuristic|fantasy|vfx)\b/i },
  { genre: 'Reality', re: /\b(?:reality|bigg\s*boss|big\s*boss|talent\s*show|game\s*show|cooku|super\s*singer|dance\s*show)\b/i },
  { genre: 'Family', re: /\b(?:family|kids|children)\b/i },
  { genre: 'Devotional', re: /\b(?:devotional|bhakti|spiritual|temple)\b/i },
  { genre: 'News', re: /\b(?:news|bulletin|headlines|debate|talk\s*show)\b/i },
];

const NEWS_HUB_RE =
  /\b(?:news|live\s*news|breaking\s*news|wion|zee\s*news|bulletins?|headlines|top\s*news|latest\s*news|business\s*news|world\s*news)\b/i;
const FREE_HUB_RE =
  /(?:^|[\s/])(?:free\s*5|free5)(?:$|[\s/?#])|\bfree\s*(?:shows?|movies?|videos?|originals?|tv|tier|episodes?|content)\b|\b(?:ad[-\s]?supported|watch\s*free)\b|^(?:free)(?:\s+https?:\/\/|\s*\/|$)/i;
const SPORTS_HUB_RE =
  /\b(?:sports?|live\s*(?:match|sports?|tv|cricket|football)|cricket|ipl|football|soccer|premier\s*league|kabaddi|tennis|badminton|f1|formula\s*1|ufc|wrestling|championship|tournament|star\s*sports|espn)\b/i;
const ANIME_HUB_RE =
  /\b(?:anime|donghua|animation|animated|cartoon|kids|children|pixar|manga|ova|ona)\b/i;
const SPECIALS_HUB_RE =
  /\b(?:specials?|originals?|hotstar\s*specials|zee5\s*originals|exclusive|web\s*originals|curated\s*originals)\b/i;
const SHORTS_HUB_RE =
  /\b(?:shorts?|clips?|tadka|reels?|micro[-\s]?shows?|trailers?|teasers?|promos?|sneak\s*peek|highlights?)\b/i;
const MUSIC_HUB_RE =
  /\b(?:music|songs?|audio|soundtrack|ost|concert|melody|remix|lofi|beats?|podcast)\b/i;
const DOCS_HUB_RE =
  /\b(?:documentar(?:y|ies)|nat\s*geo|national\s*geographic|wildlife|nature|history|science|tech|technology|tutorial|conference|biography)\b/i;
const MOVIES_HUB_RE =
  /\b(?:movies?|films?|cinema|bollywood|kollywood|tollywood|mollywood|hollywood|blockbuster|feature\s*films?)\b/i;
const SHOWS_HUB_RE =
  /\b(?:tv\s*shows?|before\s*tv|shows?|serials?|episodes?|seasons?|web\s*series|series|catch[-\s]?up|daily\s*shows?|soap)\b/i;

function matchLanguagesInText(text: string): string | undefined {
  if (!text) return undefined;
  for (const rule of LANGUAGE_RULES) {
    if (rule.re.test(text)) return rule.language;
  }
  return undefined;
}

export function detectShelfLanguage(name: string, url = '', items: MediaItem[] = []): string | undefined {
  const directMatch = matchLanguagesInText(`${name} ${url}`);
  if (directMatch) return directMatch;

  if (items.length === 0) return undefined;
  const counts = new Map<string, number>();
  for (const item of items.slice(0, 40)) {
    const text = [
      item.title,
      item.siteCategory,
      ...(item.siteCategories || []),
      ...(item.tags || []),
      item.detailPageUrl,
      item.sourceUrl,
    ]
      .filter(Boolean)
      .join(' ');
    const found = matchLanguagesInText(text);
    if (found) counts.set(found, (counts.get(found) || 0) + 1);
  }

  let bestLang: string | undefined;
  let bestCount = 0;
  for (const [lang, count] of counts.entries()) {
    if (count > bestCount) {
      bestCount = count;
      bestLang = lang;
    }
  }
  if (bestLang && (bestCount >= 2 || bestCount / Math.min(items.length, 40) >= 0.35)) {
    return bestLang;
  }
  return undefined;
}

export function detectShelfGenres(name: string, url = '', items: MediaItem[] = []): string[] {
  const counts = new Map<string, number>();
  const shelfText = `${name} ${url}`;
  for (const rule of GENRE_RULES) {
    if (rule.re.test(shelfText)) {
      counts.set(rule.genre, (counts.get(rule.genre) || 0) + 5);
    }
  }

  for (const item of items.slice(0, 35)) {
    const itemText = [
      item.title,
      item.description,
      item.siteCategory,
      ...(item.tags || []),
    ]
      .filter(Boolean)
      .join(' ');
    for (const rule of GENRE_RULES) {
      if (rule.re.test(itemText)) {
        counts.set(rule.genre, (counts.get(rule.genre) || 0) + 1);
      }
    }
  }

  const minScore = items.length <= 1 ? 1 : 2;
  return Array.from(counts.entries())
    .filter(([, score]) => score >= minScore)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 3)
    .map(([genre]) => genre);
}

function classifyHubFromText(text: string): OttCategoryHub | undefined {
  if (!text) return undefined;
  if (NEWS_HUB_RE.test(text)) return 'news';
  if (FREE_HUB_RE.test(text.trim())) return 'free';
  if (SPORTS_HUB_RE.test(text)) return 'sports';
  if (SPECIALS_HUB_RE.test(text)) return 'specials';
  if (ANIME_HUB_RE.test(text)) return 'anime';
  if (SHORTS_HUB_RE.test(text)) return 'shorts';
  if (MUSIC_HUB_RE.test(text)) return 'music';
  if (DOCS_HUB_RE.test(text)) return 'documentaries';
  if (MOVIES_HUB_RE.test(text)) return 'movies';
  if (SHOWS_HUB_RE.test(text) || CHANNEL_BRAND_RE.test(text)) return 'shows';
  return undefined;
}

function classifyHubFromItems(items: MediaItem[]): OttCategoryHub | undefined {
  if (items.length === 0) return undefined;
  const counts = new Map<OttCategoryHub, number>();
  const bump = (hub: OttCategoryHub, weight = 1) => {
    counts.set(hub, (counts.get(hub) || 0) + weight);
  };

  let episodeItems = 0;
  for (const item of items) {
    if (item.episodeNumber !== undefined || item.seasonNumber !== undefined || item.seriesKey) {
      episodeItems++;
      bump('shows', 1.2);
    }
    switch (item.category) {
      case 'Live & Sports':
        bump('sports');
        break;
      case 'Anime & Animation':
        bump('anime');
        break;
      case 'Trailers & Teasers':
      case 'Shorts & Clips':
        bump('shorts');
        break;
      case 'Music & Audio':
        bump('music');
        break;
      case 'Documentaries & Tech':
        bump('documentaries');
        break;
      case 'TV & Web Series':
        bump('shows');
        break;
      case 'Action & Sci-Fi':
      case 'Movies & Features':
        bump('movies');
        break;
    }
  }

  if (episodeItems >= Math.ceil(items.length * 0.45)) {
    return 'shows';
  }

  let best: OttCategoryHub | undefined;
  let bestScore = 0;
  for (const [hub, score] of counts.entries()) {
    if (score > bestScore) {
      bestScore = score;
      best = hub;
    }
  }
  return best;
}

export function detectShelfKind(name: string): ShelfKind {
  const clean = (name || '').trim();
  if (CURATED_SHELF_RE.test(clean)) return 'curated';
  if (PURE_HUB_NAME_RE.test(clean)) return 'hub';
  if (CHANNEL_BRAND_RE.test(clean)) return 'channel';
  return 'collection';
}

export function classifyCategoryShelf(shelf: CategoryShelf): CategoryShelf {
  const directHub = classifyHubFromText(`${shelf.name} ${shelf.url}`);
  const itemHub = classifyHubFromItems(shelf.items);
  const shelfKind = detectShelfKind(shelf.name);
  const hub: OttCategoryHub = directHub || itemHub || (shelfKind === 'channel' ? 'channels' : 'movies');
  const language = detectShelfLanguage(shelf.name, shelf.url, shelf.items);
  const genres = detectShelfGenres(shelf.name, shelf.url, shelf.items);

  return {
    ...shelf,
    hub,
    hubLabel: OTT_HUB_LABELS[hub],
    language,
    genres,
    shelfKind,
  };
}

export function compareCategoryShelves(a: CategoryShelf, b: CategoryShelf): number {
  const tierOf = (s: CategoryShelf): number => {
    const kind = s.shelfKind || detectShelfKind(s.name);
    if (kind === 'hub') return 0;
    if (kind === 'channel') return 1;
    if (kind === 'collection') return 2;
    return 3; // curated generic ("Latest", "Trending", "Uncategorized") after specific hubs/channels
  };

  const tierDiff = tierOf(a) - tierOf(b);
  if (tierDiff !== 0) return tierDiff;

  if (b.items.length !== a.items.length) return b.items.length - a.items.length;

  const hubRankA = a.hub ? OTT_HUB_ORDER.indexOf(a.hub) : 99;
  const hubRankB = b.hub ? OTT_HUB_ORDER.indexOf(b.hub) : 99;
  if (hubRankA !== hubRankB) return hubRankA - hubRankB;

  return a.name.localeCompare(b.name);
}

export interface CategoryFacetSummary {
  hubs: Array<{ id: OttCategoryHub; label: string; count: number }>;
  languages: Array<{ name: string; count: number }>;
  genres: Array<{ name: string; count: number }>;
}

export function extractCategoryFacets(shelves: CategoryShelf[]): CategoryFacetSummary {
  const hubCounts = new Map<OttCategoryHub, number>();
  const langCounts = new Map<string, number>();
  const genreCounts = new Map<string, number>();

  for (const shelf of shelves) {
    const classified = shelf.hub ? shelf : classifyCategoryShelf(shelf);
    if (classified.hub) {
      hubCounts.set(classified.hub, (hubCounts.get(classified.hub) || 0) + 1);
    }
    if (classified.language) {
      langCounts.set(classified.language, (langCounts.get(classified.language) || 0) + 1);
    }
    for (const g of classified.genres || []) {
      genreCounts.set(g, (genreCounts.get(g) || 0) + 1);
    }
  }

  const hubs = OTT_HUB_ORDER.filter((id) => hubCounts.has(id)).map((id) => ({
    id,
    label: OTT_HUB_LABELS[id],
    count: hubCounts.get(id)!,
  }));

  const languages = Array.from(langCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([name, count]) => ({ name, count }));

  const genres = Array.from(genreCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([name, count]) => ({ name, count }));

  return { hubs, languages, genres };
}

export interface CategoryFacetFilter {
  hub?: OttCategoryHub | 'all';
  language?: string;
  genre?: string;
  query?: string;
}

export function filterCategoryShelves(
  shelves: CategoryShelf[],
  filter: CategoryFacetFilter
): CategoryShelf[] {
  const targetHub = filter.hub && filter.hub !== 'all' ? filter.hub : null;
  const targetLang = filter.language && filter.language !== 'all' ? filter.language.toLowerCase() : null;
  const targetGenre = filter.genre && filter.genre !== 'all' ? filter.genre.toLowerCase() : null;
  const q = (filter.query || '').trim().toLowerCase();

  return shelves.filter((rawShelf) => {
    const shelf = rawShelf.hub ? rawShelf : classifyCategoryShelf(rawShelf);
    if (targetHub && shelf.hub !== targetHub) return false;
    if (targetLang && (shelf.language || '').toLowerCase() !== targetLang) return false;
    if (targetGenre && !(shelf.genres || []).some((g) => g.toLowerCase() === targetGenre)) return false;
    if (q) {
      const matchName = shelf.name.toLowerCase().includes(q);
      const matchMeta =
        (shelf.hubLabel || '').toLowerCase().includes(q) ||
        (shelf.language || '').toLowerCase().includes(q) ||
        (shelf.genres || []).some((g) => g.toLowerCase().includes(q)) ||
        (shelf.sourceName || '').toLowerCase().includes(q);
      const matchItem = shelf.items.some((item) => item.title.toLowerCase().includes(q));
      if (!matchName && !matchMeta && !matchItem) return false;
    }
    return true;
  });
}
