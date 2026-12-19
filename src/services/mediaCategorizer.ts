import { MediaCategory } from '../types/index.ts';

const SERIES_EPISODE_RE = /\b(?:episode|episodes|ep\.?\s*\d+|s\d{1,2}e\d{1,4}|season\s*\d+|web\s*series|tv\s*(?:show|series)|mini[-\s]?series|drama\s*series|chapters?\s*\d+)\b|\/(?:episode|episodes|ep|season|series|web-series|tv-shows?)[\/_-]/i;
const ANIME_RE = /\b(?:anime|donghua|ova|ona|subbed|dubbed|cartoon|animation|animated\s+(?:series|film|movie)|manga)\b/i;
const LIVE_SPORTS_RE = /\b(?:live\s*(?:stream|tv|channel|match|sports?)|iptv|24\/7|broadcast|cricket|football|soccer|tennis|nba|ufc|f1|formula\s*1|championship|highlights\s*live)\b/i;
const MUSIC_AUDIO_RE = /\b(?:music|song|songs|audio|soundtrack|ost|album|concert|symphony|acoustic|remix|lofi|lo-fi|beats?|dj\s+mix|instrumental|melody|vocal|podcast)\b|\.(?:mp3|wav|flac|aac|m4a|opus)(?:[?#]|$)/i;
const TRAILER_RE = /\b(?:trailer|teaser|sneak\s*peek|official\s*preview|first\s*look|promo)\b/i;
const DOC_TECH_RE = /\b(?:documentary|documentaries|tech|technology|nature|wildlife|open\s*source|history|science|tutorial|deep\s*dive|behind\s*the\s*scenes|interview|conference|keynote|lecture)\b/i;
const ACTION_SCIFI_RE = /\b(?:action|sci[-\s]?fi|scifi|space|robot|cyberpunk|vfx|cgi|war|combat|thriller|tears\s*of\s*steel|cosmos|superhero|martial\s*arts|adventure)\b/i;
const SHORT_CLIP_RE = /\b(?:short|shorts|clip|clips|reels|highlight|highlights|scene|snippet|moment)\b/i;

/**
 * Automatically classifies media into OTT categories with series/episode awareness
 * and word-boundary matching so episodes or unrelated titles aren't misclassified.
 */
export function categorizeMedia(
  title: string,
  description = '',
  durationSeconds = 0,
  streamUrl = ''
): MediaCategory {
  const text = `${title} ${description} ${streamUrl}`.toLowerCase();

  // 1. Live & Sports
  if (LIVE_SPORTS_RE.test(text)) {
    return 'Live & Sports';
  }

  // 2. Music & Audio (checked early using word boundaries & audio extensions)
  if (MUSIC_AUDIO_RE.test(text)) {
    return 'Music & Audio';
  }

  // 3. Trailers & Teasers
  if (TRAILER_RE.test(text)) {
    return 'Trailers & Teasers';
  }

  // 4. Anime & Animation
  if (ANIME_RE.test(text)) {
    return 'Anime & Animation';
  }

  // 5. TV & Web Series (multi-episode shows never fall into short-duration Trailers bucket)
  if (SERIES_EPISODE_RE.test(text)) {
    return 'TV & Web Series';
  }

  // 6. Shorts & Clips
  if (SHORT_CLIP_RE.test(text) || (durationSeconds > 0 && durationSeconds <= 90)) {
    return 'Shorts & Clips';
  }

  // 7. Action & Sci-Fi
  if (ACTION_SCIFI_RE.test(text)) {
    return 'Action & Sci-Fi';
  }

  // 8. Documentaries & Tech
  if (DOC_TECH_RE.test(text)) {
    return 'Documentaries & Tech';
  }

  // 9. Movies & Features (long runtime or explicit movie keywords)
  if (durationSeconds >= 600 || /\b(?:movie|movies|film|films|feature|cinema)\b/i.test(text)) {
    return 'Movies & Features';
  }

  if (durationSeconds > 0 && durationSeconds <= 180) {
    return 'Trailers & Teasers';
  }

  return 'Movies & Features';
}
