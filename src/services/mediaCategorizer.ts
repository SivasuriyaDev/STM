import { MediaCategory } from '../types/index.ts';

/**
 * Automatically classifies media into OTT categories:
 * - 'Movies & Features'
 * - 'Music & Audio'
 * - 'Action & Sci-Fi'
 * - 'Trailers & Teasers'
 * - 'Documentaries & Tech'
 * - 'Shorts & Clips'
 */
export function categorizeMedia(
  title: string,
  description = '',
  durationSeconds = 0,
  streamUrl = ''
): MediaCategory {
  const text = `${title} ${description} ${streamUrl}`.toLowerCase();

  // 1. Music & Audio
  const musicKeywords = [
    'music',
    'song',
    'audio',
    'soundtrack',
    'album',
    'concert',
    'symphony',
    'acoustic',
    'remix',
    'lofi',
    'beat',
    'dj',
    'instrumental',
    'melody',
    'band',
    'vocal',
    '.mp3',
    '.wav',
    '.flac',
    '.aac',
  ];
  if (musicKeywords.some((k) => text.includes(k))) {
    return 'Music & Audio';
  }

  // 2. Trailers & Teasers
  const trailerKeywords = ['trailer', 'teaser', 'sneak peek', 'official preview', 'first look', 'promo'];
  if (trailerKeywords.some((k) => text.includes(k))) {
    return 'Trailers & Teasers';
  }

  // 3. Shorts & Clips
  const shortKeywords = ['short', 'clip', 'reels', 'highlight', 'scene', 'shorts', 'snippet', 'moment'];
  if (shortKeywords.some((k) => text.includes(k)) || (durationSeconds > 0 && durationSeconds <= 90)) {
    return 'Shorts & Clips';
  }

  // 4. Action & Sci-Fi
  const actionKeywords = [
    'action',
    'sci-fi',
    'scifi',
    'space',
    'fight',
    'robot',
    'cyberpunk',
    'vfx',
    'cgi',
    'war',
    'blender',
    'combat',
    'thriller',
    'tears of steel',
    'cosmos',
  ];
  if (actionKeywords.some((k) => text.includes(k))) {
    return 'Action & Sci-Fi';
  }

  // 5. Documentaries & Tech
  const docKeywords = [
    'documentary',
    'tech',
    'technology',
    'nature',
    'wildlife',
    'open source',
    'history',
    'science',
    'tutorial',
    'deep dive',
    'behind the scenes',
    'interview',
    'conference',
  ];
  if (docKeywords.some((k) => text.includes(k))) {
    return 'Documentaries & Tech';
  }

  // 6. Movies & Features (Default or long duration)
  if (durationSeconds >= 600 || text.includes('movie') || text.includes('film') || text.includes('feature')) {
    return 'Movies & Features';
  }

  // Fallback heuristic based on duration
  if (durationSeconds <= 180) {
    return 'Trailers & Teasers';
  }

  return 'Movies & Features';
}
