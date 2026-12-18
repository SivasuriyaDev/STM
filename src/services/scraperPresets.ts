import { ScraperConfig } from '../types/index.ts';

export const PRESET_GITHUB_CONFIGS: ScraperConfig[] = [
  {
    name: 'Standard HTML5 & Open Media Scraper',
    version: '1.2.0',
    description: 'Secure parser extracting HTML5 <video>, <audio>, OpenGraph media, and streaming files with SSRF guards.',
    selectors: {
      videoSelector: 'video, source[type*="video"]',
      audioSelector: 'audio, source[type*="audio"]',
      titleSelector: 'title, h1, meta[property="og:title"]',
      descriptionSelector: 'meta[property="og:description"], p.description',
      thumbnailSelector: 'video[poster], meta[property="og:image"]',
    },
    extractors: {
      srcAttribute: 'src',
      posterAttribute: 'poster',
    },
    rateLimit: 30,
    timeoutMs: 6000,
  },
  {
    name: 'Archive Link Extractor',
    version: '2.0.1',
    description: 'Parser tuned for direct media anchor links, HTML5 players, and cover metadata.',
    selectors: {
      videoSelector: 'a[href$=".mp4"], video',
      audioSelector: 'a[href$=".mp3"], audio',
      titleSelector: 'h1.title, title',
      thumbnailSelector: 'img.cover-image',
    },
    extractors: {
      srcAttribute: 'href',
      posterAttribute: 'src',
    },
    rateLimit: 20,
    timeoutMs: 8000,
  },
];
