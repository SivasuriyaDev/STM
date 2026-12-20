export type MediaCategory =
  | 'Movies & Features'
  | 'TV & Web Series'
  | 'Anime & Animation'
  | 'Music & Audio'
  | 'Action & Sci-Fi'
  | 'Trailers & Teasers'
  | 'Documentaries & Tech'
  | 'Live & Sports'
  | 'Shorts & Clips';

export type PlayerEnginePreference = 'auto' | 'native' | 'web';

export type DrmSystemType = 'auto' | 'widevine' | 'playready' | 'clearkey' | 'fairplay';

export interface DrmConfig {
  system?: DrmSystemType;
  licenseUrl?: string;
  clearKeys?: Record<string, string>; // keyId (32-char hex) -> key (32-char hex)
  certificateUrl?: string;
  headers?: Record<string, string>;
  useLicenseProxy?: boolean;
  detectedSystems?: string[];
}

export interface MediaItem {
  id: string;
  title: string;
  description?: string;
  sourceUrl: string;
  streamUrl: string;
  mediaType: 'video' | 'audio';
  format: string; // e.g. 'mp4', 'webm', 'mp3', 'hls', 'dash'
  resolution?: string; // e.g. '1080p', '4K', '720p'
  duration: number; // in seconds
  durationFormatted: string; // e.g. '10:45'
  thumbnail: string;
  backdrop?: string;
  previewVideoUrl?: string;
  artistOrCreator?: string;
  category: MediaCategory;
  tags: string[];
  extractedAt: string;
  verifiedSafe: boolean;
  fileSizeBytes?: number;
  fileSizeFormatted?: string;
  sourceKind?: 'stream' | 'download' | 'jsonld' | 'script' | 'online-player' | 'catalog';
  playMode?: 'direct' | 'external';
  downloadAvailable?: boolean;
  verificationStatus?: 'verified' | 'html-page' | 'unreachable' | 'blocked' | 'unchecked';
  detailPageUrl?: string;
  hasDownloadHint?: boolean;
  siteCategory?: string;
  siteCategoryUrl?: string;
  siteCategories?: string[];
  sourceId?: string;
  sourceName?: string;
  uploadDate?: string;
  views?: string;
  qualityLabel?: string;
  keywords?: string[];
  qualityVariants?: MediaItem[];
  playLinkAttached?: boolean;
  seriesKey?: string;
  seriesTitle?: string;
  seasonNumber?: number;
  episodeNumber?: number;
  episodeLabel?: string;
  drm?: DrmConfig;
  securityChecks: {
    ssrfClean: boolean;
    noXss: boolean;
    validProtocol: boolean;
    mimeVerified: boolean;
  };
}

export interface SiteCategory {
  id: string;
  name: string;
  slug: string;
  url: string;
  itemCount: number;
  source: 'nav' | 'url' | 'section';
  sourceId?: string;
  sourceName?: string;
}

export interface SavedWebsiteSource {
  id: string;
  name: string;
  url: string;
  hostname: string;
  addedAt: string;
  lastSyncedAt?: string;
  status: 'idle' | 'syncing' | 'ready' | 'error';
  errorMessage?: string;
  pagesScanned?: number;
  categoryCount: number;
  videoCount: number;
  thumbnailCount?: number;
  previewCount?: number;
  attachedLinkCount?: number;
}

export interface SyncProgressState {
  sourceId: string;
  sourceName: string;
  step: 1 | 2 | 3;
  stage: string;
  pagesCrawled: number;
  categoriesFound: number;
  loadedCategories: number;
  totalCategories: number;
  videosFound: number;
  thumbnailsFound: number;
  previewsFound: number;
  linksAttached: number;
  linksTotal: number;
}

export interface CrawlLimitsConfig {
  maxPagesPerSync: number | null;
  maxCategories: number | null;
  maxLinksToResolve: number | null;
}

export type OttCategoryHub =
  | 'shows'
  | 'movies'
  | 'free'
  | 'sports'
  | 'anime'
  | 'specials'
  | 'news'
  | 'shorts'
  | 'music'
  | 'documentaries'
  | 'channels';

export type ShelfKind = 'hub' | 'channel' | 'curated' | 'collection';

export interface CategoryShelf {
  key: string;
  slug: string;
  name: string;
  url: string;
  source: SiteCategory['source'];
  sourceId?: string;
  sourceName?: string;
  hub?: OttCategoryHub;
  hubLabel?: string;
  language?: string;
  genres?: string[];
  shelfKind?: ShelfKind;
  items: MediaItem[];
}

export interface SourceShelfGroup {
  sourceId: string;
  sourceName: string;
  hostname?: string;
  videoCount: number;
  categoryCount: number;
  shelves: CategoryShelf[];
}

export interface DownloadCheckSummary {
  hasDownloadLinks: boolean;
  verifiedDownloadFiles: number;
  candidateDownloadLinks: number;
  directStreamCount: number;
  onlinePlayerCount: number;
  catalogCount?: number;
  checkedCount: number;
  note: string;
}

export interface ScraperConfig {
  name: string;
  version: string;
  description: string;
  allowedDomains?: string[];
  selectors: {
    videoSelector?: string;
    audioSelector?: string;
    titleSelector?: string;
    descriptionSelector?: string;
    thumbnailSelector?: string;
    durationSelector?: string;
  };
  extractors: {
    srcAttribute?: string;
    posterAttribute?: string;
  };
  categoryRules?: Array<{
    keyword: string;
    category: MediaCategory;
  }>;
  rateLimit?: number; // max requests per minute
  timeoutMs?: number; // in milliseconds
  checksum?: string;
}

export type GitHubDetectedType =
  | 'scraper-config'
  | 'm3u-playlist'
  | 'media-catalog'
  | 'site-list'
  | 'repo-auto-config'
  | 'app-source-repo'
  | 'readme-only';

export interface GitHubIntegrationStep {
  label: string;
  detail: string;
  status: 'done' | 'skipped' | 'warning';
}

export interface GitHubDiscoveredSite {
  url: string;
  hostname: string;
  name: string;
}

export interface GitHubPlaylistOption {
  path: string;
  label: string;
  folder: string;
  format: 'm3u' | 'm3u8' | 'json';
}

export interface GitHubRepoAnalysisResult {
  success: boolean;
  error?: string;
  target: {
    kind: 'repo' | 'tree' | 'file' | 'github-pages';
    owner: string;
    repo: string;
    branch?: string;
    path?: string;
    canonicalUrl: string;
  };
  repo?: {
    fullName: string;
    description: string;
    defaultBranch: string;
    stars: number;
    language: string;
    topics: string[];
    homepage?: string;
  };
  detectedType: GitHubDetectedType;
  summary: string;
  steps: GitHubIntegrationStep[];
  capabilitiesDetected: string[];
  appliedConfig?: ScraperConfig;
  mediaItems: MediaItem[];
  discoveredSites: GitHubDiscoveredSite[];
  availablePlaylists?: GitHubPlaylistOption[];
  selectedPlaylistPath?: string;
  filesScanned: string[];
  warnings: string[];
  checksum?: string;
  readmeExcerpt?: string;
}


export interface SecurityEvent {
  id: string;
  timestamp: string;
  type: 'SSRF_BLOCKED' | 'PRIVATE_IP_BLOCKED' | 'LOCALHOST_BLOCKED' | 'METADATA_ENDPOINT_BLOCKED' | 'MALICIOUS_CONFIG_REJECTED' | 'XSS_FILTERED' | 'RATE_LIMIT_EXCEEDED' | 'SAFE_EXTRACTION' | 'REDIRECT_REVALIDATED';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'INFO';
  targetUrl: string;
  clientIp?: string;
  details: string;
  resolvedIp?: string;
  actionTaken: 'BLOCKED' | 'SANITIZED' | 'ALLOWED';
}

export interface SecurityStats {
  totalScrapes: number;
  blockedAttacks: number;
  activeJobs: number;
  lastThreatAt?: string;
  sandboxHealth: 'Optimal' | 'Degraded';
  dnsRebindingProtected: boolean;
  privateIpFilterActive: boolean;
}

export interface VpnLocation {
  id: string;
  country: string;
  city: string;
  flag: string;
  pingMs: number;
  status: 'Online' | 'Optimal' | 'Maintenance';
  ipAddress: string;
}

export type DohProvider = 'system' | 'cloudflare' | 'google' | 'quad9';

export interface VpnConfig {
  enabled: boolean;
  currentLocationId: string;
  dnsLeakProtection: boolean;
  killSwitch: boolean;
  encryption: 'AES-256-GCM' | 'ChaCha20-Poly1305';
  stealthUserAgent: string;
  dohProvider?: DohProvider;
  proxyUrl?: string;
}

export interface Playlist {
  id: string;
  name: string;
  description: string;
  items: MediaItem[];
  createdAt: string;
  updatedAt: string;
}
