import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { Home, LayoutGrid, Bookmark, Globe, Plus, Loader2, Square, AlertCircle, Check, Github } from 'lucide-react';
import { Header, OttTab } from './components/Header.tsx';
import { HeroBanner } from './components/HeroBanner.tsx';
import { MediaCarousel } from './components/MediaCarousel.tsx';
import { VideoPreviewSurface } from './components/VideoPreviewSurface.tsx';
import { CategoriesView } from './components/CategoriesView.tsx';
import { PlaylistsView } from './components/PlaylistsView.tsx';
import { SourcesDrawerModal, SyncProgressState } from './components/SourcesDrawerModal.tsx';
import { GitHubConfigModal } from './components/GitHubConfigModal.tsx';
import { VideoPlayerModal } from './components/VideoPlayerModal.tsx';
import { SeriesOrganizerSection } from './components/SeriesOrganizerSection.tsx';
import { ServerSettingsModal } from './components/ServerSettingsModal.tsx';
import { AppLockScreen } from './components/AppLockScreen.tsx';
import { AppLockSettingsModal } from './components/AppLockSettingsModal.tsx';
import { VpnManagerModal } from './components/VpnManagerModal.tsx';
import emptyHeroBackdrop from './assets/images/cinema_empty_hero_1797630884142.jpg';
import { isSafeHttpUrl, getSafeMediaUrl, isDirectVideoPreviewUrl } from './utils/safeUrl.ts';
import { isNativeAndroidApp, apiUrl, safeParseJsonResponse } from './utils/apiClient.ts';
import {
  ensureItemEpisodeMetadata,
  groupSeriesAndEpisodes,
  sortEpisodesNaturally,
} from './utils/episodeOrganizer.ts';
import {
  APP_LOCK_STORAGE_KEY,
  AppLockConfig,
  sanitizeStoredAppLockConfig,
} from './utils/appLock.ts';
import {
  VPN_STORAGE_KEY,
  DEFAULT_VPN_CONFIG,
  DEFAULT_VPN_LOCATION,
  sanitizeStoredVpnConfig,
  getEffectiveRoutingParams,
} from './utils/vpnConfig.ts';
import { PREFERRED_QUALITY_STORAGE_KEY } from './utils/playerOptions.ts';
import { sanitizeDrmConfig } from './utils/drmSupport.ts';
import { runScraperRequest, resolveItemRequest } from './services/scraperApi.ts';
import {
  MAX_SAVED_SOURCES,
  normalizeSourceUrl,
  isGitHubStreamingUrl,
  canAddSource,
  createSavedSource,
  filterVideoOnlyItems,
  dedupeVideoItems,
  mergeStage3PlayLink,
  mergeStage3PageMetadata,
  planCatalogItemsToResolve,
  computeLibraryStats,
  mergeDiscoveredCategories,
  planCategoryUrlsToAutoLoad,
  buildCategoryShelves,
  groupShelvesBySource,
  DEFAULT_CRAWL_LIMITS,
  findSourcesDueForAutoUpdate,
  loadStoredAutoUpdateEnabled,
  loadStoredAutoUpdateIntervalMinutes,
  loadStoredCrawlLimits,
  saveStoredAutoUpdateEnabled,
  saveStoredAutoUpdateIntervalMinutes,
  saveStoredCrawlLimits,
  shouldRunBackgroundAutoUpdate,
} from './utils/sourceManager.ts';
import {
  CrawlLimitsConfig,
  DrmConfig,
  GitHubRepoAnalysisResult,
  MediaItem,
  OttCategoryHub,
  SavedWebsiteSource,
  ScraperConfig,
  SiteCategory,
  VpnConfig,
} from './types/index.ts';
import { extractCategoryFacets, filterCategoryShelves } from './utils/categoryTaxonomy.ts';
import {
  applyCategoryRulesToItems,
  getEffectiveScraperTimeoutMs,
  loadStoredScraperConfig,
  saveStoredScraperConfig,
  SCRAPER_CONFIG_STORAGE_KEY,
} from './utils/scraperConfig.ts';

const STORAGE_SOURCES = 'securestream_saved_sources_v1';
const STORAGE_MEDIA = 'securestream_media';
const STORAGE_CATEGORIES = 'securestream_site_categories';
const STORAGE_WATCHLIST = 'securestream_watchlist';

function sanitizeStoredMediaItems(raw: unknown): MediaItem[] {
  if (!Array.isArray(raw)) return [];
  return filterVideoOnlyItems(
    raw
      .filter(
        (item): item is MediaItem =>
          Boolean(item && typeof item === 'object' && typeof (item as MediaItem).id === 'string' && typeof (item as MediaItem).title === 'string')
      )
      .filter((item) => isSafeHttpUrl(item.streamUrl))
      .map((item) => ({
        ...item,
        thumbnail: getSafeMediaUrl(item.thumbnail),
        backdrop: item.backdrop ? getSafeMediaUrl(item.backdrop) : undefined,
        previewVideoUrl:
          item.previewVideoUrl && isDirectVideoPreviewUrl(item.previewVideoUrl)
            ? item.previewVideoUrl.trim()
            : undefined,
        sourceUrl: getSafeMediaUrl(item.sourceUrl),
        streamUrl: getSafeMediaUrl(item.streamUrl),
        siteCategories: Array.isArray(item.siteCategories)
          ? item.siteCategories.filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
          : item.siteCategory
          ? [item.siteCategory]
          : undefined,
        drm: sanitizeDrmConfig(item.drm ? { ...item.drm, headers: undefined } : undefined),
        tags: Array.isArray(item.tags) ? item.tags.filter((t): t is string => typeof t === 'string') : [],
      }))
      .map(ensureItemEpisodeMetadata)
  );
}

function sanitizeStoredSources(raw: unknown): SavedWebsiteSource[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter(
      (s): s is SavedWebsiteSource =>
        Boolean(s && typeof s === 'object' && typeof s.id === 'string' && typeof s.url === 'string' && isSafeHttpUrl(s.url))
    )
    .slice(0, MAX_SAVED_SOURCES)
    .map((s) => ({
      ...s,
      status: s.status === 'syncing' ? 'idle' : s.status,
    }));
}

function sanitizeStoredCategories(raw: unknown): SiteCategory[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (c): c is SiteCategory =>
      Boolean(c && typeof c.id === 'string' && typeof c.name === 'string' && typeof c.slug === 'string' && (!c.url || isSafeHttpUrl(c.url)))
  );
}

export default function App() {
  const [savedSources, setSavedSources] = useState<SavedWebsiteSource[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_SOURCES);
      if (saved) return sanitizeStoredSources(JSON.parse(saved));
    } catch {}
    return [];
  });

  const [mediaList, setMediaList] = useState<MediaItem[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_MEDIA);
      if (saved) return sanitizeStoredMediaItems(JSON.parse(saved));
    } catch {}
    return [];
  });

  const [siteCategories, setSiteCategories] = useState<SiteCategory[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_CATEGORIES);
      if (saved) return sanitizeStoredCategories(JSON.parse(saved));
    } catch {}
    return [];
  });

  const [watchlist, setWatchlist] = useState<MediaItem[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_WATCHLIST);
      if (saved) return sanitizeStoredMediaItems(JSON.parse(saved));
    } catch {}
    return [];
  });

  const [appLockConfig, setAppLockConfig] = useState<AppLockConfig | null>(() => {
    try {
      const saved = localStorage.getItem(APP_LOCK_STORAGE_KEY);
      if (saved) return sanitizeStoredAppLockConfig(JSON.parse(saved));
    } catch {}
    return null;
  });
  // Unlocked state lives strictly in JS memory — never persisted to localStorage/sessionStorage
  const [isUnlocked, setIsUnlocked] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem(APP_LOCK_STORAGE_KEY);
      const parsed = saved ? sanitizeStoredAppLockConfig(JSON.parse(saved)) : null;
      return !parsed?.enabled;
    } catch {
      return true;
    }
  });
  const [isAppLockModalOpen, setIsAppLockModalOpen] = useState<boolean>(false);

  const [vpnConfig, setVpnConfig] = useState<VpnConfig>(() => {
    try {
      const saved = localStorage.getItem(VPN_STORAGE_KEY);
      if (saved) return sanitizeStoredVpnConfig(JSON.parse(saved));
    } catch {}
    return { ...DEFAULT_VPN_CONFIG };
  });
  const [isVpnModalOpen, setIsVpnModalOpen] = useState<boolean>(false);
  const vpnConfigRef = useRef<VpnConfig>(vpnConfig);
  useEffect(() => {
    vpnConfigRef.current = vpnConfig;
  }, [vpnConfig]);

  const persistVpnConfig = useCallback((next: VpnConfig) => {
    const clean = sanitizeStoredVpnConfig(next);
    setVpnConfig(clean);
    vpnConfigRef.current = clean;
    try {
      localStorage.setItem(VPN_STORAGE_KEY, JSON.stringify(clean));
    } catch {}
  }, []);

  const [currentTab, setCurrentTab] = useState<OttTab>('home');
  const [activeSourceFilter, setActiveSourceFilter] = useState<string>('all');
  const [activeHubFilter, setActiveHubFilter] = useState<'all' | OttCategoryHub>('all');
  const [selectedCategoryKey, setSelectedCategoryKey] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [activeMediaForPlayer, setActiveMediaForPlayer] = useState<MediaItem | null>(null);
  const [isResolvingPlayer, setIsResolvingPlayer] = useState<boolean>(false);
  const [activePreviewId, setActivePreviewId] = useState<string | null>(null);
  const [isSourcesOpen, setIsSourcesOpen] = useState<boolean>(false);
  const [isGitHubConfigOpen, setIsGitHubConfigOpen] = useState<boolean>(false);
  const [pendingGitHubAnalysis, setPendingGitHubAnalysis] = useState<GitHubRepoAnalysisResult | null>(null);
  const [isServerModalOpen, setIsServerModalOpen] = useState<boolean>(false);
  const [activeScraperConfig, setActiveScraperConfig] = useState<ScraperConfig | null>(() => loadStoredScraperConfig());
  const [syncProgress, setSyncProgress] = useState<SyncProgressState | null>(null);
  const [autoUpdateEnabled, setAutoUpdateEnabled] = useState<boolean>(() => loadStoredAutoUpdateEnabled());
  const [autoUpdateIntervalMinutes, setAutoUpdateIntervalMinutes] = useState<number>(() =>
    loadStoredAutoUpdateIntervalMinutes()
  );
  const [crawlLimits, setCrawlLimits] = useState<CrawlLimitsConfig>(() => loadStoredCrawlLimits());
  const [emptyUrlInput, setEmptyUrlInput] = useState<string>('');
  const [emptyFormError, setEmptyFormError] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const stopFlagRef = useRef<boolean>(false);
  const playRequestSeqRef = useRef<number>(0);
  const lastActivityRef = useRef<number>(Date.now());
  const mediaListRef = useRef<MediaItem[]>(mediaList);
  const savedSourcesRef = useRef<SavedWebsiteSource[]>(savedSources);
  const syncProgressRef = useRef<SyncProgressState | null>(syncProgress);
  const activeMediaRef = useRef<MediaItem | null>(activeMediaForPlayer);
  const autoUpdateEnabledRef = useRef<boolean>(autoUpdateEnabled);
  const autoUpdateIntervalMinutesRef = useRef<number>(autoUpdateIntervalMinutes);
  const crawlLimitsRef = useRef<CrawlLimitsConfig>(crawlLimits);
  const activeScraperConfigRef = useRef<ScraperConfig | null>(activeScraperConfig);
  const lastAutoCheckMapRef = useRef<Record<string, number>>({});
  const autoSyncRunningRef = useRef<boolean>(false);

  useEffect(() => {
    mediaListRef.current = mediaList;
  }, [mediaList]);
  useEffect(() => {
    savedSourcesRef.current = savedSources;
  }, [savedSources]);
  useEffect(() => {
    syncProgressRef.current = syncProgress;
  }, [syncProgress]);
  useEffect(() => {
    activeMediaRef.current = activeMediaForPlayer;
  }, [activeMediaForPlayer]);
  useEffect(() => {
    autoUpdateEnabledRef.current = autoUpdateEnabled;
  }, [autoUpdateEnabled]);
  useEffect(() => {
    autoUpdateIntervalMinutesRef.current = autoUpdateIntervalMinutes;
  }, [autoUpdateIntervalMinutes]);
  useEffect(() => {
    crawlLimitsRef.current = crawlLimits;
  }, [crawlLimits]);
  useEffect(() => {
    activeScraperConfigRef.current = activeScraperConfig;
  }, [activeScraperConfig]);

  const handleApplyScraperConfig = useCallback((config: ScraperConfig) => {
    setActiveScraperConfig(config);
    activeScraperConfigRef.current = config;
    saveStoredScraperConfig(config);
    setMediaList((prev) => applyCategoryRulesToItems(prev, config));
  }, []);

  const handleResetScraperConfig = useCallback(() => {
    setActiveScraperConfig(null);
    activeScraperConfigRef.current = null;
    saveStoredScraperConfig(null);
  }, []);

  const handleImportGitHubMediaItems = useCallback((items: MediaItem[], label: string): number => {
    if (!Array.isArray(items) || items.length === 0) return 0;
    const cleanSourceName = label.trim().slice(0, 48) || 'GitHub';
    const tagged = applyCategoryRulesToItems(
      items.map((item) => ({
        ...item,
        sourceName: item.sourceName || cleanSourceName,
        playLinkAttached: true,
      })),
      activeScraperConfigRef.current
    );
    const prev = mediaListRef.current;
    const merged = dedupeVideoItems(prev, tagged);
    const addedCount = Math.max(0, merged.length - prev.length);
    mediaListRef.current = merged;
    setMediaList(merged);
    return addedCount;
  }, []);

  const handleClearGitHubStreams = useCallback(() => {
    setMediaList((prev) => prev.filter((item) => !item.sourceId?.startsWith('github:')));
  }, []);

  const handleToggleAutoUpdate = useCallback(() => {
    setAutoUpdateEnabled((prev) => {
      const next = !prev;
      autoUpdateEnabledRef.current = next;
      saveStoredAutoUpdateEnabled(next);
      return next;
    });
  }, []);

  const handleUpdateAutoUpdateInterval = useCallback((minutes: number) => {
    const clean = saveStoredAutoUpdateIntervalMinutes(minutes);
    autoUpdateIntervalMinutesRef.current = clean;
    setAutoUpdateIntervalMinutes(clean);
  }, []);

  const handleUpdateCrawlLimits = useCallback((next: CrawlLimitsConfig) => {
    const clean = saveStoredCrawlLimits(next);
    crawlLimitsRef.current = clean;
    setCrawlLimits(clean);
  }, []);

  const handleResetCrawlLimits = useCallback(() => {
    const clean = saveStoredCrawlLimits({ ...DEFAULT_CRAWL_LIMITS });
    crawlLimitsRef.current = clean;
    setCrawlLimits(clean);
  }, []);

  const persistAppLockConfig = useCallback((next: AppLockConfig | null) => {
    setAppLockConfig(next);
    try {
      if (next && next.enabled) {
        localStorage.setItem(APP_LOCK_STORAGE_KEY, JSON.stringify(next));
      } else {
        localStorage.removeItem(APP_LOCK_STORAGE_KEY);
      }
    } catch {}
    if (!next?.enabled) {
      setIsUnlocked(true);
    }
  }, []);

  const handleLockNow = useCallback(() => {
    if (!appLockConfig?.enabled) return;
    setActivePreviewId(null);
    setActiveMediaForPlayer(null);
    setIsSourcesOpen(false);
    setIsGitHubConfigOpen(false);
    setIsServerModalOpen(false);
    setIsAppLockModalOpen(false);
    setIsVpnModalOpen(false);
    setIsUnlocked(false);
  }, [appLockConfig]);

  const handleClearSavedData = useCallback(() => {
    stopFlagRef.current = true;
    abortRef.current?.abort();
    setSavedSources([]);
    setMediaList([]);
    setSiteCategories([]);
    setWatchlist([]);
    setActiveSourceFilter('all');
    setSelectedCategoryKey(null);
    setSearchQuery('');
    setActiveMediaForPlayer(null);
    setActivePreviewId(null);
    setSyncProgress(null);
    lastAutoCheckMapRef.current = {};
    try {
      localStorage.removeItem(STORAGE_SOURCES);
      localStorage.removeItem(STORAGE_MEDIA);
      localStorage.removeItem(STORAGE_CATEGORIES);
      localStorage.removeItem(STORAGE_WATCHLIST);
      localStorage.removeItem(PREFERRED_QUALITY_STORAGE_KEY);
      localStorage.removeItem(SCRAPER_CONFIG_STORAGE_KEY);
    } catch {}
    setActiveScraperConfig(null);
    activeScraperConfigRef.current = null;
  }, []);

  const handleForgotPinReset = useCallback(() => {
    handleClearSavedData();
    persistAppLockConfig(null);
    setIsUnlocked(true);
  }, [handleClearSavedData, persistAppLockConfig]);

  // Auto-lock when app goes to background (mobile tab switch / Android home button)
  useEffect(() => {
    if (!appLockConfig?.enabled || !appLockConfig.lockOnBackground || !isUnlocked) return;
    const onVisibilityChange = () => {
      if (document.hidden) {
        handleLockNow();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => document.removeEventListener('visibilitychange', onVisibilityChange);
  }, [appLockConfig, isUnlocked, handleLockNow]);

  // Auto-lock after configured inactivity duration
  useEffect(() => {
    if (!appLockConfig?.enabled || !isUnlocked || appLockConfig.autoLockMinutes <= 0) return;
    lastActivityRef.current = Date.now();
    const limitMs = appLockConfig.autoLockMinutes * 60_000;

    let throttle = 0;
    const bump = () => {
      const now = Date.now();
      if (now - throttle > 2000) {
        throttle = now;
        lastActivityRef.current = now;
      }
    };

    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'scroll', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, bump, { passive: true }));
    const checker = setInterval(() => {
      if (Date.now() - lastActivityRef.current >= limitMs) {
        handleLockNow();
      }
    }, 10_000);

    return () => {
      events.forEach((ev) => window.removeEventListener(ev, bump));
      clearInterval(checker);
    };
  }, [appLockConfig, isUnlocked, handleLockNow]);

  // Global Escape key handler to cleanly dismiss open configuration modals
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (isServerModalOpen) setIsServerModalOpen(false);
      else if (isAppLockModalOpen) setIsAppLockModalOpen(false);
      else if (isVpnModalOpen) setIsVpnModalOpen(false);
      else if (isSourcesOpen) setIsSourcesOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isSourcesOpen, isVpnModalOpen, isAppLockModalOpen, isServerModalOpen]);

  // Persist to localStorage (remove keys when empty so Clear Saved Data leaves no remnants)
  useEffect(() => {
    try {
      if (savedSources.length > 0) {
        localStorage.setItem(STORAGE_SOURCES, JSON.stringify(savedSources));
      } else {
        localStorage.removeItem(STORAGE_SOURCES);
      }
    } catch {}
  }, [savedSources]);

  useEffect(() => {
    try {
      if (mediaList.length > 0) {
        localStorage.setItem(STORAGE_MEDIA, JSON.stringify(mediaList));
      } else {
        localStorage.removeItem(STORAGE_MEDIA);
      }
    } catch {}
  }, [mediaList]);

  useEffect(() => {
    try {
      if (siteCategories.length > 0) {
        localStorage.setItem(STORAGE_CATEGORIES, JSON.stringify(siteCategories));
      } else {
        localStorage.removeItem(STORAGE_CATEGORIES);
      }
    } catch {}
  }, [siteCategories]);

  useEffect(() => {
    try {
      if (watchlist.length > 0) {
        localStorage.setItem(STORAGE_WATCHLIST, JSON.stringify(watchlist));
      } else {
        localStorage.removeItem(STORAGE_WATCHLIST);
      }
    } catch {}
  }, [watchlist]);

  const watchlistIds = useMemo(() => new Set(watchlist.map((m) => m.id)), [watchlist]);

  const handleToggleWatchlist = useCallback((item: MediaItem) => {
    setWatchlist((prev) => {
      if (prev.some((m) => m.id === item.id)) {
        return prev.filter((m) => m.id !== item.id);
      }
      return [item, ...prev];
    });
  }, []);

  const handleStopSync = useCallback(() => {
    stopFlagRef.current = true;
    abortRef.current?.abort();
  }, []);

  const runStage3AttachLinks = useCallback(
    async (
      source: SavedWebsiteSource,
      initialSourceLibrary: MediaItem[],
      discoveredCatCount: number,
      pagesCrawledCount: number,
      signal: AbortSignal,
      includeRetryable = false,
      maxLinksToResolve: number | null = DEFAULT_CRAWL_LIMITS.maxLinksToResolve,
      background = false
    ): Promise<MediaItem[]> => {
      let currentLibrary = initialSourceLibrary;
      const toResolve = planCatalogItemsToResolve(currentLibrary, source.id, maxLinksToResolve, includeRetryable);
      if (toResolve.length === 0) return currentLibrary;

      let attachedCount = 0;
      const totalLinks = toResolve.length;
      const BATCH_SIZE = 3;

      for (let i = 0; i < totalLinks; i += BATCH_SIZE) {
        if (stopFlagRef.current || signal.aborted) break;
        if (background && activeMediaRef.current) break;
        const batch = toResolve.slice(i, i + BATCH_SIZE);
        const statsNow = computeLibraryStats(currentLibrary);

        setSyncProgress({
          sourceId: source.id,
          sourceName: source.name,
          step: 3,
          stage: `3/3 Syncing play link & thumbnail ${i + 1}/${totalLinks}: ${batch[0].title}`,
          pagesCrawled: pagesCrawledCount,
          categoriesFound: discoveredCatCount,
          loadedCategories: discoveredCatCount,
          totalCategories: discoveredCatCount,
          videosFound: statsNow.totalTitles,
          thumbnailsFound: statsNow.withThumbnails,
          previewsFound: statsNow.withPreviews,
          linksAttached: attachedCount,
          linksTotal: totalLinks,
        });

        const routing = getEffectiveRoutingParams(vpnConfigRef.current);
        const resolvedBatch = await Promise.all(
          batch.map(async (catalogItem) => {
            const detailUrl = catalogItem.detailPageUrl || catalogItem.streamUrl;
            if (!detailUrl) {
              return {
                catalogItem,
                best: null as MediaItem | null,
                items: [] as MediaItem[],
                pageMeta: {} as { thumbnail?: string; previewVideoUrl?: string; description?: string },
              };
            }
            try {
              const res = await resolveItemRequest(
                {
                  url: detailUrl,
                  mp4Only: !isNativeAndroidApp(),
                  userAgent: routing.userAgent,
                  dohProvider: routing.dohProvider,
                  proxyUrl: routing.proxyUrl,
                },
                signal
              );
              return {
                catalogItem,
                best: res?.success ? (res.bestItem as MediaItem | null) : null,
                items: Array.isArray(res?.items) ? (res.items as MediaItem[]) : [],
                pageMeta: {
                  thumbnail: res?.pageThumbnail,
                  previewVideoUrl: res?.pagePreviewVideoUrl,
                  description: res?.pageDescription,
                },
              };
            } catch (err) {
              if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
                throw err;
              }
              return {
                catalogItem,
                best: null as MediaItem | null,
                items: [] as MediaItem[],
                pageMeta: {} as { thumbnail?: string; previewVideoUrl?: string; description?: string },
              };
            }
          })
        );

        const batchUpdates: MediaItem[] = [];
        for (const entry of resolvedBatch) {
          if (entry.best) {
            const enrichedBest: MediaItem = {
              ...entry.best,
              thumbnail: entry.best.thumbnail || entry.pageMeta.thumbnail || '',
              previewVideoUrl: entry.best.previewVideoUrl || entry.pageMeta.previewVideoUrl,
              description: entry.best.description || entry.pageMeta.description || '',
            };
            const merged = mergeStage3PlayLink(currentLibrary, entry.catalogItem, enrichedBest, entry.items);
            if (merged.attached && merged.attachedItem) {
              attachedCount++;
              currentLibrary = merged.updated;
              batchUpdates.push(merged.attachedItem);
            }
          } else if (entry.pageMeta.thumbnail || entry.pageMeta.previewVideoUrl || entry.pageMeta.description) {
            const metaMerged = mergeStage3PageMetadata(currentLibrary, entry.catalogItem, entry.pageMeta);
            if (metaMerged.changed && metaMerged.updatedItem) {
              currentLibrary = metaMerged.updated;
              batchUpdates.push(metaMerged.updatedItem);
            }
          }
        }

        if (batchUpdates.length > 0) {
          setMediaList((prev) => dedupeVideoItems(prev, batchUpdates));
        }
      }

      return currentLibrary;
    },
    []
  );

  /**
   * 3-Stage Website Sync Pipeline:
   * 1) Find ALL categories & playlists of the website first
   * 2) Collect all titles, thumbnails, and preview clips inside every category into the library
   * 3) Find & attach playable video links back onto the library entries in-place
   */
  const syncSingleSource = useCallback(
    async (source: SavedWebsiteSource, options?: { background?: boolean }) => {
      const isBackground = Boolean(options?.background);
      stopFlagRef.current = false;
      abortRef.current = new AbortController();
      const signal = abortRef.current.signal;
      lastAutoCheckMapRef.current[source.id] = Date.now();

      setSavedSources((prev) =>
        prev.map((s) => (s.id === source.id ? { ...s, status: 'syncing', errorMessage: undefined } : s))
      );

      let sourceLibrary = mediaListRef.current.filter((m) => m.sourceId === source.id);
      let discoveredCats: SiteCategory[] = [];
      let visitedUrls: string[] = [source.url];
      let seenStreamUrls: string[] = [];
      let seedRemainingQueue: string[] = [];
      let pagesCrawledCount = 0;

      const limits = crawlLimitsRef.current;
      const maxPagesBudget = isBackground
        ? Math.min(limits.maxPagesPerSync ?? 60, 60)
        : limits.maxPagesPerSync === null
        ? Infinity
        : limits.maxPagesPerSync;
      const maxCategoryBudget = isBackground
        ? limits.maxCategories === null
          ? 24
          : Math.min(limits.maxCategories, 24)
        : limits.maxCategories;
      const maxLinksBudget = isBackground
        ? limits.maxLinksToResolve === null
          ? 60
          : Math.min(limits.maxLinksToResolve, 60)
        : limits.maxLinksToResolve;

      setSyncProgress({
        sourceId: source.id,
        sourceName: source.name,
        step: 1,
        stage: isBackground
          ? 'Checking for latest updates & episodes'
          : '1/3 Finding categories & playlists',
        pagesCrawled: 0,
        categoriesFound: 0,
        loadedCategories: 0,
        totalCategories: 0,
        videosFound: sourceLibrary.length,
        thumbnailsFound: computeLibraryStats(sourceLibrary).withThumbnails,
        previewsFound: computeLibraryStats(sourceLibrary).withPreviews,
        linksAttached: 0,
        linksTotal: 0,
      });

      try {
        const routing = getEffectiveRoutingParams(vpnConfigRef.current);
        // STAGE 1: Discover ALL categories on the website first
        const seedBatchMax = Math.max(1, Math.min(isBackground ? 4 : 6, maxPagesBudget));
        const data = await runScraperRequest(
          {
            url: source.url,
            deepCrawl: true,
            mp4Only: !isNativeAndroidApp(),
            includeCatalog: true,
            maxPagesInBatch: seedBatchMax,
            timeoutMs: getEffectiveScraperTimeoutMs(activeScraperConfigRef.current),
            userAgent: routing.userAgent,
            dohProvider: routing.dohProvider,
            proxyUrl: routing.proxyUrl,
          },
          signal
        );

        const initialItems = applyCategoryRulesToItems(
          filterVideoOnlyItems(
            (Array.isArray(data.items) ? data.items : []).map((i: MediaItem) => ({
              ...i,
              playLinkAttached: i.sourceKind !== 'catalog',
              sourceId: source.id,
              sourceName: source.name,
            }))
          ),
          activeScraperConfigRef.current
        );

        if (initialItems.length > 0) {
          sourceLibrary = dedupeVideoItems(sourceLibrary, initialItems);
          setMediaList((prev) => dedupeVideoItems(prev, initialItems));
        }

        pagesCrawledCount += Array.isArray(data.pagesCrawled)
          ? data.pagesCrawled.length
          : typeof data.pagesCrawledCount === 'number'
          ? data.pagesCrawledCount
          : Math.max(1, Array.isArray(data.visitedUrls) ? data.visitedUrls.length : 1);

        if (Array.isArray(data.visitedUrls)) {
          visitedUrls = Array.from(new Set([...visitedUrls, ...data.visitedUrls]));
        }
        if (Array.isArray(data.seenStreamUrls)) {
          seenStreamUrls = Array.from(new Set([...seenStreamUrls, ...data.seenStreamUrls])).slice(-2500);
        }
        if (Array.isArray(data.remainingQueue)) {
          seedRemainingQueue = data.remainingQueue.slice(0, 400);
        }

        const mapCats = (raw: SiteCategory[] | undefined): SiteCategory[] =>
          Array.isArray(raw)
            ? raw.map((c) => ({
                ...c,
                id: `${source.id}-${c.slug}`,
                sourceId: source.id,
                sourceName: source.name,
              }))
            : [];

        discoveredCats = mergeDiscoveredCategories([], mapCats(data.siteCategories));

        // Follow category/playlist hub index pages if found to ensure complete category list
        const hubRe = /\/(?:categories|playlists|genres|channels|collections|browse|topics)(?:\/|$)/i;
        const hubLimit = maxCategoryBudget === null ? 6 : Math.min(6, Math.max(2, maxCategoryBudget));
        const hubCandidates = discoveredCats
          .filter((c) => c.url && hubRe.test(c.url) && !visitedUrls.includes(c.url))
          .slice(0, hubLimit);

        for (const hub of hubCandidates) {
          if (stopFlagRef.current || pagesCrawledCount >= maxPagesBudget) break;
          try {
            const hubData = await runScraperRequest(
              {
                url: hub.url,
                deepCrawl: false,
                mp4Only: !isNativeAndroidApp(),
                includeCatalog: true,
                maxPagesInBatch: 1,
                timeoutMs: getEffectiveScraperTimeoutMs(activeScraperConfigRef.current),
                userAgent: routing.userAgent,
                dohProvider: routing.dohProvider,
                proxyUrl: routing.proxyUrl,
              },
              signal
            );
            pagesCrawledCount += Array.isArray(hubData.pagesCrawled)
              ? hubData.pagesCrawled.length
              : typeof hubData.pagesCrawledCount === 'number'
              ? hubData.pagesCrawledCount
              : 1;
            visitedUrls = Array.from(new Set([...visitedUrls, hub.url, ...(hubData.visitedUrls || [])])).slice(-1500);
            if (Array.isArray(hubData.siteCategories)) {
              discoveredCats = mergeDiscoveredCategories(discoveredCats, mapCats(hubData.siteCategories));
            }
            const hubItems = applyCategoryRulesToItems(
              filterVideoOnlyItems(
                (Array.isArray(hubData.items) ? hubData.items : []).map((i: MediaItem) => ({
                  ...i,
                  playLinkAttached: i.sourceKind !== 'catalog',
                  sourceId: source.id,
                  sourceName: source.name,
                }))
              ),
              activeScraperConfigRef.current
            );
            if (hubItems.length > 0) {
              sourceLibrary = dedupeVideoItems(sourceLibrary, hubItems);
              setMediaList((prev) => dedupeVideoItems(prev, hubItems));
            }
          } catch (err) {
            if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
              throw err;
            }
          }
        }

        if (discoveredCats.length > 0) {
          setSiteCategories((prev) => mergeDiscoveredCategories(prev, discoveredCats));
        }

        // STAGE 2: Scan pages & collect video titles, thumbnails, and video previews inside each category (unlimited by default)
        const catsToLoad = planCategoryUrlsToAutoLoad(discoveredCats, visitedUrls, maxCategoryBudget);

        for (let i = 0; i < catsToLoad.length; i++) {
          if (stopFlagRef.current || pagesCrawledCount >= maxPagesBudget) break;
          if (isBackground && activeMediaRef.current) break;
          const cat = catsToLoad[i];
          const remainingBudget = Number.isFinite(maxPagesBudget)
            ? Math.max(0, maxPagesBudget - pagesCrawledCount)
            : 12;
          if (remainingBudget <= 0) break;

          const remainingCats = Math.max(1, catsToLoad.length - i);
          const targetPagesForCat = isBackground
            ? Math.min(2, remainingBudget)
            : Math.max(1, Math.min(12, Math.ceil(remainingBudget / remainingCats)));

          let catPagesDone = 0;
          let catQueue: string[] | undefined;
          let catVisited: string[] | undefined;
          let catSeenStreams: string[] | undefined;
          let catItemCount = 0;

          while (catPagesDone < targetPagesForCat && pagesCrawledCount < maxPagesBudget) {
            if (stopFlagRef.current) break;
            if (isBackground && activeMediaRef.current) break;
            const batchCap = Math.max(
              1,
              Math.min(
                isBackground ? 2 : 6,
                targetPagesForCat - catPagesDone,
                Number.isFinite(maxPagesBudget) ? maxPagesBudget - pagesCrawledCount : 6
              )
            );
            const libStats = computeLibraryStats(sourceLibrary);

            setSyncProgress({
              sourceId: source.id,
              sourceName: source.name,
              step: 2,
              stage: `${isBackground ? 'Auto-updating' : '2/3 Scanning pages & video titles'} (${i + 1}/${catsToLoad.length}): ${cat.name}`,
              pagesCrawled: pagesCrawledCount,
              categoriesFound: discoveredCats.length,
              loadedCategories: i,
              totalCategories: catsToLoad.length,
              videosFound: libStats.totalTitles,
              thumbnailsFound: libStats.withThumbnails,
              previewsFound: libStats.withPreviews,
              linksAttached: libStats.playLinksAttached,
              linksTotal: 0,
            });

            try {
              const catRouting = getEffectiveRoutingParams(vpnConfigRef.current);
              const catData = await runScraperRequest(
                {
                  url: cat.url,
                  deepCrawl: true,
                  categoryPagesOnly: true,
                  mp4Only: !isNativeAndroidApp(),
                  includeCatalog: true,
                  maxPagesInBatch: batchCap,
                  ...(catQueue && catQueue.length > 0 ? { queueUrls: catQueue } : {}),
                  ...(catVisited && catVisited.length > 0 ? { visitedUrls: catVisited } : {}),
                  ...(catSeenStreams && catSeenStreams.length > 0 ? { seenStreamUrls: catSeenStreams } : {}),
                  timeoutMs: getEffectiveScraperTimeoutMs(activeScraperConfigRef.current),
                  userAgent: catRouting.userAgent,
                  dohProvider: catRouting.dohProvider,
                  proxyUrl: catRouting.proxyUrl,
                },
                signal
              );
              if (!catData?.success) break;

              const crawledNow = Array.isArray(catData.pagesCrawled)
                ? catData.pagesCrawled.length
                : typeof catData.pagesCrawledCount === 'number'
                ? catData.pagesCrawledCount
                : 1;
              pagesCrawledCount += crawledNow;
              catPagesDone += Math.max(1, crawledNow);

              if (Array.isArray(catData.visitedUrls)) {
                catVisited = catData.visitedUrls.slice(-1500);
                visitedUrls = Array.from(new Set([...visitedUrls, ...catData.visitedUrls])).slice(-1500);
              }
              if (Array.isArray(catData.seenStreamUrls)) {
                catSeenStreams = catData.seenStreamUrls.slice(-2500);
                seenStreamUrls = Array.from(new Set([...seenStreamUrls, ...catData.seenStreamUrls])).slice(-2500);
              }
              if (Array.isArray(catData.siteCategories)) {
                discoveredCats = mergeDiscoveredCategories(discoveredCats, mapCats(catData.siteCategories));
              }

              const catItems = applyCategoryRulesToItems(
                filterVideoOnlyItems(
                  (Array.isArray(catData.items) ? catData.items : []).map((item: MediaItem) => ({
                    ...item,
                    playLinkAttached: item.sourceKind !== 'catalog',
                    siteCategory: item.siteCategory || cat.name,
                    siteCategoryUrl: item.siteCategoryUrl || cat.url,
                    sourceId: source.id,
                    sourceName: source.name,
                  }))
                ),
                activeScraperConfigRef.current
              );
              catItemCount += catItems.length;

              if (catItems.length > 0) {
                sourceLibrary = dedupeVideoItems(sourceLibrary, catItems);
                setMediaList((prev) => dedupeVideoItems(prev, catItems));
              }

              setSiteCategories((prev) =>
                mergeDiscoveredCategories(prev, discoveredCats).map((c) =>
                  c.sourceId === source.id && c.slug === cat.slug
                    ? { ...c, itemCount: Math.max(c.itemCount, catItemCount) }
                    : c
                )
              );

              if (catData.hasMore && Array.isArray(catData.remainingQueue) && catData.remainingQueue.length > 0) {
                catQueue = catData.remainingQueue.slice(0, 400);
              } else {
                break;
              }
            } catch (err) {
              if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
                throw err;
              }
              break;
            }
          }
        }

        // STAGE 2b: Continue draining remaining site pagination up to maxPagesBudget
        while (
          !stopFlagRef.current &&
          !(isBackground && activeMediaRef.current) &&
          pagesCrawledCount < maxPagesBudget &&
          seedRemainingQueue.length > 0
        ) {
          const remaining = Number.isFinite(maxPagesBudget)
            ? Math.max(0, maxPagesBudget - pagesCrawledCount)
            : 6;
          if (remaining <= 0) break;
          const batchCap = Math.max(1, Math.min(isBackground ? 3 : 6, remaining));
          const libStats = computeLibraryStats(sourceLibrary);
          const pageTargetLabel = Number.isFinite(maxPagesBudget) ? `${maxPagesBudget}` : '∞';

          setSyncProgress({
            sourceId: source.id,
            sourceName: source.name,
            step: 2,
            stage: `${isBackground ? 'Auto-updating' : '2/3 Crawling more pages'} (${pagesCrawledCount}/${pageTargetLabel})`,
            pagesCrawled: pagesCrawledCount,
            categoriesFound: discoveredCats.length,
            loadedCategories: catsToLoad.length,
            totalCategories: catsToLoad.length,
            videosFound: libStats.totalTitles,
            thumbnailsFound: libStats.withThumbnails,
            previewsFound: libStats.withPreviews,
            linksAttached: libStats.playLinksAttached,
            linksTotal: 0,
          });

          try {
            const pageRouting = getEffectiveRoutingParams(vpnConfigRef.current);
            const nextBatch = await runScraperRequest(
              {
                url: source.url,
                deepCrawl: true,
                mp4Only: !isNativeAndroidApp(),
                includeCatalog: true,
                maxPagesInBatch: batchCap,
                queueUrls: seedRemainingQueue,
                visitedUrls,
                seenStreamUrls,
                timeoutMs: getEffectiveScraperTimeoutMs(activeScraperConfigRef.current),
                userAgent: pageRouting.userAgent,
                dohProvider: pageRouting.dohProvider,
                proxyUrl: pageRouting.proxyUrl,
              },
              signal
            );

            if (!nextBatch?.success) break;
            const crawledNow = Array.isArray(nextBatch.pagesCrawled)
              ? nextBatch.pagesCrawled.length
              : typeof nextBatch.pagesCrawledCount === 'number'
              ? nextBatch.pagesCrawledCount
              : 0;
            if (crawledNow <= 0) break;
            pagesCrawledCount += crawledNow;

            if (Array.isArray(nextBatch.visitedUrls)) {
              visitedUrls = Array.from(new Set([...visitedUrls, ...nextBatch.visitedUrls])).slice(-1500);
            }
            if (Array.isArray(nextBatch.seenStreamUrls)) {
              seenStreamUrls = Array.from(new Set([...seenStreamUrls, ...nextBatch.seenStreamUrls])).slice(-2500);
            }
            if (Array.isArray(nextBatch.siteCategories)) {
              const newlyFoundCats = mapCats(nextBatch.siteCategories);
              discoveredCats = mergeDiscoveredCategories(discoveredCats, newlyFoundCats);
              if (newlyFoundCats.length > 0) {
                setSiteCategories((prev) => mergeDiscoveredCategories(prev, discoveredCats));
              }
            }

            const batchItems = applyCategoryRulesToItems(
              filterVideoOnlyItems(
                (Array.isArray(nextBatch.items) ? nextBatch.items : []).map((i: MediaItem) => ({
                  ...i,
                  playLinkAttached: i.sourceKind !== 'catalog',
                  sourceId: source.id,
                  sourceName: source.name,
                }))
              ),
              activeScraperConfigRef.current
            );
            if (batchItems.length > 0) {
              sourceLibrary = dedupeVideoItems(sourceLibrary, batchItems);
              setMediaList((prev) => dedupeVideoItems(prev, batchItems));
            }

            if (nextBatch.hasMore && Array.isArray(nextBatch.remainingQueue) && nextBatch.remainingQueue.length > 0) {
              seedRemainingQueue = nextBatch.remainingQueue.slice(0, 400);
            } else {
              seedRemainingQueue = [];
              break;
            }
          } catch (err) {
            if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
              throw err;
            }
            break;
          }
        }

        // STAGE 3: Find & attach playable video links onto the collected library items
        if (!stopFlagRef.current && !(isBackground && activeMediaRef.current)) {
          sourceLibrary = await runStage3AttachLinks(
            source,
            sourceLibrary,
            discoveredCats.length,
            pagesCrawledCount,
            signal,
            false,
            maxLinksBudget,
            isBackground
          );
        }

        const finalStats = computeLibraryStats(sourceLibrary);
        setSavedSources((prev) =>
          prev.map((s) =>
            s.id === source.id
              ? {
                  ...s,
                  status: 'ready',
                  lastSyncedAt: new Date().toISOString(),
                  pagesScanned: Math.max(s.pagesScanned ?? 0, pagesCrawledCount),
                  categoryCount: Math.max(s.categoryCount, discoveredCats.length),
                  videoCount: finalStats.totalTitles,
                  thumbnailCount: finalStats.withThumbnails,
                  previewCount: finalStats.withPreviews,
                  attachedLinkCount: finalStats.playLinksAttached,
                  errorMessage: undefined,
                }
              : s
          )
        );
      } catch (err) {
        const partialStats = computeLibraryStats(sourceLibrary);
        if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
          setSavedSources((prev) =>
            prev.map((s) =>
              s.id === source.id
                ? {
                    ...s,
                    status: 'ready',
                    pagesScanned: Math.max(s.pagesScanned ?? 0, pagesCrawledCount),
                    categoryCount: Math.max(s.categoryCount, discoveredCats.length),
                    videoCount: partialStats.totalTitles,
                    thumbnailCount: partialStats.withThumbnails,
                    previewCount: partialStats.withPreviews,
                    attachedLinkCount: partialStats.playLinksAttached,
                  }
                : s
            )
          );
        } else if (isBackground && partialStats.totalTitles > 0) {
          // Keep existing ready library intact on transient background network errors
          setSavedSources((prev) =>
            prev.map((s) =>
              s.id === source.id
                ? {
                    ...s,
                    status: 'ready',
                    videoCount: partialStats.totalTitles,
                    thumbnailCount: partialStats.withThumbnails,
                    previewCount: partialStats.withPreviews,
                    attachedLinkCount: partialStats.playLinksAttached,
                  }
                : s
            )
          );
        } else {
          const message = err instanceof Error ? err.message : 'Unable to sync website.';
          if (!isBackground) {
            setEmptyFormError(message);
          }
          setSavedSources((prev) =>
            prev.map((s) => (s.id === source.id ? { ...s, status: 'error', errorMessage: message } : s))
          );
        }
      } finally {
        setSyncProgress(null);
        abortRef.current = null;
      }
    },
    [runStage3AttachLinks]
  );

  // Automatic Background Update Scheduler for Linked Websites:
  // Checks stale or unsynced saved sites after startup/unlock, on tab refocus, and periodically every 60s.
  const checkAndAutoUpdateSources = useCallback(async () => {
    if (autoSyncRunningRef.current) return;
    const canRun = shouldRunBackgroundAutoUpdate({
      autoUpdateEnabled: autoUpdateEnabledRef.current,
      isUnlocked,
      isSyncing: Boolean(syncProgressRef.current),
      isPlayingVideo: Boolean(activeMediaRef.current),
      documentHidden: typeof document !== 'undefined' ? document.hidden : false,
      sourceCount: savedSourcesRef.current.length,
    });
    if (!canRun) return;

    const dueSources = findSourcesDueForAutoUpdate(
      savedSourcesRef.current,
      Date.now(),
      autoUpdateIntervalMinutesRef.current * 60_000,
      lastAutoCheckMapRef.current
    );
    if (dueSources.length === 0) return;

    autoSyncRunningRef.current = true;
    try {
      for (const src of dueSources) {
        if (
          stopFlagRef.current ||
          !autoUpdateEnabledRef.current ||
          Boolean(activeMediaRef.current) ||
          (typeof document !== 'undefined' && document.hidden)
        ) {
          break;
        }
        await syncSingleSource(src, { background: true });
      }
    } finally {
      autoSyncRunningRef.current = false;
    }
  }, [isUnlocked, syncSingleSource]);

  useEffect(() => {
    if (!isUnlocked || !autoUpdateEnabled || savedSources.length === 0) return;
    const startupTimer = setTimeout(() => {
      void checkAndAutoUpdateSources();
    }, 1500);

    const periodicTimer = setInterval(() => {
      void checkAndAutoUpdateSources();
    }, 30_000);

    const onVisibilityOrOnline = () => {
      if (typeof document === 'undefined' || !document.hidden) {
        setTimeout(() => void checkAndAutoUpdateSources(), 500);
      }
    };

    document.addEventListener('visibilitychange', onVisibilityOrOnline);
    window.addEventListener('online', onVisibilityOrOnline);

    return () => {
      clearTimeout(startupTimer);
      clearInterval(periodicTimer);
      document.removeEventListener('visibilitychange', onVisibilityOrOnline);
      window.removeEventListener('online', onVisibilityOrOnline);
    };
  }, [isUnlocked, autoUpdateEnabled, autoUpdateIntervalMinutes, savedSources.length, checkAndAutoUpdateSources]);

  // If background sync was waiting while the user watched a video, run due check once the player closes
  useEffect(() => {
    if (activeMediaForPlayer === null && isUnlocked && autoUpdateEnabled && savedSources.length > 0) {
      const t = setTimeout(() => void checkAndAutoUpdateSources(), 1200);
      return () => clearTimeout(t);
    }
  }, [activeMediaForPlayer, isUnlocked, autoUpdateEnabled, savedSources.length, checkAndAutoUpdateSources]);

  const handleAttachLinksForSource = useCallback(
    async (source: SavedWebsiteSource) => {
      stopFlagRef.current = false;
      abortRef.current = new AbortController();
      const signal = abortRef.current.signal;
      let sourceLibrary = mediaListRef.current.filter((m) => m.sourceId === source.id);

      setSavedSources((prev) =>
        prev.map((s) => (s.id === source.id ? { ...s, status: 'syncing', errorMessage: undefined } : s))
      );

      try {
        sourceLibrary = await runStage3AttachLinks(
          source,
          sourceLibrary,
          source.categoryCount,
          source.pagesScanned ?? 0,
          signal,
          true,
          crawlLimitsRef.current.maxLinksToResolve
        );
        const finalStats = computeLibraryStats(sourceLibrary);
        setSavedSources((prev) =>
          prev.map((s) =>
            s.id === source.id
              ? {
                  ...s,
                  status: 'ready',
                  lastSyncedAt: new Date().toISOString(),
                  videoCount: finalStats.totalTitles,
                  thumbnailCount: finalStats.withThumbnails,
                  previewCount: finalStats.withPreviews,
                  attachedLinkCount: finalStats.playLinksAttached,
                }
              : s
          )
        );
      } catch (err) {
        if (!(stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError'))) {
          setSavedSources((prev) =>
            prev.map((s) => (s.id === source.id ? { ...s, status: 'ready' } : s))
          );
        } else {
          setSavedSources((prev) =>
            prev.map((s) => (s.id === source.id ? { ...s, status: 'ready' } : s))
          );
        }
      } finally {
        setSyncProgress(null);
        abortRef.current = null;
      }
    },
    [runStage3AttachLinks]
  );

  const handleAddAndSyncSource = useCallback(
    async (url: string, hostname: string, customName?: string) => {
      const newSource = createSavedSource(url, hostname, customName);
      setSavedSources((prev) => [...prev, newSource]);
      await syncSingleSource(newSource);
    },
    [syncSingleSource]
  );

  const handleAddDiscoveredGitHubSource = useCallback(
    (rawUrl: string, customName?: string): { ok: boolean; error?: string } => {
      const normalized = normalizeSourceUrl(rawUrl);
      if (!normalized.valid) {
        return { ok: false, error: normalized.error };
      }
      const check = canAddSource(savedSourcesRef.current, normalized.url, normalized.hostname);
      if (!check.allowed) {
        return { ok: false, error: check.reason };
      }
      void handleAddAndSyncSource(normalized.url, normalized.hostname, customName);
      return { ok: true };
    },
    [handleAddAndSyncSource]
  );

  const handleSyncAll = useCallback(async () => {
    for (const source of savedSources) {
      if (stopFlagRef.current) break;
      await syncSingleSource(source);
    }
  }, [savedSources, syncSingleSource]);

  const handleRemoveSource = useCallback((sourceId: string) => {
    setSavedSources((prev) => prev.filter((s) => s.id !== sourceId));
    setMediaList((prev) => prev.filter((m) => m.sourceId !== sourceId));
    setSiteCategories((prev) => prev.filter((c) => c.sourceId !== sourceId));
    setWatchlist((prev) => prev.filter((m) => m.sourceId !== sourceId));
    setActiveSourceFilter((prev) => (prev === sourceId ? 'all' : prev));
  }, []);

  const handleLoadGitHubUrl = useCallback(
    async (rawUrl: string) => {
      setEmptyFormError(null);
      let repoLabel = 'GitHub';
      try {
        const parsed = new URL(rawUrl);
        const segs = parsed.pathname.split('/').filter(Boolean);
        repoLabel = segs.length >= 2 ? `${segs[0]}/${segs[1].replace(/\.git$/i, '')}` : parsed.hostname;
      } catch {
        repoLabel = 'GitHub';
      }

      setSyncProgress({
        sourceId: 'github-auto',
        sourceName: repoLabel,
        step: 1,
        stage: `Scanning GitHub repo ${repoLabel}...`,
        pagesCrawled: 0,
        categoriesFound: 0,
        loadedCategories: 0,
        totalCategories: 1,
        videosFound: 0,
        thumbnailsFound: 0,
        previewsFound: 0,
        linksAttached: 0,
        linksTotal: 0,
      });

      try {
        const res = await fetch(apiUrl('/api/github-repo/analyze'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ githubUrl: rawUrl }),
        });
        const data = await safeParseJsonResponse<GitHubRepoAnalysisResult>(res);

        if (!res.ok || !data || !data.success) {
          setEmptyFormError(
            data?.error || 'Could not load this GitHub link. Make sure the repository is public and valid.'
          );
          return;
        }

        if (data.appliedConfig) {
          handleApplyScraperConfig(data.appliedConfig);
        }

        if (Array.isArray(data.mediaItems) && data.mediaItems.length > 0) {
          const label = data.selectedPlaylistPath
            ? `${data.repo?.fullName || repoLabel} · ${
                data.selectedPlaylistPath.split('/').pop()?.replace(/\.(?:m3u8?|json)$/i, '') || ''
              }`
            : data.repo?.fullName || repoLabel;
          handleImportGitHubMediaItems(data.mediaItems, label);
          setCurrentTab('home');
          return;
        }

        // No direct playable streams found (e.g. app-source repo like NetPrime or playlist picker) -> open report immediately
        setPendingGitHubAnalysis(data);
        setIsGitHubConfigOpen(true);
      } catch (err: unknown) {
        setEmptyFormError(
          err instanceof Error ? err.message : 'Network error while loading GitHub link.'
        );
      } finally {
        setSyncProgress(null);
      }
    },
    [handleApplyScraperConfig, handleImportGitHubMediaItems]
  );

  const handleEmptyQuickAdd = (e: React.FormEvent) => {
    e.preventDefault();
    setEmptyFormError(null);
    const normalized = normalizeSourceUrl(emptyUrlInput);
    if (!normalized.valid) {
      setEmptyFormError(normalized.error);
      return;
    }
    if (isGitHubStreamingUrl(normalized.url)) {
      setEmptyUrlInput('');
      void handleLoadGitHubUrl(normalized.url);
      return;
    }
    const existingErrored = savedSources.find(
      (s) => s.status === 'error' && s.hostname === normalized.hostname
    );
    if (existingErrored) {
      setEmptyUrlInput('');
      syncSingleSource(existingErrored);
      return;
    }
    const check = canAddSource(savedSources, normalized.url, normalized.hostname);
    if (!check.allowed) {
      setEmptyFormError(check.reason);
      return;
    }
    setEmptyUrlInput('');
    handleAddAndSyncSource(normalized.url, normalized.hostname);
  };

  const resolvePlayableMedia = useCallback(async (item: MediaItem): Promise<MediaItem | null> => {
    const detailUrl = item.detailPageUrl || (item.format === 'page' || item.sourceKind === 'catalog' ? item.streamUrl : item.sourceUrl) || item.streamUrl;
    if (!detailUrl) return null;

    const routing = getEffectiveRoutingParams(vpnConfigRef.current);
    const data = await resolveItemRequest({
      url: detailUrl,
      mp4Only: !isNativeAndroidApp(),
      userAgent: routing.userAgent,
      dohProvider: routing.dohProvider,
      proxyUrl: routing.proxyUrl,
    });
    const best: MediaItem | null = data?.bestItem || null;
    if (data?.success && best) {
      const enrichedBest: MediaItem = {
        ...best,
        thumbnail: best.thumbnail || data.pageThumbnail || '',
        previewVideoUrl: best.previewVideoUrl || data.pagePreviewVideoUrl,
        description: best.description || data.pageDescription || '',
      };
      const variants: MediaItem[] = Array.isArray(data.items) ? data.items : [];
      const merged = mergeStage3PlayLink(mediaListRef.current, item, enrichedBest, variants);
      if (merged.attached && merged.attachedItem) {
        setMediaList((prev) => mergeStage3PlayLink(prev, item, enrichedBest, variants).updated);
        return merged.attachedItem;
      }
    } else if (data?.success && (data.pageThumbnail || data.pagePreviewVideoUrl || data.pageDescription)) {
      const pageMeta = {
        thumbnail: data.pageThumbnail,
        previewVideoUrl: data.pagePreviewVideoUrl,
        description: data.pageDescription,
      };
      const metaMerged = mergeStage3PageMetadata(mediaListRef.current, item, pageMeta);
      if (metaMerged.changed) {
        setMediaList((prev) => mergeStage3PageMetadata(prev, item, pageMeta).updated);
      }
    }
    return null;
  }, []);

  // Auto-resolve catalog/page/unverified items into playable MP4, HLS, WebM, or embed stream URLs on click
  const handlePlayMedia = useCallback(
    async (item: MediaItem) => {
      setActivePreviewId(null);
      const reqId = ++playRequestSeqRef.current;

      const needsResolve =
        item.sourceKind === 'catalog' ||
        item.format === 'page' ||
        item.verificationStatus === 'html-page' ||
        item.verificationStatus === 'blocked' ||
        (item.sourceKind === 'download' &&
          item.verificationStatus === 'unchecked' &&
          !/\.(?:mp4|m4v|webm|mov|m3u8|mpd|mp3|m4a)(?:[?#&]|$)/i.test(item.streamUrl));

      if (!needsResolve) {
        setIsResolvingPlayer(false);
        setActiveMediaForPlayer(item);
        return;
      }

      setActiveMediaForPlayer(item);
      setIsResolvingPlayer(true);

      try {
        const resolved = await resolvePlayableMedia(item);
        if (playRequestSeqRef.current !== reqId) return;
        if (resolved) {
          setActiveMediaForPlayer(resolved);
        }
      } catch {
        // Keep modal open so user sees honest resolution status + retry/source controls
      } finally {
        if (playRequestSeqRef.current === reqId) {
          setIsResolvingPlayer(false);
        }
      }
    },
    [resolvePlayableMedia]
  );

  const handleRefreshMediaPlayLink = useCallback(
    async (item: MediaItem): Promise<MediaItem | null> => {
      try {
        const resolved = await resolvePlayableMedia(item);
        if (resolved) {
          setActiveMediaForPlayer(resolved);
          return resolved;
        }
      } catch {
        // Caller displays actionable error
      }
      return null;
    },
    [resolvePlayableMedia]
  );

  const handleUpdateMediaDrm = useCallback((itemId: string, drm?: DrmConfig) => {
    const cleanForStore = sanitizeDrmConfig(drm ? { ...drm, headers: undefined } : undefined);
    setMediaList((prev) =>
      prev.map((m) => (m.id === itemId ? { ...m, drm: cleanForStore } : m))
    );
    setActiveMediaForPlayer((prev) =>
      prev && prev.id === itemId ? { ...prev, drm: sanitizeDrmConfig(drm) } : prev
    );
  }, []);

  const handlePlayDirectStream = useCallback((item: MediaItem) => {
    const cleanForStore = item.drm ? sanitizeDrmConfig({ ...item.drm, headers: undefined }) : undefined;
    const itemToStore: MediaItem = cleanForStore ? { ...item, drm: cleanForStore } : { ...item, drm: undefined };
    setMediaList((prev) => dedupeVideoItems(prev, [itemToStore]));
    setIsResolvingPlayer(false);
    setActiveMediaForPlayer(item);
  }, []);

  // Video-only filtering + category shelves across all 3 saved sites
  const activeVideos = useMemo(() => {
    return filterVideoOnlyItems(mediaList).filter((item) => {
      if (activeSourceFilter !== 'all' && item.sourceId !== activeSourceFilter) return false;
      if (!searchQuery.trim()) return true;
      const q = searchQuery.toLowerCase();
      const catsText = (item.siteCategories?.join(' ') || item.siteCategory || '').toLowerCase();
      return (
        item.title.toLowerCase().includes(q) ||
        catsText.includes(q) ||
        (item.sourceName || '').toLowerCase().includes(q) ||
        (item.description || '').toLowerCase().includes(q)
      );
    });
  }, [mediaList, activeSourceFilter, searchQuery]);

  const searchOrderedVideos = useMemo(() => {
    if (!searchQuery.trim()) return activeVideos;
    return activeVideos.some((v) => v.episodeNumber !== undefined)
      ? sortEpisodesNaturally(activeVideos)
      : activeVideos;
  }, [activeVideos, searchQuery]);

  const categoryShelves = useMemo(
    () => buildCategoryShelves(siteCategories, mediaList, activeSourceFilter, searchQuery),
    [siteCategories, mediaList, activeSourceFilter, searchQuery]
  );

  const homeHubFacets = useMemo(() => extractCategoryFacets(categoryShelves), [categoryShelves]);

  useEffect(() => {
    if (activeHubFilter !== 'all' && !homeHubFacets.hubs.some((h) => h.id === activeHubFilter)) {
      setActiveHubFilter('all');
    }
  }, [homeHubFacets.hubs, activeHubFilter]);

  const homeCategoryShelves = useMemo(
    () =>
      activeHubFilter === 'all'
        ? categoryShelves
        : filterCategoryShelves(categoryShelves, { hub: activeHubFilter }),
    [categoryShelves, activeHubFilter]
  );

  const homeSourceGroups = useMemo(
    () => groupShelvesBySource(savedSources, homeCategoryShelves),
    [savedSources, homeCategoryShelves]
  );

  const sourceGroups = useMemo(
    () => groupShelvesBySource(savedSources, categoryShelves),
    [savedSources, categoryShelves]
  );

  const homeFilteredVideos = useMemo(() => {
    if (activeHubFilter === 'all') return activeVideos;
    const allowedIds = new Set<string>();
    for (const shelf of homeCategoryShelves) {
      for (const item of shelf.items) allowedIds.add(item.id);
    }
    return activeVideos.filter((item) => allowedIds.has(item.id));
  }, [activeVideos, activeHubFilter, homeCategoryShelves]);

  const { seriesGroups: homeSeriesGroups } = useMemo(
    () => groupSeriesAndEpisodes(homeFilteredVideos),
    [homeFilteredVideos]
  );

  // Pick spotlight items that actually have thumbnails first for a richer Prime/Hotstar hero
  const heroItems = useMemo(() => {
    const withThumbs = activeVideos.filter((v) => Boolean(getSafeMediaUrl(v.thumbnail)));
    return (withThumbs.length > 0 ? withThumbs : activeVideos).slice(0, 5);
  }, [activeVideos]);

  const handleOpenCategoryFromHome = (key: string) => {
    setActivePreviewId(null);
    setSelectedCategoryKey(key);
    setCurrentTab('categories');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  // True privacy gate: do not mount library or video cards while locked
  if (appLockConfig?.enabled && !isUnlocked) {
    return (
      <AppLockScreen
        config={appLockConfig}
        onUnlock={(cleanConfig) => {
          persistAppLockConfig(cleanConfig);
          lastActivityRef.current = Date.now();
          setIsUnlocked(true);
        }}
        onUpdateConfig={(nextConfig) => persistAppLockConfig(nextConfig)}
        onForgotPinReset={handleForgotPinReset}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col font-sans selection:bg-[#1d7bf5] selection:text-white overflow-x-clip">
      {/* Clean 3-Zone Prime Video / Hotstar Top Bar */}
      <Header
        currentTab={currentTab}
        setCurrentTab={(tab) => {
          setActivePreviewId(null);
          setCurrentTab(tab);
          if (tab !== 'categories') setSelectedCategoryKey(null);
          window.scrollTo({ top: 0 });
        }}
        searchQuery={searchQuery}
        setSearchQuery={setSearchQuery}
        sourceCount={savedSources.length}
        isSyncing={Boolean(syncProgress)}
        watchlistCount={watchlist.length}
        onOpenSources={() => {
          setActivePreviewId(null);
          setIsSourcesOpen(true);
        }}
        appLockEnabled={Boolean(appLockConfig?.enabled)}
        onLockNow={handleLockNow}
        vpnActive={vpnConfig.enabled}
        onOpenVpn={() => {
          setActivePreviewId(null);
          setIsVpnModalOpen(true);
        }}
      />

      {/* Slim Global 3-Stage Auto-Sync Progress Bar */}
      {syncProgress && (
        <div className="w-full bg-[#0e1b33] border-b border-[#1d7bf5]/30">
          <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-2.5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0 text-xs sm:text-sm text-slate-200">
              <Loader2 className="w-4 h-4 text-[#3b9eff] animate-spin shrink-0" />
              <span className="truncate">
                <strong className="text-white">{syncProgress.sourceName}</strong> — {syncProgress.stage}
              </span>
              <span className="hidden md:inline text-slate-400 tabular-nums shrink-0">
                · {syncProgress.categoriesFound} categories · {syncProgress.pagesCrawled} pages · {syncProgress.videosFound} video titles · {syncProgress.thumbnailsFound} thumbs · {syncProgress.previewsFound} previews
                {syncProgress.linksTotal > 0 ? ` · ${syncProgress.linksAttached}/${syncProgress.linksTotal} play links` : ''}
              </span>
            </div>
            <button
              type="button"
              onClick={handleStopSync}
              className="px-2.5 py-1 rounded bg-white/10 hover:bg-white/15 text-xs font-medium text-white inline-flex items-center gap-1 cursor-pointer shrink-0"
            >
              <Square className="w-3 h-3 fill-current" />
              Stop
            </button>
          </div>
          <div className="h-[2px] w-full bg-white/5">
            <div
              className="h-full bg-[#1d7bf5] transition-all duration-300"
              style={{
                width: `${
                  syncProgress.step === 1
                    ? 15
                    : syncProgress.step === 2
                    ? syncProgress.totalCategories > 0
                      ? 20 + Math.round((syncProgress.loadedCategories / syncProgress.totalCategories) * 45)
                      : 35
                    : syncProgress.linksTotal > 0
                    ? 65 + Math.round((syncProgress.linksAttached / syncProgress.linksTotal) * 35)
                    : 90
                }%`,
              }}
            />
          </div>
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 pb-24 md:pb-12 min-w-0">
        {currentTab === 'home' && (
          <>
            {searchQuery.trim() ? (
              <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-6">
                <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/[0.07] pb-5">
                  <div className="space-y-1">
                    <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
                      Results for "{searchQuery}"
                    </h1>
                    <p className="text-sm text-slate-400 tabular-nums">
                      {activeVideos.length} video{activeVideos.length === 1 ? '' : 's'}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    className="h-9 px-3.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-slate-200 transition-colors cursor-pointer"
                  >
                    Clear Search
                  </button>
                </div>
                {searchOrderedVideos.length === 0 ? (
                  <p className="text-sm text-slate-400 py-10">No videos match your search.</p>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-4 gap-y-6">
                    {searchOrderedVideos.map((item) => {
                      const previewKey = `search::${item.id}`;
                      const safeUrl = getSafeMediaUrl(item.streamUrl);
                      const isExternal = item.playMode === 'external' || item.sourceKind === 'online-player';
                      const inWatchlist = watchlistIds.has(item.id);
                      const hasPreview = Boolean(item.previewVideoUrl);
                      const isCatalog = item.sourceKind === 'catalog';
                      const linkAttached = !isCatalog || Boolean(item.playLinkAttached);
                      const typeLabel = isExternal
                        ? 'Stream Link'
                        : isCatalog
                        ? (hasPreview ? 'Preview Title' : 'Video Title')
                        : item.format.toUpperCase();
                      const cardContent = (
                        <>
                          <VideoPreviewSurface
                            item={item}
                            isActive={activePreviewId === previewKey}
                            isExternal={isExternal}
                          />
                          <div className="pt-2.5 px-0.5 space-y-0.5 min-w-0">
                            <h3 className="text-sm font-semibold text-slate-100 group-hover:text-white truncate">
                              {item.title}
                            </h3>
                            <p className="text-xs text-slate-400 truncate tabular-nums">
                              {[
                                item.episodeLabel || '',
                                item.siteCategory || item.category,
                                typeLabel,
                                !isExternal ? (linkAttached ? (hasPreview ? 'Play & Preview' : 'Play Link Ready') : 'Find Play Link') : '',
                                item.sourceName || '',
                              ]
                                .filter(Boolean)
                                .join(' · ')}
                            </p>
                          </div>
                        </>
                      );
                      return (
                        <div
                          key={previewKey}
                          className="relative group"
                          onMouseEnter={() => {
                            if (hasPreview) setActivePreviewId(previewKey);
                          }}
                          onMouseLeave={() => {
                            if (activePreviewId === previewKey) setActivePreviewId(null);
                          }}
                        >
                          {isExternal && safeUrl ? (
                            <a
                              href={safeUrl}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="block text-left focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
                            >
                              {cardContent}
                            </a>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handlePlayMedia(item)}
                              className="block w-full text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
                            >
                              {cardContent}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.preventDefault();
                              e.stopPropagation();
                              handleToggleWatchlist(item);
                            }}
                            aria-label={inWatchlist ? `Remove ${item.title} from My List` : `Add ${item.title} to My List`}
                            className={`absolute top-2 right-2 z-10 w-8 h-8 rounded-full flex items-center justify-center backdrop-blur-md transition-opacity cursor-pointer ${
                              inWatchlist
                                ? 'bg-[#1d7bf5] text-white opacity-100'
                                : 'bg-black/60 hover:bg-black/80 text-white sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100'
                            }`}
                          >
                            {inWatchlist ? <Check className="w-4 h-4" /> : <Plus className="w-4 h-4" />}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ) : mediaList.length === 0 ? (
              /* Cinematic Empty State — Prime Video / Hotstar style with direct 1-step URL input */
              <section className="relative min-h-[calc(100vh-120px)] flex items-center overflow-hidden">
                <img
                  src={emptyHeroBackdrop}
                  alt="Cinema screening room"
                  className="absolute inset-0 w-full h-full object-cover object-center"
                />
                <div className="absolute inset-0 bg-gradient-to-r from-[#070b14] via-[#070b14]/88 to-[#070b14]/35" />
                <div className="absolute inset-0 bg-gradient-to-t from-[#070b14] via-transparent to-[#070b14]/40" />

                <div className="relative z-10 max-w-[1440px] mx-auto w-full px-4 sm:px-6 lg:px-10 py-14 sm:py-20">
                  <div className="max-w-xl space-y-6">
                    <div className="space-y-3">
                      <h1 className="font-display text-3xl sm:text-5xl font-bold text-white tracking-tight leading-[1.08] [text-wrap:balance]">
                        Your video library, organized automatically
                      </h1>
                      <p className="text-sm sm:text-base text-slate-300 leading-relaxed max-w-lg">
                        Save up to {MAX_SAVED_SOURCES} websites and every video category loads automatically into clean, browsable rows — ready to watch in one place.
                      </p>
                    </div>

                    <form onSubmit={handleEmptyQuickAdd} className="space-y-3 max-w-lg">
                      <div className="flex flex-col sm:flex-row gap-2.5">
                        <input
                          type="url"
                          inputMode="url"
                          value={emptyUrlInput}
                          onChange={(e) => {
                            setEmptyUrlInput(e.target.value);
                            if (emptyFormError) setEmptyFormError(null);
                          }}
                          placeholder="Paste website or GitHub streaming link"
                          aria-label="Website or GitHub streaming URL"
                          disabled={Boolean(syncProgress)}
                          className="w-full sm:flex-1 h-12 shrink-0 px-4 rounded-lg bg-[#0d1422]/90 border border-white/15 focus:border-[#1d7bf5] text-sm text-white placeholder:text-slate-400 focus:outline-none backdrop-blur-md"
                        />
                        <button
                          type="submit"
                          disabled={Boolean(syncProgress)}
                          className="h-12 px-6 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap shrink-0"
                        >
                          {syncProgress ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                          {syncProgress ? 'Loading...' : 'Add & Load'}
                        </button>
                      </div>
                      {(emptyFormError || (!syncProgress ? savedSources.find((s) => s.status === 'error')?.errorMessage : null)) && (
                        <p className="text-xs text-amber-300 flex items-center gap-1.5">
                          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                          <span>
                            {emptyFormError ||
                              savedSources.find((s) => s.status === 'error')?.errorMessage}
                          </span>
                        </p>
                      )}
                    </form>

                    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 pt-1 text-xs sm:text-sm text-slate-300">
                      <span>Up to {MAX_SAVED_SOURCES} websites</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span>Auto-loads all categories</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span>Video only</span>
                    </div>

                    <div className="pt-1">
                      <button
                        type="button"
                        onClick={() => setIsGitHubConfigOpen(true)}
                        className="inline-flex items-center gap-2 h-10 px-4 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] border border-white/15 text-xs sm:text-sm font-medium text-white backdrop-blur-md transition-colors cursor-pointer"
                      >
                        <Github className="w-4 h-4 text-[#6db5ff]" />
                        <span>Browse Free GitHub Streams</span>
                      </button>
                    </div>
                  </div>
                </div>
              </section>
            ) : (
              <div className="space-y-2 sm:space-y-4">
                {/* Spotlight Hero Carousel */}
                <HeroBanner
                  items={heroItems}
                  onPlay={handlePlayMedia}
                  watchlistIds={watchlistIds}
                  onToggleWatchlist={handleToggleWatchlist}
                  onOpenSources={() => setIsSourcesOpen(true)}
                />

                {/* Hotstar-style Source Hub Filter Strip (All Sites + Saved 1..3) */}
                {savedSources.length > 0 && (
                  <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 pt-2">
                    <div className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1" role="tablist" aria-label="Filter by saved website">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={activeSourceFilter === 'all'}
                        onClick={() => {
                          setActivePreviewId(null);
                          setActiveSourceFilter('all');
                        }}
                        className={`h-9 px-4 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                          activeSourceFilter === 'all'
                            ? 'bg-white text-[#070b14]'
                            : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
                        }`}
                      >
                        All Websites
                      </button>
                      {savedSources.map((src) => (
                        <button
                          key={src.id}
                          type="button"
                          role="tab"
                          aria-selected={activeSourceFilter === src.id}
                          onClick={() => {
                            setActivePreviewId(null);
                            setActiveSourceFilter(src.id);
                          }}
                          className={`h-9 px-4 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer inline-flex items-center gap-2 ${
                            activeSourceFilter === src.id
                              ? 'bg-[#1d7bf5] text-white'
                              : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
                          }`}
                        >
                          <span>{src.name}</span>
                          {src.status === 'syncing' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                        </button>
                      ))}
                      {savedSources.length < MAX_SAVED_SOURCES && (
                        <button
                          type="button"
                          onClick={() => {
                            setActivePreviewId(null);
                            setIsSourcesOpen(true);
                          }}
                          className="h-9 px-3.5 rounded-lg border border-dashed border-white/20 hover:border-white/40 text-xs sm:text-sm font-medium text-slate-300 hover:text-white whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          Add Site
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {/* Hotstar-style Content Hub Filter Strip (TV Shows, Movies, Sports, Specials, etc.) */}
                {homeHubFacets.hubs.length > 1 && (
                  <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 pt-2">
                    <div
                      className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1"
                      role="tablist"
                      aria-label="Filter home rows by content hub"
                    >
                      <button
                        type="button"
                        role="tab"
                        aria-selected={activeHubFilter === 'all'}
                        onClick={() => {
                          setActivePreviewId(null);
                          setActiveHubFilter('all');
                        }}
                        className={`h-8 px-3.5 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                          activeHubFilter === 'all'
                            ? 'bg-white/15 text-white border border-white/25'
                            : 'bg-[#0e1626] text-slate-300 border border-white/[0.06] hover:bg-[#162138] hover:text-white'
                        }`}
                      >
                        All Hubs
                      </button>
                      {homeHubFacets.hubs.map((hub) => (
                        <button
                          key={hub.id}
                          type="button"
                          role="tab"
                          aria-selected={activeHubFilter === hub.id}
                          onClick={() => {
                            setActivePreviewId(null);
                            setActiveHubFilter(hub.id);
                          }}
                          className={`h-8 px-3.5 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                            activeHubFilter === hub.id
                              ? 'bg-[#1d7bf5]/25 text-[#93cbff] border border-[#1d7bf5]/60'
                              : 'bg-[#0e1626] text-slate-300 border border-white/[0.06] hover:bg-[#162138] hover:text-white'
                          }`}
                        >
                          {hub.label}
                          <span className="ml-1.5 opacity-70 tabular-nums">{hub.count}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* Continue / Latest Videos Row */}
                <MediaCarousel
                  rowKey="latest-videos"
                  title="Latest Videos"
                  items={homeFilteredVideos.slice(0, 14)}
                  onPlay={handlePlayMedia}
                  watchlistIds={watchlistIds}
                  onToggleWatchlist={handleToggleWatchlist}
                  activePreviewId={activePreviewId}
                  onActivatePreview={setActivePreviewId}
                />

                {/* Naturally Ordered Multi-Episode Series Rows */}
                {homeSeriesGroups.length > 0 && (
                  <SeriesOrganizerSection
                    groups={homeSeriesGroups}
                    onPlay={handlePlayMedia}
                    watchlistIds={watchlistIds}
                    onToggleWatchlist={handleToggleWatchlist}
                    activePreviewId={activePreviewId}
                    onActivatePreview={setActivePreviewId}
                  />
                )}

                {/* Strictly Separated Website Sections — Each Saved Website Keeps Its Own Category Rows */}
                {homeSourceGroups.map((group, groupIdx) => (
                  <section
                    key={group.sourceId}
                    aria-label={`${group.sourceName} categories`}
                    className={`space-y-1 ${groupIdx > 0 ? 'pt-6 mt-4 border-t border-white/[0.08]' : 'pt-4'}`}
                  >
                    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 pb-1 flex flex-wrap items-baseline justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Globe className="w-4 h-4 text-[#6db5ff] shrink-0" aria-hidden="true" />
                        <h2 className="font-display text-xl sm:text-2xl font-bold text-white tracking-tight truncate">
                          {group.sourceName}
                        </h2>
                        {group.hostname && (
                          <span className="hidden sm:inline text-xs text-slate-400 truncate">
                            {group.hostname}
                          </span>
                        )}
                      </div>
                      <p className="text-xs text-slate-400 tabular-nums shrink-0">
                        {(() => {
                          const sStats = computeLibraryStats(mediaList, group.sourceId);
                          const srcObj = savedSources.find((s) => s.id === group.sourceId);
                          const parts = [
                            `${group.categoryCount} categor${group.categoryCount === 1 ? 'y' : 'ies'}`,
                            srcObj?.pagesScanned ? `${srcObj.pagesScanned} page${srcObj.pagesScanned === 1 ? '' : 's'}` : '',
                            `${group.videoCount} video title${group.videoCount === 1 ? '' : 's'}`,
                            `${sStats.withPreviews} preview${sStats.withPreviews === 1 ? '' : 's'}`,
                            `${sStats.playLinksAttached} play link${sStats.playLinksAttached === 1 ? '' : 's'} ready`,
                          ].filter(Boolean);
                          return parts.join(' · ');
                        })()}
                      </p>
                    </div>

                    {group.shelves.map((shelf) => (
                      <MediaCarousel
                        key={shelf.key}
                        rowKey={shelf.key}
                        title={shelf.name}
                        items={shelf.items}
                        onPlay={handlePlayMedia}
                        watchlistIds={watchlistIds}
                        onToggleWatchlist={handleToggleWatchlist}
                        onViewAll={() => handleOpenCategoryFromHome(shelf.key)}
                        activePreviewId={activePreviewId}
                        onActivatePreview={setActivePreviewId}
                      />
                    ))}
                  </section>
                ))}
              </div>
            )}
          </>
        )}

        {currentTab === 'categories' && (
          <CategoriesView
            savedSources={savedSources}
            activeSourceFilter={activeSourceFilter}
            onChangeSourceFilter={(id) => {
              setSelectedCategoryKey(null);
              setActiveSourceFilter(id);
            }}
            sourceGroups={sourceGroups}
            shelves={categoryShelves}
            selectedKey={selectedCategoryKey}
            onSelectKey={setSelectedCategoryKey}
            onPlay={handlePlayMedia}
            watchlistIds={watchlistIds}
            onToggleWatchlist={handleToggleWatchlist}
            onOpenSources={() => {
              setActivePreviewId(null);
              setIsSourcesOpen(true);
            }}
            activePreviewId={activePreviewId}
            onActivatePreview={setActivePreviewId}
          />
        )}

        {currentTab === 'watchlist' && (
          <PlaylistsView
            watchlist={watchlist}
            searchQuery={searchQuery}
            onPlay={handlePlayMedia}
            onRemoveFromWatchlist={(id) => setWatchlist((prev) => prev.filter((m) => m.id !== id))}
            onClearWatchlist={() => setWatchlist([])}
            onBrowseHome={() => setCurrentTab('home')}
            activePreviewId={activePreviewId}
            onActivatePreview={setActivePreviewId}
          />
        )}
      </main>

      {/* Video Player Modal */}
      {activeMediaForPlayer && (
        <VideoPlayerModal
          media={activeMediaForPlayer}
          onClose={() => {
            playRequestSeqRef.current++;
            setIsResolvingPlayer(false);
            setActiveMediaForPlayer(null);
          }}
          playlist={activeVideos}
          onSelectFromPlaylist={handlePlayMedia}
          onRefreshMedia={handleRefreshMediaPlayLink}
          onUpdateMediaDrm={handleUpdateMediaDrm}
          isResolving={isResolvingPlayer}
          vpnConfig={vpnConfig}
          vpnLocation={DEFAULT_VPN_LOCATION}
        />
      )}

      {/* 5-Website Saved Sources Manager Drawer */}
      <SourcesDrawerModal
        isOpen={isSourcesOpen}
        onClose={() => setIsSourcesOpen(false)}
        sources={savedSources}
        libraryItems={mediaList}
        syncProgress={syncProgress}
        onAddAndSyncSource={handleAddAndSyncSource}
        onSyncSource={syncSingleSource}
        onAttachSourceLinks={handleAttachLinksForSource}
        onSyncAll={handleSyncAll}
        onStopSync={handleStopSync}
        onRemoveSource={handleRemoveSource}
        onOpenServerSettings={() => {
          setIsSourcesOpen(false);
          setIsServerModalOpen(true);
        }}
        appLockEnabled={Boolean(appLockConfig?.enabled)}
        onOpenAppLock={() => {
          setIsSourcesOpen(false);
          setIsAppLockModalOpen(true);
        }}
        vpnEnabled={vpnConfig.enabled}
        onOpenVpn={() => {
          setIsSourcesOpen(false);
          setIsVpnModalOpen(true);
        }}
        hasSavedData={
          savedSources.length > 0 ||
          mediaList.length > 0 ||
          siteCategories.length > 0 ||
          watchlist.length > 0
        }
        onClearSavedData={handleClearSavedData}
        onPlayDirectStream={handlePlayDirectStream}
        autoUpdateEnabled={autoUpdateEnabled}
        onToggleAutoUpdate={handleToggleAutoUpdate}
        autoUpdateIntervalMinutes={autoUpdateIntervalMinutes}
        onUpdateAutoUpdateInterval={handleUpdateAutoUpdateInterval}
        crawlLimits={crawlLimits}
        onUpdateCrawlLimits={handleUpdateCrawlLimits}
        onResetCrawlLimits={handleResetCrawlLimits}
        activeScraperConfig={activeScraperConfig}
        onOpenGitHubConfig={() => {
          setIsSourcesOpen(false);
          setIsGitHubConfigOpen(true);
        }}
        onLoadGitHubUrl={(url) => {
          void handleLoadGitHubUrl(url);
        }}
      />

      {/* GitHub Free Streaming Hub Modal */}
      <GitHubConfigModal
        isOpen={isGitHubConfigOpen}
        onClose={() => setIsGitHubConfigOpen(false)}
        activeConfig={activeScraperConfig}
        onApplyConfig={handleApplyScraperConfig}
        onResetConfig={handleResetScraperConfig}
        onImportMediaItems={handleImportGitHubMediaItems}
        onClearGitHubStreams={handleClearGitHubStreams}
        githubStreamCount={mediaList.filter((m) => m.sourceId?.startsWith('github:')).length}
        onPlayStream={handlePlayMedia}
        onAddDiscoveredSource={handleAddDiscoveredGitHubSource}
        savedSourceCount={savedSources.length}
        maxSources={MAX_SAVED_SOURCES}
        initialAnalysis={pendingGitHubAnalysis}
        onClearInitialAnalysis={() => setPendingGitHubAnalysis(null)}
      />

      {/* VPN & Privacy Routing Settings Modal */}
      <VpnManagerModal
        isOpen={isVpnModalOpen}
        onClose={() => setIsVpnModalOpen(false)}
        vpnConfig={vpnConfig}
        onUpdateConfig={persistVpnConfig}
        onOpenServerSettings={() => {
          setIsVpnModalOpen(false);
          setIsServerModalOpen(true);
        }}
      />

      {/* App Lock Settings Modal */}
      <AppLockSettingsModal
        isOpen={isAppLockModalOpen}
        onClose={() => setIsAppLockModalOpen(false)}
        config={appLockConfig}
        onSaveConfig={persistAppLockConfig}
        onLockNow={handleLockNow}
      />

      {/* Android / Backend API Server URL Modal */}
      <ServerSettingsModal
        isOpen={isServerModalOpen}
        onClose={() => setIsServerModalOpen(false)}
        onSaved={() => {}}
      />

      {/* Mobile Bottom Navigation Bar — 4 Clean OTT Tabs */}
      <nav
        aria-label="Mobile Navigation"
        className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-[#070b14]/95 backdrop-blur-lg border-t border-white/[0.08] h-16 pb-[env(safe-area-inset-bottom)] grid grid-cols-4 items-center"
      >
        <button
          type="button"
          onClick={() => {
            setActivePreviewId(null);
            setCurrentTab('home');
            window.scrollTo({ top: 0 });
          }}
          className={`flex flex-col items-center justify-center gap-1 h-full cursor-pointer transition-colors ${
            currentTab === 'home' ? 'text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Home className={`w-5 h-5 ${currentTab === 'home' ? 'text-[#3b9eff]' : ''}`} />
          <span className="text-[11px] leading-none">Home</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setActivePreviewId(null);
            setCurrentTab('categories');
            setSelectedCategoryKey(null);
            window.scrollTo({ top: 0 });
          }}
          className={`flex flex-col items-center justify-center gap-1 h-full cursor-pointer transition-colors ${
            currentTab === 'categories' ? 'text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <LayoutGrid className={`w-5 h-5 ${currentTab === 'categories' ? 'text-[#3b9eff]' : ''}`} />
          <span className="text-[11px] leading-none">Categories</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setActivePreviewId(null);
            setCurrentTab('watchlist');
            window.scrollTo({ top: 0 });
          }}
          className={`flex flex-col items-center justify-center gap-1 h-full cursor-pointer transition-colors ${
            currentTab === 'watchlist' ? 'text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Bookmark className={`w-5 h-5 ${currentTab === 'watchlist' ? 'text-[#3b9eff]' : ''}`} />
          <span className="text-[11px] leading-none">My List</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setActivePreviewId(null);
            setIsSourcesOpen(true);
          }}
          className={`flex flex-col items-center justify-center gap-1 h-full cursor-pointer transition-colors ${
            isSourcesOpen ? 'text-white font-semibold' : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Globe className={`w-5 h-5 ${syncProgress ? 'animate-spin text-[#3b9eff]' : ''}`} />
          <span className="text-[11px] leading-none tabular-nums">
            Sites {savedSources.length}/{MAX_SAVED_SOURCES}
          </span>
        </button>
      </nav>
    </div>
  );
}
