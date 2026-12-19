import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { Home, LayoutGrid, Bookmark, Globe, Plus, Loader2, Square, AlertCircle, Check } from 'lucide-react';
import { Header, OttTab } from './components/Header.tsx';
import { HeroBanner } from './components/HeroBanner.tsx';
import { MediaCarousel } from './components/MediaCarousel.tsx';
import { VideoPreviewSurface } from './components/VideoPreviewSurface.tsx';
import { CategoriesView } from './components/CategoriesView.tsx';
import { PlaylistsView } from './components/PlaylistsView.tsx';
import { SourcesDrawerModal, SyncProgressState } from './components/SourcesDrawerModal.tsx';
import { VideoPlayerModal } from './components/VideoPlayerModal.tsx';
import { ServerSettingsModal } from './components/ServerSettingsModal.tsx';
import { AppLockScreen } from './components/AppLockScreen.tsx';
import { AppLockSettingsModal } from './components/AppLockSettingsModal.tsx';
import { VpnManagerModal } from './components/VpnManagerModal.tsx';
import emptyHeroBackdrop from './assets/images/cinema_empty_hero_1797630884142.jpg';
import { isSafeHttpUrl, getSafeMediaUrl, isDirectVideoPreviewUrl } from './utils/safeUrl.ts';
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
import { runScraperRequest, resolveItemRequest } from './services/scraperApi.ts';
import {
  MAX_SAVED_SOURCES,
  normalizeSourceUrl,
  canAddSource,
  createSavedSource,
  filterVideoOnlyItems,
  dedupeVideoItems,
  mergeDiscoveredCategories,
  planCategoryUrlsToAutoLoad,
  buildCategoryShelves,
  groupShelvesBySource,
} from './utils/sourceManager.ts';
import {
  MediaItem,
  SavedWebsiteSource,
  SiteCategory,
  VpnConfig,
} from './types/index.ts';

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
        tags: Array.isArray(item.tags) ? item.tags.filter((t): t is string => typeof t === 'string') : [],
      }))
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
  const [selectedCategoryKey, setSelectedCategoryKey] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [activeMediaForPlayer, setActiveMediaForPlayer] = useState<MediaItem | null>(null);
  const [activePreviewId, setActivePreviewId] = useState<string | null>(null);
  const [isSourcesOpen, setIsSourcesOpen] = useState<boolean>(false);
  const [isServerModalOpen, setIsServerModalOpen] = useState<boolean>(false);
  const [syncProgress, setSyncProgress] = useState<SyncProgressState | null>(null);
  const [emptyUrlInput, setEmptyUrlInput] = useState<string>('');
  const [emptyFormError, setEmptyFormError] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const stopFlagRef = useRef<boolean>(false);
  const lastActivityRef = useRef<number>(Date.now());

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
    try {
      localStorage.removeItem(STORAGE_SOURCES);
      localStorage.removeItem(STORAGE_MEDIA);
      localStorage.removeItem(STORAGE_CATEGORIES);
      localStorage.removeItem(STORAGE_WATCHLIST);
      localStorage.removeItem(PREFERRED_QUALITY_STORAGE_KEY);
    } catch {}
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

  /**
   * Automatically crawls a saved website's homepage, discovers ALL categories,
   * and then automatically loads every discovered category page into OTT rows.
   */
  const syncSingleSource = useCallback(async (source: SavedWebsiteSource) => {
    stopFlagRef.current = false;
    abortRef.current = new AbortController();
    const signal = abortRef.current.signal;

    setSavedSources((prev) =>
      prev.map((s) => (s.id === source.id ? { ...s, status: 'syncing', errorMessage: undefined } : s))
    );

    let sourceVideosCount = 0;
    let discoveredCats: SiteCategory[] = [];
    let visitedUrls: string[] = [source.url];

    setSyncProgress({
      sourceId: source.id,
      sourceName: source.name,
      stage: 'Scanning homepage & discovering categories',
      loadedCategories: 0,
      totalCategories: 0,
      videosFound: 0,
    });

    try {
      const routing = getEffectiveRoutingParams(vpnConfigRef.current);
      // Step 1: Initial homepage crawl (video-only + catalog titles + all website categories)
      const data = await runScraperRequest(
        {
          url: source.url,
          deepCrawl: true,
          mp4Only: true,
          includeCatalog: true,
          maxPagesInBatch: 6,
          userAgent: routing.userAgent,
          dohProvider: routing.dohProvider,
          proxyUrl: routing.proxyUrl,
        },
        signal
      );

      const initialItems = filterVideoOnlyItems(
        (Array.isArray(data.items) ? data.items : []).map((i: MediaItem) => ({
          ...i,
          sourceId: source.id,
          sourceName: source.name,
        }))
      );
      sourceVideosCount += initialItems.length;

      if (Array.isArray(data.visitedUrls)) {
        visitedUrls = Array.from(new Set([...visitedUrls, ...data.visitedUrls]));
      }

      const rawCats: SiteCategory[] = Array.isArray(data.siteCategories)
        ? data.siteCategories.map((c: SiteCategory) => ({
            ...c,
            id: `${source.id}-${c.slug}`,
            sourceId: source.id,
            sourceName: source.name,
          }))
        : [];
      discoveredCats = rawCats;

      // Immediately push initial items and discovered categories so OTT rows render right away
      if (initialItems.length > 0) {
        setMediaList((prev) => dedupeVideoItems(prev, initialItems));
      }
      if (discoveredCats.length > 0) {
        setSiteCategories((prev) => mergeDiscoveredCategories(prev, discoveredCats));
      }

      // Step 2: Automatically load EVERY discovered playlist/category URL (prioritizing exact URL categories)
      const catsToLoad = planCategoryUrlsToAutoLoad(discoveredCats, visitedUrls, 18);

      for (let i = 0; i < catsToLoad.length; i++) {
        if (stopFlagRef.current) break;
        const cat = catsToLoad[i];

        setSyncProgress({
          sourceId: source.id,
          sourceName: source.name,
          stage: `Loading category ${i + 1}/${catsToLoad.length}: ${cat.name}`,
          loadedCategories: i,
          totalCategories: catsToLoad.length,
          videosFound: sourceVideosCount,
        });

        try {
          const catRouting = getEffectiveRoutingParams(vpnConfigRef.current);
          const catData = await runScraperRequest(
            {
              url: cat.url,
              deepCrawl: false,
              mp4Only: true,
              includeCatalog: true,
              maxPagesInBatch: 2,
              userAgent: catRouting.userAgent,
              dohProvider: catRouting.dohProvider,
              proxyUrl: catRouting.proxyUrl,
            },
            signal
          );
          if (!catData?.success) continue;

          const catItems = filterVideoOnlyItems(
            (Array.isArray(catData.items) ? catData.items : []).map((item: MediaItem) => ({
              ...item,
              siteCategory: item.siteCategory || cat.name,
              siteCategoryUrl: item.siteCategoryUrl || cat.url,
              sourceId: source.id,
              sourceName: source.name,
            }))
          );

          if (catItems.length > 0) {
            sourceVideosCount += catItems.length;
            setMediaList((prev) => dedupeVideoItems(prev, catItems));
          }
          // Update category count live
          setSiteCategories((prev) =>
            prev.map((c) =>
              c.sourceId === source.id && c.slug === cat.slug
                ? { ...c, itemCount: Math.max(c.itemCount, catItems.length) }
                : c
            )
          );
        } catch (err) {
          if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
            break;
          }
          // Continue loading remaining categories even if one fails
        }
      }

      setSavedSources((prev) =>
        prev.map((s) =>
          s.id === source.id
            ? {
                ...s,
                status: 'ready',
                lastSyncedAt: new Date().toISOString(),
                categoryCount: discoveredCats.length,
                videoCount: sourceVideosCount,
                errorMessage: undefined,
              }
            : s
        )
      );
    } catch (err) {
      if (stopFlagRef.current || (err instanceof DOMException && err.name === 'AbortError')) {
        setSavedSources((prev) =>
          prev.map((s) => (s.id === source.id ? { ...s, status: 'ready', categoryCount: discoveredCats.length, videoCount: sourceVideosCount } : s))
        );
      } else {
        const message = err instanceof Error ? err.message : 'Unable to sync website.';
        setEmptyFormError(message);
        setSavedSources((prev) =>
          prev.map((s) => (s.id === source.id ? { ...s, status: 'error', errorMessage: message } : s))
        );
      }
    } finally {
      setSyncProgress(null);
      abortRef.current = null;
    }
  }, []);

  const handleAddAndSyncSource = useCallback(
    async (url: string, hostname: string, customName?: string) => {
      const newSource = createSavedSource(url, hostname, customName);
      setSavedSources((prev) => [...prev, newSource]);
      await syncSingleSource(newSource);
    },
    [syncSingleSource]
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

  const handleEmptyQuickAdd = (e: React.FormEvent) => {
    e.preventDefault();
    setEmptyFormError(null);
    const normalized = normalizeSourceUrl(emptyUrlInput);
    if (!normalized.valid) {
      setEmptyFormError(normalized.error);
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

  // Auto-resolve catalog preview items into playable .mp4 or embedded stream URLs on click
  const handlePlayMedia = useCallback(async (item: MediaItem) => {
    setActivePreviewId(null);
    if (item.sourceKind !== 'catalog') {
      setActiveMediaForPlayer(item);
      return;
    }
    const detailUrl = item.detailPageUrl || item.streamUrl;
    if (!detailUrl) return;

    try {
      const routing = getEffectiveRoutingParams(vpnConfigRef.current);
      const data = await resolveItemRequest({
        url: detailUrl,
        mp4Only: true,
        userAgent: routing.userAgent,
        dohProvider: routing.dohProvider,
        proxyUrl: routing.proxyUrl,
      });
      const best: MediaItem | null = data?.bestItem || null;
      if (data?.success && best) {
        const directVariants: MediaItem[] = Array.isArray(data.items)
          ? data.items.filter(
              (v: MediaItem) =>
                v &&
                v.mediaType === 'video' &&
                v.playMode !== 'external' &&
                isSafeHttpUrl(v.streamUrl)
            )
          : [];
        const hydrated: MediaItem = {
          ...best,
          title: best.title && best.title.length >= 4 ? best.title : item.title,
          thumbnail: best.thumbnail || item.thumbnail,
          description: best.description || item.description,
          category: best.category || item.category,
          siteCategory: item.siteCategory || best.siteCategory,
          sourceId: item.sourceId,
          sourceName: item.sourceName,
          qualityVariants: directVariants.length > 0 ? directVariants : undefined,
        };
        setMediaList((prev) => dedupeVideoItems(prev, [hydrated]));
        setActiveMediaForPlayer(hydrated);
        return;
      }
    } catch {
      // Open modal with original item so user sees honest playback status
    }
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

  const categoryShelves = useMemo(
    () => buildCategoryShelves(siteCategories, mediaList, activeSourceFilter, searchQuery),
    [siteCategories, mediaList, activeSourceFilter, searchQuery]
  );

  const sourceGroups = useMemo(
    () => groupShelvesBySource(savedSources, categoryShelves),
    [savedSources, categoryShelves]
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

      {/* Slim Global Auto-Sync Progress Bar */}
      {syncProgress && (
        <div className="w-full bg-[#0e1b33] border-b border-[#1d7bf5]/30">
          <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-2.5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0 text-xs sm:text-sm text-slate-200">
              <Loader2 className="w-4 h-4 text-[#3b9eff] animate-spin shrink-0" />
              <span className="truncate">
                <strong className="text-white">{syncProgress.sourceName}</strong> — {syncProgress.stage}
              </span>
              <span className="hidden sm:inline text-slate-400 tabular-nums shrink-0">
                · {syncProgress.videosFound} videos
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
          {syncProgress.totalCategories > 0 && (
            <div className="h-[2px] w-full bg-white/5">
              <div
                className="h-full bg-[#1d7bf5] transition-all duration-300"
                style={{
                  width: `${Math.min(
                    100,
                    Math.round((syncProgress.loadedCategories / syncProgress.totalCategories) * 100)
                  )}%`,
                }}
              />
            </div>
          )}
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
                {activeVideos.length === 0 ? (
                  <p className="text-sm text-slate-400 py-10">No videos match your search.</p>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-4 gap-y-6">
                    {activeVideos.map((item) => {
                      const previewKey = `search::${item.id}`;
                      const safeUrl = getSafeMediaUrl(item.streamUrl);
                      const isExternal = item.playMode === 'external' || item.sourceKind === 'online-player';
                      const inWatchlist = watchlistIds.has(item.id);
                      const hasPreview = Boolean(item.previewVideoUrl);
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
                            <p className="text-xs text-slate-400 truncate">
                              {[item.siteCategory || item.category, item.sourceName || ''].filter(Boolean).join(' · ')}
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
                        Save up to 3 websites and every video category loads automatically into clean, browsable rows — ready to watch in one place.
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
                          placeholder="Paste website link (e.g. https://example.com)"
                          aria-label="Website URL to save"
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

                    <div className="flex items-center gap-5 pt-1 text-xs sm:text-sm text-slate-300">
                      <span>Up to 3 websites</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span>Auto-loads all categories</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span>Video only</span>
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

                {/* Continue / Latest Videos Row */}
                <MediaCarousel
                  rowKey="latest-videos"
                  title="Latest Videos"
                  items={activeVideos.slice(0, 14)}
                  onPlay={handlePlayMedia}
                  watchlistIds={watchlistIds}
                  onToggleWatchlist={handleToggleWatchlist}
                  activePreviewId={activePreviewId}
                  onActivatePreview={setActivePreviewId}
                />

                {/* Strictly Separated Website Sections — Each Saved Website Keeps Its Own Category Rows */}
                {sourceGroups.map((group, groupIdx) => (
                  <section
                    key={group.sourceId}
                    aria-label={`${group.sourceName} categories`}
                    className={`space-y-1 ${groupIdx > 0 ? 'pt-6 mt-4 border-t border-white/[0.08]' : 'pt-4'}`}
                  >
                    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 pb-1 flex flex-wrap items-baseline justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span className="w-1 h-5 rounded-full bg-[#1d7bf5] shrink-0" aria-hidden="true" />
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
                        {group.categoryCount} categor{group.categoryCount === 1 ? 'y' : 'ies'} · {group.videoCount} video{group.videoCount === 1 ? '' : 's'}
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
          onClose={() => setActiveMediaForPlayer(null)}
          playlist={activeVideos}
          onSelectFromPlaylist={(item) => setActiveMediaForPlayer(item)}
          vpnConfig={vpnConfig}
          vpnLocation={DEFAULT_VPN_LOCATION}
        />
      )}

      {/* 3-Website Saved Sources Manager Drawer */}
      <SourcesDrawerModal
        isOpen={isSourcesOpen}
        onClose={() => setIsSourcesOpen(false)}
        sources={savedSources}
        syncProgress={syncProgress}
        onAddAndSyncSource={handleAddAndSyncSource}
        onSyncSource={syncSingleSource}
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
