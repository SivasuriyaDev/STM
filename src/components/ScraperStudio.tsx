import React, { useState, useRef } from 'react';
import {
  Radio,
  Search,
  ShieldCheck,
  ShieldAlert,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  Play,
  Sparkles,
  ExternalLink,
  Square,
  Layers,
  ChevronDown,
  ChevronUp,
  Film,
  Music,
  Server,
  Download,
  Globe,
  RefreshCw,
  LayoutGrid,
  ChevronLeft,
  ChevronRight,
  List,
  FolderOpen,
} from 'lucide-react';
import { DownloadCheckSummary, MediaItem, ScraperConfig, SiteCategory, VpnConfig } from '../types/index.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import { apiUrl } from '../utils/apiClient.ts';

interface CrawledPageReport {
  url: string;
  statusCode: number;
  mediaFound: number;
  timeTakenMs: number;
  skippedReason?: string;
}

interface ScraperStudioProps {
  onMediaExtracted: (items: MediaItem[]) => void;
  onSiteCategoriesDiscovered?: (categories: SiteCategory[]) => void;
  onPlay: (item: MediaItem) => void;
  vpnConfig: VpnConfig;
  activeConfig?: ScraperConfig;
  onOpenServerSettings?: () => void;
}

function mergeSiteCategories(existing: SiteCategory[], incoming: SiteCategory[]): SiteCategory[] {
  const map = new Map<string, SiteCategory>();
  for (const cat of existing) {
    map.set(cat.slug.toLowerCase(), { ...cat });
  }
  for (const cat of incoming) {
    const key = cat.slug.toLowerCase();
    const prev = map.get(key);
    if (!prev) {
      map.set(key, { ...cat });
    } else if (prev.source === 'section' && cat.source !== 'section' && cat.url) {
      map.set(key, { ...cat, itemCount: Math.max(prev.itemCount, cat.itemCount) });
    } else if (cat.itemCount > prev.itemCount) {
      map.set(key, { ...prev, itemCount: cat.itemCount });
    }
  }
  return Array.from(map.values()).sort((a, b) => {
    if (b.itemCount !== a.itemCount) return b.itemCount - a.itemCount;
    return a.name.localeCompare(b.name);
  });
}

function toCatSlug(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
}

export const ScraperStudio: React.FC<ScraperStudioProps> = ({
  onMediaExtracted,
  onSiteCategoriesDiscovered,
  onPlay,
  vpnConfig,
  activeConfig,
  onOpenServerSettings,
}) => {
  const [targetUrl, setTargetUrl] = useState('');
  const [deepCrawl, setDeepCrawl] = useState(true);
  const [mp4Only, setMp4Only] = useState(true);
  const [maxPagesLimit, setMaxPagesLimit] = useState(25);
  const [viewMode, setViewMode] = useState<'ott' | 'grid'>('ott');
  const [selectedSiteCat, setSelectedSiteCat] = useState<string>('all');
  const [loadingCategoryId, setLoadingCategoryId] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [securityBlockInfo, setSecurityBlockInfo] = useState<{
    code?: string;
    details?: string;
  } | null>(null);
  const [resultFilter, setResultFilter] = useState<'all' | 'mp4' | 'online-player' | 'catalog' | 'download' | 'audio'>('all');
  const [showPagesLog, setShowPagesLog] = useState(false);
  const [verifyingIds, setVerifyingIds] = useState<Set<string>>(() => new Set());
  const [resolvingIds, setResolvingIds] = useState<Set<string>>(() => new Set());
  const [resolveNotices, setResolveNotices] = useState<Record<string, string>>({});

  const [crawlCursor, setCrawlCursor] = useState<{
    seedUrl: string;
    remainingQueue: string[];
    visitedUrls: string[];
    seenStreamUrls: string[];
    hasMore: boolean;
  } | null>(null);

  const [lastResults, setLastResults] = useState<{
    count: number;
    items: MediaItem[];
    timeTakenMs: number;
    bytesReceived: number;
    targetUrl: string;
    pagesCrawled: CrawledPageReport[];
    siteCategories: SiteCategory[];
  } | null>(null);

  const stopRequestedRef = useRef(false);
  const abortControllerRef = useRef<AbortController | null>(null);

  const handleStop = () => {
    stopRequestedRef.current = true;
    abortControllerRef.current?.abort();
  };

  const runCrawlLoop = async (
    seedUrl: string,
    isContinuation = false
  ) => {
    stopRequestedRef.current = false;
    setIsLoading(true);
    setError(null);
    setSecurityBlockInfo(null);

    let queueUrls: string[] = isContinuation && crawlCursor ? [...crawlCursor.remainingQueue] : [];
    let visitedUrls: string[] = isContinuation && crawlCursor ? [...crawlCursor.visitedUrls] : [];
    let seenStreamUrls: string[] = isContinuation && crawlCursor ? [...crawlCursor.seenStreamUrls] : [];
    let accumulatedItems: MediaItem[] = isContinuation && lastResults ? [...lastResults.items] : [];
    let accumulatedPages: CrawledPageReport[] = isContinuation && lastResults ? [...lastResults.pagesCrawled] : [];
    let accumulatedCategories: SiteCategory[] = isContinuation && lastResults ? [...lastResults.siteCategories] : [];
    let totalTimeMs = isContinuation && lastResults ? lastResults.timeTakenMs : 0;
    let totalBytes = isContinuation && lastResults ? lastResults.bytesReceived : 0;

    if (!isContinuation) {
      setSelectedSiteCat('all');
      setLastResults({
        count: 0,
        items: [],
        timeTakenMs: 0,
        bytesReceived: 0,
        targetUrl: seedUrl,
        pagesCrawled: [],
        siteCategories: [],
      });
      setCrawlCursor(null);
    }

    const startPageCount = accumulatedPages.length;
    const effectiveLimit = deepCrawl ? startPageCount + maxPagesLimit : startPageCount + 1;
    let hasMore = true;

    try {
      while (hasMore && accumulatedPages.length < effectiveLimit && !stopRequestedRef.current) {
        const remainingAllowed = effectiveLimit - accumulatedPages.length;
        const batchSize = deepCrawl ? Math.min(6, remainingAllowed) : 1;

        const controller = new AbortController();
        abortControllerRef.current = controller;

        const res = await fetch(apiUrl('/api/scraper'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            url: seedUrl,
            deepCrawl,
            mp4Only,
            includeCatalog: true,
            maxPagesInBatch: batchSize,
            queueUrls: queueUrls.length > 0 ? queueUrls : undefined,
            visitedUrls: visitedUrls.length > 0 ? visitedUrls : undefined,
            seenStreamUrls: seenStreamUrls.length > 0 ? seenStreamUrls : undefined,
            userAgent: vpnConfig.stealthUserAgent,
          }),
        });

        const data = await res.json();

        if (!res.ok || !data.success) {
          if (data.error === 'SCRAPE_EXECUTION_FAILED' && data.message?.includes('SECURITY HARDENING')) {
            setSecurityBlockInfo({
              code: 'SSRF_THREAT_BLOCKED',
              details: data.message,
            });
          } else {
            setError(data.message || data.error || 'Failed to extract media from website');
          }
          break;
        }

        const newItems: MediaItem[] = Array.isArray(data.items) ? data.items : [];
        const newPages: CrawledPageReport[] = Array.isArray(data.pagesCrawled) ? data.pagesCrawled : [];
        const newCats: SiteCategory[] = Array.isArray(data.siteCategories) ? data.siteCategories : [];

        // Deduplicate newly arrived items by streamUrl
        const existingStreamKeys = new Set(accumulatedItems.map((i) => i.streamUrl.split('#')[0]));
        const uniqueNew = newItems.filter((i) => !existingStreamKeys.has(i.streamUrl.split('#')[0]));

        accumulatedItems = [...accumulatedItems, ...uniqueNew];
        accumulatedPages = [...accumulatedPages, ...newPages];
        accumulatedCategories = mergeSiteCategories(accumulatedCategories, newCats);
        totalTimeMs += Number(data.timeTakenMs || 0);
        totalBytes += Number(data.bytesReceived || 0);

        queueUrls = Array.isArray(data.remainingQueue) ? data.remainingQueue : [];
        visitedUrls = Array.isArray(data.visitedUrls) ? data.visitedUrls : [];
        seenStreamUrls = Array.isArray(data.seenStreamUrls) ? data.seenStreamUrls : [];
        hasMore = Boolean(data.hasMore) && queueUrls.length > 0;

        setLastResults({
          count: accumulatedItems.length,
          items: accumulatedItems,
          timeTakenMs: totalTimeMs,
          bytesReceived: totalBytes,
          targetUrl: seedUrl,
          pagesCrawled: accumulatedPages,
          siteCategories: accumulatedCategories,
        });

        setCrawlCursor({
          seedUrl,
          remainingQueue: queueUrls,
          visitedUrls,
          seenStreamUrls,
          hasMore,
        });

        if (uniqueNew.length > 0) {
          onMediaExtracted(uniqueNew);
        }
        if (accumulatedCategories.length > 0 && onSiteCategoriesDiscovered) {
          onSiteCategoriesDiscovered(accumulatedCategories);
        }

        // Stop if single-page mode or if nothing left in queue
        if (!deepCrawl || !hasMore) break;
      }

      if (accumulatedItems.length === 0 && !stopRequestedRef.current && !securityBlockInfo) {
        setError(
          `Scanned ${accumulatedPages.length} page(s), but no direct video/audio streams were found. This site may require a browser login or DRM-protected player.`
        );
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') {
        // User stopped scan cleanly
      } else {
        setError(err instanceof Error ? err.message : 'Network error executing scraper request');
      }
    } finally {
      abortControllerRef.current = null;
      setIsLoading(false);
    }
  };

  const handleScrape = async (urlToScrape?: string) => {
    const rawUrl = (urlToScrape || targetUrl).trim();
    if (!rawUrl) {
      setError('Please enter a website URL');
      return;
    }
    setResultFilter('all');
    await runCrawlLoop(rawUrl, false);
  };

  const handleContinueCrawl = async () => {
    if (!crawlCursor || !crawlCursor.hasMore) return;
    await runCrawlLoop(crawlCursor.seedUrl, true);
  };

  const handleLoadCategory = async (cat: SiteCategory) => {
    if (!cat.url || loadingCategoryId) return;
    setLoadingCategoryId(cat.id);
    setError(null);
    try {
      const res = await fetch(apiUrl('/api/scraper'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: cat.url,
          deepCrawl: true,
          mp4Only,
          includeCatalog: true,
          maxPagesInBatch: 4,
          userAgent: vpnConfig.stealthUserAgent,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        setError(data.message || data.error || `Could not load category "${cat.name}"`);
        return;
      }
      const rawItems: MediaItem[] = Array.isArray(data.items) ? data.items : [];
      const taggedItems = rawItems.map((i) => ({
        ...i,
        siteCategory: i.siteCategory || cat.name,
        siteCategoryUrl: i.siteCategoryUrl || cat.url,
      }));
      const incomingCats: SiteCategory[] = Array.isArray(data.siteCategories) ? data.siteCategories : [];

      setLastResults((prev) => {
        if (!prev) return prev;
        const existingKeys = new Set(prev.items.map((x) => x.streamUrl.split('#')[0]));
        const fresh = taggedItems.filter((x) => !existingKeys.has(x.streamUrl.split('#')[0]));
        const updatedItems = [...prev.items, ...fresh];
        const mergedCats = mergeSiteCategories(prev.siteCategories, incomingCats);
        if (onSiteCategoriesDiscovered && mergedCats.length > 0) {
          onSiteCategoriesDiscovered(mergedCats);
        }
        return {
          ...prev,
          count: updatedItems.length,
          items: updatedItems,
          timeTakenMs: prev.timeTakenMs + Number(data.timeTakenMs || 0),
          bytesReceived: prev.bytesReceived + Number(data.bytesReceived || 0),
          pagesCrawled: [...prev.pagesCrawled, ...(Array.isArray(data.pagesCrawled) ? data.pagesCrawled : [])],
          siteCategories: mergedCats,
        };
      });

      if (taggedItems.length > 0) {
        onMediaExtracted(taggedItems);
      }
      setSelectedSiteCat(cat.slug);
    } catch {
      setError(`Network error loading category "${cat.name}"`);
    } finally {
      setLoadingCategoryId(null);
    }
  };

  const handleVerifyDownload = async (item: MediaItem) => {
    if (item.playMode === 'external' || verifyingIds.has(item.id)) return;
    setVerifyingIds((prev) => {
      const next = new Set(prev);
      next.add(item.id);
      return next;
    });
    try {
      const res = await fetch(apiUrl('/api/scraper/check-download'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: item.streamUrl, userAgent: vpnConfig.stealthUserAgent }),
      });
      const data = await res.json();
      setLastResults((prev) => {
        if (!prev) return prev;
        const updatedItems = prev.items.map((existing) => {
          if (existing.id !== item.id) return existing;
          if (data.isDownloadableFile) {
            return {
              ...existing,
              streamUrl: data.finalUrl || existing.streamUrl,
              downloadAvailable: true,
              verificationStatus: 'verified' as const,
              fileSizeBytes: data.fileSizeBytes ?? existing.fileSizeBytes,
              fileSizeFormatted: data.fileSizeFormatted ?? existing.fileSizeFormatted,
              playMode: 'direct' as const,
            };
          }
          if (data.blocked) {
            return {
              ...existing,
              downloadAvailable: false,
              verificationStatus: 'blocked' as const,
            };
          }
          const lowerCt = String(data.contentType || '').toLowerCase();
          const isHtml = lowerCt.includes('text/html') || lowerCt.includes('application/xhtml');
          return {
            ...existing,
            downloadAvailable: false,
            verificationStatus: isHtml ? ('html-page' as const) : ('unreachable' as const),
          };
        });
        return { ...prev, items: updatedItems };
      });
    } catch {
      setLastResults((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          items: prev.items.map((existing) =>
            existing.id === item.id ? { ...existing, verificationStatus: 'unreachable' as const } : existing
          ),
        };
      });
    } finally {
      setVerifyingIds((prev) => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    }
  };

  const handlePreviewClick = async (item: MediaItem) => {
    if (item.sourceKind !== 'catalog') {
      if (item.playMode !== 'external') {
        onPlay(item);
      }
      return;
    }

    if (resolvingIds.has(item.id)) return;
    const detailUrl = item.detailPageUrl || item.streamUrl;
    if (!detailUrl) return;

    setResolvingIds((prev) => {
      const next = new Set(prev);
      next.add(item.id);
      return next;
    });
    setResolveNotices((prev) => {
      const next = { ...prev };
      delete next[item.id];
      return next;
    });

    try {
      const res = await fetch(apiUrl('/api/scraper/resolve-item'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: detailUrl,
          mp4Only,
          userAgent: vpnConfig.stealthUserAgent,
        }),
      });
      const data = await res.json();

      if (!res.ok || !data.success) {
        setResolveNotices((prev) => ({
          ...prev,
          [item.id]: data.error || 'Could not resolve this content page.',
        }));
        return;
      }

      const resolvedItems: MediaItem[] = Array.isArray(data.items) ? data.items : [];
      const bestItem: MediaItem | null = data.bestItem || resolvedItems[0] || null;

      if (!bestItem) {
        setResolveNotices((prev) => ({
          ...prev,
          [item.id]: mp4Only
            ? 'No .mp4 file or embedded stream found on this page.'
            : 'No playable stream found on this page.',
        }));
        return;
      }

      // Preserve the catalog card's attractive title & preview thumbnail if the resolved item lacks them
      const hydratedBest: MediaItem = {
        ...bestItem,
        title:
          bestItem.title && bestItem.title.length >= 4 && !/^video\s*\d*$/i.test(bestItem.title)
            ? bestItem.title
            : item.title,
        thumbnail: bestItem.thumbnail || item.thumbnail,
        description: bestItem.description || item.description,
        category: bestItem.category || item.category,
      };
      const hydratedList = resolvedItems.map((ri) =>
        ri.id === bestItem.id ? hydratedBest : { ...ri, thumbnail: ri.thumbnail || item.thumbnail }
      );

      setLastResults((prev) => {
        if (!prev) return prev;
        const withoutCatalog = prev.items.filter((x) => x.id !== item.id);
        const existingKeys = new Set(withoutCatalog.map((x) => x.streamUrl.split('#')[0]));
        const fresh = hydratedList.filter((x) => !existingKeys.has(x.streamUrl.split('#')[0]));
        const nextItems = [hydratedBest, ...fresh.filter((x) => x.id !== hydratedBest.id), ...withoutCatalog.filter((x) => x.streamUrl.split('#')[0] !== hydratedBest.streamUrl.split('#')[0])];
        return {
          ...prev,
          count: nextItems.length,
          items: nextItems,
        };
      });

      onMediaExtracted(hydratedList);

      if (hydratedBest.playMode === 'external' || hydratedBest.sourceKind === 'online-player') {
        setResolveNotices((prev) => ({
          ...prev,
          [hydratedBest.id]: 'Embedded stream found — tap Open Player to watch safely.',
        }));
      } else {
        onPlay(hydratedBest);
      }
    } catch {
      setResolveNotices((prev) => ({
        ...prev,
        [item.id]: 'Network error while resolving video stream.',
      }));
    } finally {
      setResolvingIds((prev) => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    }
  };

  const allItems = lastResults?.items || [];
  const mp4Count = allItems.filter(
    (i) => i.sourceKind !== 'catalog' && i.playMode !== 'external' && i.format === 'mp4'
  ).length;
  const audioCount = allItems.filter((i) => i.mediaType === 'audio').length;
  const catalogCount = allItems.filter((i) => i.sourceKind === 'catalog').length;
  const downloadCount = allItems.filter(
    (i) =>
      i.sourceKind !== 'catalog' &&
      i.playMode !== 'external' &&
      (!mp4Only || i.format === 'mp4') &&
      (i.downloadAvailable === true ||
        ((i.sourceKind === 'download' || i.hasDownloadHint === true) && i.verificationStatus !== 'html-page'))
  ).length;
  const onlinePlayerCount = allItems.filter(
    (i) => i.playMode === 'external' || i.sourceKind === 'online-player'
  ).length;

  const downloadSummary: DownloadCheckSummary = (() => {
    const isAllowedDl = (i: MediaItem) => !mp4Only || i.format === 'mp4';
    const verifiedDownloadFiles = allItems.filter(
      (i) =>
        i.sourceKind !== 'catalog' &&
        i.playMode !== 'external' &&
        i.verificationStatus === 'verified' &&
        i.downloadAvailable === true &&
        isAllowedDl(i)
    ).length;
    const candidateDownloadLinks = allItems.filter(
      (i) =>
        i.sourceKind !== 'catalog' &&
        i.playMode !== 'external' &&
        (i.sourceKind === 'download' || i.hasDownloadHint === true) &&
        i.verificationStatus === 'unchecked' &&
        isAllowedDl(i)
    ).length;
    const directStreamCount = allItems.filter(
      (i) => i.sourceKind !== 'catalog' && i.playMode !== 'external' && i.sourceKind !== 'online-player'
    ).length;
    const checkedCount = allItems.filter(
      (i) => i.verificationStatus && i.verificationStatus !== 'unchecked'
    ).length;
    const hasDownloadLinks = verifiedDownloadFiles > 0 || candidateDownloadLinks > 0;
    const note = verifiedDownloadFiles > 0
      ? `Tap Save on Verified ${mp4Only ? 'MP4 ' : ''}cards to download.${
          catalogCount > 0 ? ` Tap any of the ${catalogCount} content title previews to resolve & play.` : ''
        }`
      : candidateDownloadLinks > 0
      ? `Tap Verify on candidate ${mp4Only ? 'MP4 ' : ''}download links (detected by text or download symbol).`
      : onlinePlayerCount > 0
      ? `Embedded streaming player(s) found.${catalogCount > 0 ? ` Plus ${catalogCount} content title preview(s) — tap to find & play.` : ''}`
      : catalogCount > 0
      ? `Found ${catalogCount} content title(s) with previews. Click any preview card to resolve its .mp4 or embedded stream.`
      : 'No downloadable MP4 files or embedded streams found yet.';
    return {
      hasDownloadLinks,
      verifiedDownloadFiles,
      candidateDownloadLinks,
      directStreamCount,
      onlinePlayerCount,
      catalogCount,
      checkedCount,
      note,
    };
  })();

  const filteredItems = allItems.filter((item) => {
    if (selectedSiteCat !== 'all') {
      const itemSlug = item.siteCategory ? toCatSlug(item.siteCategory) : toCatSlug(item.category);
      if (itemSlug !== selectedSiteCat) return false;
    }
    if (resultFilter === 'all') return true;
    if (resultFilter === 'mp4') {
      return item.sourceKind !== 'catalog' && item.playMode !== 'external' && item.format === 'mp4';
    }
    if (resultFilter === 'catalog') {
      return item.sourceKind === 'catalog';
    }
    if (resultFilter === 'download') {
      return (
        item.sourceKind !== 'catalog' &&
        item.playMode !== 'external' &&
        (!mp4Only || item.format === 'mp4') &&
        (item.downloadAvailable === true ||
          ((item.sourceKind === 'download' || item.hasDownloadHint === true) && item.verificationStatus !== 'html-page'))
      );
    }
    if (resultFilter === 'online-player') {
      return item.playMode === 'external' || item.sourceKind === 'online-player';
    }
    return item.mediaType === resultFilter;
  });

  // Group extracted items dynamically by website-discovered category for OTT shelf display
  const siteCategoryGroups = (() => {
    const groups = new Map<string, { cat: SiteCategory; items: MediaItem[] }>();
    const discoveredCats = lastResults?.siteCategories || [];
    for (const c of discoveredCats) {
      groups.set(c.slug.toLowerCase(), { cat: { ...c, itemCount: 0 }, items: [] });
    }
    for (const item of filteredItems) {
      const catLabel = item.siteCategory || item.category;
      const slug = toCatSlug(catLabel) || 'general';
      const existing = groups.get(slug);
      if (existing) {
        existing.items.push(item);
        existing.cat.itemCount = existing.items.length;
      } else {
        groups.set(slug, {
          cat: {
            id: `cat-${slug}`,
            name: catLabel,
            slug,
            url: item.siteCategoryUrl || '',
            itemCount: 1,
            source: item.siteCategory ? 'section' : 'nav',
          },
          items: [item],
        });
      }
    }
    const allGroups = Array.from(groups.values());
    const populatedRows = allGroups
      .filter((g) => g.items.length > 0)
      .sort((a, b) => b.items.length - a.items.length);
    const emptySiteCategories = discoveredCats.filter((c) => {
      const g = groups.get(c.slug.toLowerCase());
      return !g || g.items.length === 0;
    });
    return { populatedRows, emptySiteCategories, allGroups };
  })();

  const renderMediaCard = (item: MediaItem, compactRail = false) => {
    const safeThumb = getSafeMediaUrl(item.thumbnail);
    const safeStreamUrl = getSafeMediaUrl(item.streamUrl);
    const isCatalog = item.sourceKind === 'catalog';
    const isExternalPlayer = item.playMode === 'external' || item.sourceKind === 'online-player';
    const isVerifying = verifyingIds.has(item.id);
    const isResolving = resolvingIds.has(item.id);
    const noticeMsg = resolveNotices[item.id];
    const canShowSave =
      Boolean(safeStreamUrl) &&
      !isCatalog &&
      !isExternalPlayer &&
      item.downloadAvailable !== false &&
      (!mp4Only || item.format === 'mp4');
    const canVerify =
      !isCatalog &&
      !isExternalPlayer &&
      (item.verificationStatus === 'unchecked' || item.verificationStatus === 'unreachable');

    return (
      <div
        key={item.id}
        className={`group bg-zinc-950 rounded-xl overflow-hidden border transition-all flex flex-col justify-between min-w-0 ${
          compactRail ? 'w-[74vw] max-w-[260px] sm:w-[270px] sm:max-w-none shrink-0 snap-start' : ''
        } ${
          isCatalog
            ? 'border-zinc-800 hover:border-purple-500/60'
            : 'border-zinc-800 hover:border-red-500/50'
        }`}
      >
        <div
          className={`relative aspect-video bg-zinc-900 overflow-hidden ${
            !isExternalPlayer ? 'cursor-pointer' : ''
          }`}
          onClick={!isExternalPlayer ? () => handlePreviewClick(item) : undefined}
        >
          {safeThumb ? (
            <img
              src={safeThumb}
              alt={item.title}
              className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-300"
              loading="lazy"
            />
          ) : (
            <div className="w-full h-full bg-gradient-to-br from-zinc-900 via-zinc-900 to-zinc-800 flex items-center justify-center">
              {isExternalPlayer ? (
                <Globe className="w-10 h-10 text-indigo-400/70" />
              ) : isCatalog ? (
                <LayoutGrid className="w-10 h-10 text-purple-400/70" />
              ) : item.mediaType === 'audio' ? (
                <Music className="w-10 h-10 text-cyan-500/60" />
              ) : (
                <Film className="w-10 h-10 text-red-500/60" />
              )}
            </div>
          )}
          <div
            className={`absolute inset-0 bg-black/40 transition-opacity flex items-center justify-center ${
              isResolving ? 'opacity-100' : 'opacity-100 sm:opacity-0 sm:group-hover:opacity-100'
            }`}
          >
            {isResolving ? (
              <div className="flex flex-col items-center gap-1.5 text-white">
                <Loader2 className="w-8 h-8 animate-spin text-purple-400" />
                <span className="text-[10px] font-semibold bg-black/70 px-2 py-0.5 rounded">
                  Finding stream...
                </span>
              </div>
            ) : isExternalPlayer && safeStreamUrl ? (
              <a
                href={safeStreamUrl}
                target="_blank"
                rel="noreferrer noopener"
                onClick={(e) => e.stopPropagation()}
                aria-label={`Open external player for ${item.title}`}
                className="w-10 h-10 sm:w-11 sm:h-11 rounded-full bg-indigo-600/90 hover:bg-indigo-500 text-white flex items-center justify-center shadow-lg sm:transform sm:group-hover:scale-110 transition"
              >
                <ExternalLink className="w-4 h-4 sm:w-5 sm:h-5" />
              </a>
            ) : (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  handlePreviewClick(item);
                }}
                aria-label={isCatalog ? `Find and play ${item.title}` : `Play ${item.title}`}
                className={`w-10 h-10 sm:w-11 sm:h-11 rounded-full text-white flex items-center justify-center shadow-lg sm:transform sm:group-hover:scale-110 transition cursor-pointer ${
                  isCatalog
                    ? 'bg-purple-600/90 hover:bg-purple-500'
                    : 'bg-red-600/90 hover:bg-red-500'
                }`}
              >
                <Play className="w-4 h-4 sm:w-5 sm:h-5 fill-white ml-0.5" />
              </button>
            )}
          </div>
          <span className="absolute bottom-2 right-2 px-1.5 py-0.5 rounded bg-black/80 text-[10px] font-mono text-white">
            {item.fileSizeFormatted || item.durationFormatted}
          </span>
          <span className="absolute top-2 left-2 px-2 py-0.5 rounded bg-red-600 text-[10px] font-bold text-white uppercase max-w-[calc(100%-6rem)] truncate">
            {item.siteCategory || item.category}
          </span>
          <div className="absolute top-2 right-2 flex items-center gap-1">
            {item.hasDownloadHint && !isCatalog && (
              <span
                title="Download symbol or link detected"
                className="p-0.5 rounded bg-emerald-950/95 text-emerald-300 border border-emerald-700/70"
              >
                <Download className="w-3 h-3" />
              </span>
            )}
            {isCatalog ? (
              <span className="px-1.5 py-0.5 rounded bg-purple-950/95 text-purple-200 border border-purple-700/70 text-[9px] font-mono font-bold uppercase">
                Title
              </span>
            ) : isExternalPlayer ? (
              <span className="px-1.5 py-0.5 rounded bg-indigo-950/95 text-indigo-300 border border-indigo-700/70 text-[9px] font-mono font-bold uppercase">
                Embed
              </span>
            ) : item.format === 'hls' || item.format === 'dash' ? (
              <span className="px-1.5 py-0.5 rounded bg-fuchsia-950/95 text-fuchsia-300 border border-fuchsia-700/70 text-[9px] font-mono font-bold uppercase">
                {item.format}
              </span>
            ) : item.verificationStatus === 'html-page' ? (
              <span className="px-1.5 py-0.5 rounded bg-amber-950/95 text-amber-300 border border-amber-700/70 text-[9px] font-mono font-bold uppercase">
                Page
              </span>
            ) : item.downloadAvailable === true ? (
              <span className="px-1.5 py-0.5 rounded bg-emerald-950/95 text-emerald-300 border border-emerald-700/70 text-[9px] font-mono font-bold uppercase">
                Verified
              </span>
            ) : item.format === 'mp4' ? (
              <span className="px-1.5 py-0.5 rounded bg-red-950/95 text-red-200 border border-red-700/70 text-[9px] font-mono font-bold uppercase">
                MP4
              </span>
            ) : null}
          </div>
        </div>

        <div className="p-3.5 space-y-2 flex-1 flex flex-col justify-between">
          <div className="min-w-0 space-y-1">
            <h4
              className="text-sm font-semibold text-white line-clamp-1 group-hover:text-red-400 transition"
              title={item.title}
            >
              {item.title}
            </h4>
            {item.description && (
              <p className="text-[11px] text-zinc-400 line-clamp-2 leading-snug" title={item.description}>
                {item.description}
              </p>
            )}
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-zinc-500">
              {item.artistOrCreator && (
                <span
                  className="text-zinc-300 font-medium truncate max-w-[140px]"
                  title={item.artistOrCreator}
                >
                  {item.artistOrCreator}
                </span>
              )}
              {item.views && <span>• {item.views}</span>}
              {item.uploadDate && <span className="font-mono">• {item.uploadDate}</span>}
            </div>
            <p className="text-[10px] text-zinc-600 font-mono truncate" title={item.detailPageUrl || item.streamUrl}>
              {item.detailPageUrl || item.streamUrl}
            </p>
            {noticeMsg && (
              <p className="text-[10px] text-amber-300 bg-amber-950/50 border border-amber-800/50 rounded-md px-2 py-1">
                {noticeMsg}
              </p>
            )}
          </div>

          <div className="flex items-center justify-between gap-2 pt-2 border-t border-zinc-800/80 text-[11px] text-zinc-400">
            <span className="font-mono text-amber-400 uppercase font-bold truncate">
              {isCatalog ? 'PREVIEW' : item.format}{' '}
              {(item.qualityLabel || item.resolution) && `• ${item.qualityLabel || item.resolution}`}
            </span>
            <div className="flex items-center gap-2 shrink-0">
              {canVerify && (
                <button
                  type="button"
                  onClick={() => handleVerifyDownload(item)}
                  disabled={isVerifying}
                  className="text-sky-400 hover:text-sky-300 font-semibold flex items-center gap-1 cursor-pointer disabled:opacity-50"
                  title="Check if this link serves a real downloadable file"
                >
                  {isVerifying ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <RefreshCw className="w-3 h-3" />
                  )}
                  Verify
                </button>
              )}
              {canShowSave && (
                <a
                  href={safeStreamUrl}
                  target="_blank"
                  rel="noreferrer noopener"
                  download
                  aria-label={`Download ${item.title}`}
                  className="text-emerald-400 hover:text-emerald-300 font-semibold flex items-center gap-1"
                  title="Download MP4 video file"
                >
                  <Download className="w-3 h-3" />
                  Save
                </a>
              )}
              {isExternalPlayer ? (
                safeStreamUrl ? (
                  <a
                    href={safeStreamUrl}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="text-indigo-400 hover:text-indigo-300 font-semibold flex items-center gap-1"
                    title="Open embedded player safely in a new tab"
                  >
                    Open Player <ExternalLink className="w-3 h-3" />
                  </a>
                ) : null
              ) : isCatalog ? (
                <button
                  type="button"
                  disabled={isResolving}
                  onClick={() => handlePreviewClick(item)}
                  className="text-purple-400 hover:text-purple-300 font-semibold flex items-center gap-1 cursor-pointer disabled:opacity-50"
                >
                  {isResolving ? 'Resolving...' : 'Find & Play'}
                  <Play className="w-3 h-3 fill-current" />
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => handlePreviewClick(item)}
                  className="text-red-400 hover:text-red-300 font-semibold flex items-center gap-1 cursor-pointer"
                >
                  Play <ExternalLink className="w-3 h-3" />
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="max-w-7xl mx-auto px-3 sm:px-6 lg:px-8 py-5 sm:py-8 space-y-6 sm:space-y-8">
      {/* Title Header */}
      <div className="bg-gradient-to-r from-zinc-900 via-zinc-900/90 to-zinc-950 p-4 sm:p-6 md:p-8 rounded-2xl border border-zinc-800 relative overflow-hidden shadow-2xl">
        <div className="absolute top-0 right-0 p-8 opacity-10 pointer-events-none hidden sm:block">
          <Radio className="w-64 h-64 text-red-500" />
        </div>

        <div className="max-w-3xl space-y-3 relative z-10">
          <div className="inline-flex flex-wrap items-center gap-2 px-3 py-1 rounded-full bg-red-950/70 border border-red-800/60 text-red-400 text-[11px] sm:text-xs font-semibold">
            <Sparkles className="w-3.5 h-3.5 shrink-0" />
            <span>Multi-Page Video Crawler & Smart Extraction</span>
          </div>
          <h2 className="text-xl sm:text-2xl md:text-3xl font-extrabold text-white tracking-tight">
            Universal Website Media Scraper
          </h2>
          <p className="text-zinc-400 text-xs sm:text-sm leading-relaxed">
            Paste any website URL or direct media link below. With Deep Crawl enabled, the hardened engine automatically follows pagination (<code className="text-zinc-300">?page=2</code>, <code className="text-zinc-300">rel=&quot;next&quot;</code>) and linked media pages to find every video and audio stream across the site while blocking SSRF and XSS.
          </p>
          <div className="flex flex-wrap items-center gap-3">
            {activeConfig?.name && (
              <p className="text-[11px] text-zinc-400 font-mono">
                Active Profile: <span className="text-emerald-400">{activeConfig.name}</span>
              </p>
            )}
            {onOpenServerSettings && (
              <button
                type="button"
                onClick={onOpenServerSettings}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-zinc-950/80 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-medium text-zinc-300 hover:text-white transition cursor-pointer"
              >
                <Server className="w-3.5 h-3.5 text-zinc-400" />
                API Server
              </button>
            )}
          </div>
        </div>

        {/* Input Bar */}
        <div className="mt-5 sm:mt-6 flex flex-col sm:flex-row items-stretch gap-2.5 sm:gap-3 relative z-10">
          <div className="relative flex-1 min-w-0">
            <Search className="w-4 h-4 sm:w-5 sm:h-5 absolute left-3.5 top-1/2 -translate-y-1/2 text-zinc-500" />
            <input
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && !isLoading && handleScrape()}
              placeholder="https://example.com"
              aria-label="Target website URL to scrape"
              disabled={isLoading}
              className="w-full bg-zinc-950 border border-zinc-700/80 rounded-xl pl-10 sm:pl-11 pr-4 py-3 text-xs sm:text-sm text-white placeholder-zinc-500 focus:outline-none focus:border-red-500 focus:ring-2 focus:ring-red-500/30 transition shadow-inner font-mono disabled:opacity-50"
            />
          </div>
          {isLoading ? (
            <button
              onClick={handleStop}
              className="px-5 sm:px-6 py-3 rounded-xl bg-zinc-800 hover:bg-zinc-700 border border-red-500/60 text-red-300 font-bold text-xs sm:text-sm flex items-center justify-center gap-2 transition cursor-pointer shrink-0"
            >
              <Square className="w-4 h-4 fill-red-400" />
              Stop Scan
            </button>
          ) : (
            <button
              onClick={() => handleScrape()}
              disabled={!targetUrl.trim()}
              className="px-5 sm:px-6 py-3 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white font-bold text-xs sm:text-sm flex items-center justify-center gap-2 shadow-lg shadow-red-600/30 transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed shrink-0"
            >
              <Radio className="w-4 h-4" />
              {deepCrawl ? 'Crawl All Videos' : 'Scrape Page'}
            </button>
          )}
        </div>

        {/* Multi-Page Crawl & MP4-Only Controls */}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-xs relative z-10 bg-zinc-950/60 border border-zinc-800/80 rounded-xl px-3.5 py-2.5">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <label className="flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={deepCrawl}
                disabled={isLoading}
                onChange={(e) => setDeepCrawl(e.target.checked)}
                className="w-4 h-4 accent-red-600 rounded cursor-pointer"
              />
              <span className="font-semibold text-zinc-200 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-red-400" />
                Deep Crawl (All Pages)
              </span>
            </label>

            <label className="flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={mp4Only}
                disabled={isLoading}
                onChange={(e) => setMp4Only(e.target.checked)}
                className="w-4 h-4 accent-emerald-500 rounded cursor-pointer"
              />
              <span className="font-semibold text-zinc-200 flex items-center gap-1.5">
                <Film className="w-3.5 h-3.5 text-emerald-400" />
                MP4 Only (.mp4 files + embeds)
              </span>
            </label>
          </div>

          {deepCrawl && (
            <div className="flex items-center gap-2">
              <span className="text-zinc-400">Pages per run:</span>
              <select
                value={maxPagesLimit}
                disabled={isLoading}
                onChange={(e) => setMaxPagesLimit(Number(e.target.value))}
                aria-label="Maximum pages per scan run"
                className="bg-zinc-900 border border-zinc-700 rounded-lg px-2 py-1 text-xs text-white font-mono focus:outline-none focus:border-red-500 cursor-pointer"
              >
                <option value={10}>10 pages</option>
                <option value={25}>25 pages</option>
                <option value={50}>50 pages</option>
                <option value={100}>100 pages</option>
              </select>
            </div>
          )}
        </div>

      </div>

      {/* Security Block Notification */}
      {securityBlockInfo && (
        <div className="bg-red-950/60 border border-red-800 rounded-2xl p-4 sm:p-6 text-red-200 space-y-3 animate-in fade-in duration-200">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-xl bg-red-900/60 text-red-400 shrink-0">
              <ShieldAlert className="w-5 h-5 sm:w-6 sm:h-6" />
            </div>
            <div className="min-w-0">
              <h3 className="font-bold text-sm sm:text-base text-white">Security Policy Enforced: Threat Blocked</h3>
              <p className="text-xs text-red-300 break-all">{securityBlockInfo.code}</p>
            </div>
          </div>
          <p className="text-xs font-mono bg-zinc-950/80 p-3 rounded-xl border border-red-900/40 text-red-300 break-all">
            {securityBlockInfo.details}
          </p>
          <p className="text-xs text-zinc-400 leading-relaxed">
            Defense mechanism: The scraper intercepted and rejected this connection before establishing a TCP socket, blocking SSRF, internal network exposure, or cloud metadata access.
          </p>
        </div>
      )}

      {/* Generic Error Notification */}
      {error && !securityBlockInfo && (
        <div className="bg-amber-950/50 border border-amber-800/80 rounded-2xl p-4 sm:p-5 text-amber-200 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1 min-w-0">
            <p className="font-semibold text-sm text-white">Notice</p>
            <p className="text-xs text-amber-300 break-words">{error}</p>
          </div>
        </div>
      )}

      {/* Live Crawl Progress & Results Showcase */}
      {lastResults && (isLoading || lastResults.pagesCrawled.length > 0 || lastResults.items.length > 0) && (
        <div className="bg-zinc-900/90 rounded-2xl border border-zinc-800 p-4 sm:p-6 space-y-5">
          {/* Header Stats */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-zinc-800/80 pb-4">
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2">
                {isLoading ? (
                  <Loader2 className="w-5 h-5 text-red-400 animate-spin shrink-0" />
                ) : (
                  <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                )}
                <h3 className="font-bold text-base sm:text-lg text-white">
                  {isLoading
                    ? `Scanning pages... ${lastResults.count} streams found`
                    : `Found ${lastResults.count} Media Streams`}
                </h3>
              </div>
              <p className="text-xs text-zinc-400 break-all">
                Site: <span className="font-mono text-zinc-300">{lastResults.targetUrl}</span>
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] sm:text-xs shrink-0">
              <span className="px-2.5 py-1 rounded-lg bg-zinc-800 text-zinc-200 font-mono">
                📄 {lastResults.pagesCrawled.length} pages
              </span>
              {crawlCursor && crawlCursor.remainingQueue.length > 0 && (
                <span className="px-2.5 py-1 rounded-lg bg-amber-950/70 text-amber-300 border border-amber-800/60 font-mono">
                  ⏳ {crawlCursor.remainingQueue.length} queued
                </span>
              )}
              <span className="px-2.5 py-1 rounded-lg bg-zinc-800 text-zinc-300 font-mono">
                ⚡ {(lastResults.timeTakenMs / 1000).toFixed(1)}s
              </span>
              <span className="px-2.5 py-1 rounded-lg bg-emerald-950 text-emerald-300 font-semibold border border-emerald-800 flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                SSRF Safe
              </span>
            </div>
          </div>

          {/* Download Availability Verdict Banner */}
          {allItems.length > 0 && (
            <div
              className={`rounded-xl px-3.5 py-3 border flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs ${
                downloadSummary.hasDownloadLinks
                  ? 'bg-emerald-950/45 border-emerald-700/60 text-emerald-200'
                  : 'bg-sky-950/45 border-sky-700/60 text-sky-200'
              }`}
            >
              <div className="flex items-start sm:items-center gap-2.5 min-w-0">
                {downloadSummary.hasDownloadLinks ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5 sm:mt-0" />
                ) : (
                  <Globe className="w-4 h-4 text-sky-400 shrink-0 mt-0.5 sm:mt-0" />
                )}
                <div className="min-w-0">
                  <p className="font-bold text-white">
                    {downloadSummary.hasDownloadLinks
                      ? `Download Links Available: ${downloadSummary.verifiedDownloadFiles} verified file(s)${
                          downloadSummary.candidateDownloadLinks > 0
                            ? `, ${downloadSummary.candidateDownloadLinks} candidate(s)`
                            : ''
                        }`
                      : 'Online Play Only — No Download Links Detected'}
                  </p>
                  <p className="text-[11px] opacity-85 break-words">{downloadSummary.note}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 shrink-0 font-mono text-[10px]">
                <span className="px-2 py-0.5 rounded bg-black/35 border border-white/10">
                  {downloadSummary.verifiedDownloadFiles} verified
                </span>
                <span className="px-2 py-0.5 rounded bg-black/35 border border-white/10">
                  {downloadSummary.onlinePlayerCount} online player
                </span>
              </div>
            </div>
          )}

          {/* Scanned Pages Breakdown (Collapsible) */}
          {lastResults.pagesCrawled.length > 0 && (
            <div className="bg-zinc-950/80 rounded-xl border border-zinc-800/90 overflow-hidden">
              <button
                type="button"
                onClick={() => setShowPagesLog((prev) => !prev)}
                className="w-full px-3.5 py-2.5 flex items-center justify-between text-xs font-semibold text-zinc-300 hover:bg-zinc-900/70 transition cursor-pointer"
              >
                <span>Scanned Pages Breakdown ({lastResults.pagesCrawled.length})</span>
                {showPagesLog ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </button>
              {showPagesLog && (
                <div className="max-h-44 overflow-y-auto divide-y divide-zinc-800/60 border-t border-zinc-800/80">
                  {lastResults.pagesCrawled.map((p, idx) => (
                    <div
                      key={`${p.url}-${idx}`}
                      className="px-3.5 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-[11px] font-mono"
                    >
                      <span className="text-zinc-300 break-all min-w-0">
                        {idx + 1}. {p.url}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        {p.skippedReason ? (
                          <span className="text-amber-400">{p.skippedReason}</span>
                        ) : (
                          <span className={p.statusCode >= 400 ? 'text-amber-400' : 'text-zinc-500'}>
                            HTTP {p.statusCode}
                          </span>
                        )}
                        <span
                          className={`px-1.5 py-0.5 rounded font-bold ${
                            p.mediaFound > 0
                              ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/60'
                              : 'bg-zinc-900 text-zinc-500'
                          }`}
                        >
                          +{p.mediaFound} media
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Continue Scanning Next Batch Button */}
          {!isLoading && crawlCursor?.hasMore && (
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-zinc-950/90 border border-red-900/50 rounded-xl p-3.5">
              <p className="text-xs text-zinc-300">
                <strong className="text-white">{crawlCursor.remainingQueue.length}</strong> more page(s) discovered on this website haven&apos;t been scanned yet.
              </p>
              <button
                onClick={handleContinueCrawl}
                className="px-4 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white font-bold text-xs flex items-center justify-center gap-1.5 transition cursor-pointer shrink-0"
              >
                <Layers className="w-3.5 h-3.5" />
                Scan Next {Math.min(maxPagesLimit, crawlCursor.remainingQueue.length)} Pages
              </button>
            </div>
          )}

          {/* Filter Chips + OTT / Grid Toggle */}
          {lastResults.items.length > 0 && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    onClick={() => setResultFilter('all')}
                    className={`px-3 py-1.5 rounded-lg font-semibold transition cursor-pointer ${
                      resultFilter === 'all' ? 'bg-red-600 text-white' : 'bg-zinc-800 text-zinc-300 hover:text-white'
                    }`}
                  >
                    All ({lastResults.items.length})
                  </button>
                  <button
                    onClick={() => setResultFilter('mp4')}
                    className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                      resultFilter === 'mp4' ? 'bg-red-600 text-white' : 'bg-zinc-800 text-zinc-300 hover:text-white'
                    }`}
                  >
                    <Film className="w-3.5 h-3.5" />
                    MP4 Files ({mp4Count})
                  </button>
                  <button
                    onClick={() => setResultFilter('online-player')}
                    className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                      resultFilter === 'online-player' ? 'bg-indigo-600 text-white' : 'bg-zinc-800 text-zinc-300 hover:text-white'
                    }`}
                  >
                    <Globe className="w-3.5 h-3.5" />
                    Embedded Streams ({onlinePlayerCount})
                  </button>
                  <button
                    onClick={() => setResultFilter('catalog')}
                    className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                      resultFilter === 'catalog' ? 'bg-purple-600 text-white' : 'bg-zinc-800 text-zinc-300 hover:text-white'
                    }`}
                  >
                    <LayoutGrid className="w-3.5 h-3.5" />
                    Content Titles ({catalogCount})
                  </button>
                  <button
                    onClick={() => setResultFilter('download')}
                    className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                      resultFilter === 'download' ? 'bg-emerald-600 text-white' : 'bg-zinc-800 text-zinc-300 hover:text-white'
                    }`}
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download Links ({downloadCount})
                  </button>
                  {!mp4Only && audioCount > 0 && (
                    <button
                      onClick={() => setResultFilter('audio')}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 transition cursor-pointer ${
                        resultFilter === 'audio' ? 'bg-cyan-600 text-white' : 'bg-zinc-800 text-zinc-300 hover:text-white'
                      }`}
                    >
                      <Music className="w-3.5 h-3.5" />
                      Audio ({audioCount})
                    </button>
                  )}
                </div>

                {/* OTT Shelf Rows vs Grid Toggle */}
                <div className="inline-flex items-center rounded-lg bg-zinc-950 border border-zinc-800 p-0.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => setViewMode('ott')}
                    className={`px-2.5 py-1 rounded-md font-semibold flex items-center gap-1 transition cursor-pointer ${
                      viewMode === 'ott' ? 'bg-red-600 text-white' : 'text-zinc-400 hover:text-white'
                    }`}
                  >
                    <List className="w-3.5 h-3.5" />
                    OTT Rows
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode('grid')}
                    className={`px-2.5 py-1 rounded-md font-semibold flex items-center gap-1 transition cursor-pointer ${
                      viewMode === 'grid' ? 'bg-red-600 text-white' : 'text-zinc-400 hover:text-white'
                    }`}
                  >
                    <LayoutGrid className="w-3.5 h-3.5" />
                    Grid
                  </button>
                </div>
              </div>

              {/* Website Categories Jump Bar */}
              {(siteCategoryGroups.populatedRows.length > 0 || siteCategoryGroups.emptySiteCategories.length > 0) && (
                <div className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1">
                  <span className="text-[11px] font-bold text-zinc-400 shrink-0 flex items-center gap-1">
                    <FolderOpen className="w-3.5 h-3.5 text-red-400" />
                    Categories:
                  </span>
                  <button
                    type="button"
                    onClick={() => setSelectedSiteCat('all')}
                    className={`px-2.5 py-1 rounded-full text-[11px] font-semibold shrink-0 transition cursor-pointer border ${
                      selectedSiteCat === 'all'
                        ? 'bg-white text-zinc-950 border-white'
                        : 'bg-zinc-950 text-zinc-300 border-zinc-700 hover:border-zinc-500'
                    }`}
                  >
                    All Categories
                  </button>
                  {siteCategoryGroups.populatedRows.map(({ cat, items }) => (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => setSelectedSiteCat(cat.slug)}
                      className={`px-2.5 py-1 rounded-full text-[11px] font-semibold shrink-0 transition cursor-pointer border ${
                        selectedSiteCat === cat.slug
                          ? 'bg-red-600 text-white border-red-500'
                          : 'bg-zinc-950 text-zinc-200 border-zinc-700 hover:border-red-500/60'
                      }`}
                    >
                      {cat.name} <span className="opacity-70 font-mono">({items.length})</span>
                    </button>
                  ))}
                  {siteCategoryGroups.emptySiteCategories.map((cat) => (
                    <button
                      key={cat.id}
                      type="button"
                      disabled={loadingCategoryId === cat.id}
                      onClick={() => handleLoadCategory(cat)}
                      title={`Fetch videos from ${cat.url}`}
                      className="px-2.5 py-1 rounded-full text-[11px] font-medium shrink-0 transition cursor-pointer border bg-zinc-900/70 text-zinc-400 border-dashed border-zinc-700 hover:border-emerald-500 hover:text-emerald-300 inline-flex items-center gap-1 disabled:opacity-60"
                    >
                      {loadingCategoryId === cat.id ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : (
                        <span>+</span>
                      )}
                      {cat.name}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* OTT Category-Wise Horizontal Shelves */}
          {viewMode === 'ott' && siteCategoryGroups.populatedRows.length > 0 && (
            <div className="space-y-6">
              {siteCategoryGroups.populatedRows.map(({ cat, items: rowItems }) => (
                <section key={cat.id} className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0 flex items-center gap-2">
                      <span className="w-1 h-5 rounded-full bg-red-600 shrink-0" />
                      <h4 className="text-sm sm:text-base font-extrabold text-white truncate">
                        {cat.name}
                      </h4>
                      <span className="text-xs font-mono text-zinc-500 shrink-0">
                        ({rowItems.length})
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {cat.url && cat.source !== 'section' && (
                        <button
                          type="button"
                          disabled={loadingCategoryId === cat.id}
                          onClick={() => handleLoadCategory(cat)}
                          className="px-2.5 py-1 rounded-lg bg-zinc-950 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-semibold text-zinc-300 hover:text-white inline-flex items-center gap-1 transition cursor-pointer disabled:opacity-50"
                        >
                          {loadingCategoryId === cat.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" />
                          ) : (
                            <RefreshCw className="w-3 h-3" />
                          )}
                          Load More
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          const el = document.getElementById(`ott-row-${cat.slug}`);
                          el?.scrollBy({ left: -520, behavior: 'smooth' });
                        }}
                        aria-label={`Scroll ${cat.name} left`}
                        className="hidden sm:flex w-7 h-7 rounded-lg bg-zinc-950 hover:bg-zinc-800 border border-zinc-800 text-zinc-400 hover:text-white items-center justify-center cursor-pointer"
                      >
                        <ChevronLeft className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          const el = document.getElementById(`ott-row-${cat.slug}`);
                          el?.scrollBy({ left: 520, behavior: 'smooth' });
                        }}
                        aria-label={`Scroll ${cat.name} right`}
                        className="hidden sm:flex w-7 h-7 rounded-lg bg-zinc-950 hover:bg-zinc-800 border border-zinc-800 text-zinc-400 hover:text-white items-center justify-center cursor-pointer"
                      >
                        <ChevronRight className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                  <div
                    id={`ott-row-${cat.slug}`}
                    className="flex items-stretch gap-3.5 overflow-x-auto no-scrollbar scroll-smooth pb-2 snap-x snap-mandatory"
                  >
                    {rowItems.map((item) => renderMediaCard(item, true))}
                  </div>
                </section>
              ))}

              {/* Unloaded Website Categories Discovered on the Site */}
              {selectedSiteCat === 'all' && siteCategoryGroups.emptySiteCategories.length > 0 && (
                <div className="bg-zinc-950/70 border border-zinc-800/80 rounded-xl p-3.5 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-bold text-zinc-200">
                    <FolderOpen className="w-4 h-4 text-emerald-400" />
                    More Categories Found on Website ({siteCategoryGroups.emptySiteCategories.length})
                  </div>
                  <p className="text-[11px] text-zinc-400">
                    Tap any category below to safely scan and load its videos into a dedicated OTT row:
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {siteCategoryGroups.emptySiteCategories.map((cat) => (
                      <button
                        key={cat.id}
                        type="button"
                        disabled={loadingCategoryId === cat.id}
                        onClick={() => handleLoadCategory(cat)}
                        className="px-3 py-1.5 rounded-lg bg-zinc-900 hover:bg-zinc-800 border border-zinc-700 hover:border-emerald-500 text-xs font-semibold text-zinc-200 hover:text-emerald-300 inline-flex items-center gap-1.5 transition cursor-pointer disabled:opacity-50"
                      >
                        {loadingCategoryId === cat.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                        {cat.name}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Classic Grid View */}
          {viewMode === 'grid' && filteredItems.length > 0 && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
              {filteredItems.map((item) => renderMediaCard(item, false))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
