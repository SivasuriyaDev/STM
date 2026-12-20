import React, { useEffect, useState } from 'react';
import {
  X,
  Plus,
  RefreshCw,
  Trash2,
  Loader2,
  Square,
  Server,
  Lock,
  Shield,
  AlertCircle,
  CheckCircle2,
  Link2,
  KeyRound,
  Play,
  ChevronDown,
  ChevronUp,
  Github,
  SlidersHorizontal,
  RotateCcw,
  Clock,
} from 'lucide-react';
import {
  CrawlLimitsConfig,
  DrmSystemType,
  MediaItem,
  SavedWebsiteSource,
  ScraperConfig,
  SyncProgressState,
} from '../types/index.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import { isHlsStreamUrl } from '../utils/playbackRecovery.ts';
import { isDashStreamUrl, parseClearKeyInput, sanitizeDrmConfig } from '../utils/drmSupport.ts';
import {
  MAX_SAVED_SOURCES,
  DEFAULT_CRAWL_LIMITS,
  MAX_CUSTOM_CRAWL_LIMIT,
  AUTO_UPDATE_INTERVAL_PRESETS,
  DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES,
  MIN_AUTO_UPDATE_INTERVAL_MINUTES,
  MAX_AUTO_UPDATE_INTERVAL_MINUTES,
  formatAutoUpdateIntervalLabel,
  normalizeSourceUrl,
  canAddSource,
  computeLibraryStats,
  formatRelativeSyncTime,
  isRetryableMediaLink,
  isGitHubStreamingUrl,
} from '../utils/sourceManager.ts';

export type { SyncProgressState };

interface SourcesDrawerModalProps {
  isOpen: boolean;
  onClose: () => void;
  sources: SavedWebsiteSource[];
  libraryItems?: MediaItem[];
  syncProgress: SyncProgressState | null;
  onAddAndSyncSource: (url: string, hostname: string, customName?: string) => void;
  onSyncSource: (source: SavedWebsiteSource) => void;
  onAttachSourceLinks?: (source: SavedWebsiteSource) => void;
  onSyncAll: () => void;
  onStopSync: () => void;
  onRemoveSource: (sourceId: string) => void;
  onOpenServerSettings: () => void;
  appLockEnabled?: boolean;
  onOpenAppLock?: () => void;
  vpnEnabled?: boolean;
  onOpenVpn?: () => void;
  hasSavedData?: boolean;
  onClearSavedData?: () => void;
  onPlayDirectStream?: (item: MediaItem) => void;
  autoUpdateEnabled?: boolean;
  onToggleAutoUpdate?: () => void;
  autoUpdateIntervalMinutes?: number;
  onUpdateAutoUpdateInterval?: (minutes: number) => void;
  crawlLimits?: CrawlLimitsConfig;
  onUpdateCrawlLimits?: (next: CrawlLimitsConfig) => void;
  onResetCrawlLimits?: () => void;
  activeScraperConfig?: ScraperConfig | null;
  onOpenGitHubConfig?: () => void;
  onLoadGitHubUrl?: (url: string) => void;
}

function formatLimitLabel(val: number | null, unitSingular: string, unitPlural: string): string {
  if (val === null) return `Unlimited ${unitPlural}`;
  return `${val} ${val === 1 ? unitSingular : unitPlural}`;
}

function getProgressPercent(progress: SyncProgressState): number {
  if (progress.step === 1) return 15;
  if (progress.step === 2) {
    if (progress.totalCategories <= 0) return 35;
    return 20 + Math.round((progress.loadedCategories / progress.totalCategories) * 45);
  }
  if (progress.linksTotal <= 0) return 90;
  return 65 + Math.round((progress.linksAttached / progress.linksTotal) * 35);
}

export const SourcesDrawerModal: React.FC<SourcesDrawerModalProps> = ({
  isOpen,
  onClose,
  sources,
  libraryItems = [],
  syncProgress,
  onAddAndSyncSource,
  onSyncSource,
  onAttachSourceLinks,
  onSyncAll,
  onStopSync,
  onRemoveSource,
  onOpenServerSettings,
  appLockEnabled = false,
  onOpenAppLock,
  vpnEnabled = false,
  onOpenVpn,
  hasSavedData = false,
  onClearSavedData,
  onPlayDirectStream,
  autoUpdateEnabled = true,
  onToggleAutoUpdate,
  autoUpdateIntervalMinutes = DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES,
  onUpdateAutoUpdateInterval,
  crawlLimits = DEFAULT_CRAWL_LIMITS,
  onUpdateCrawlLimits,
  onResetCrawlLimits,
  activeScraperConfig = null,
  onOpenGitHubConfig,
  onLoadGitHubUrl,
}) => {
  const [urlInput, setUrlInput] = useState('');
  const [labelInput, setLabelInput] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearedNotice, setClearedNotice] = useState(false);
  const [showAutoUpdateTime, setShowAutoUpdateTime] = useState(false);
  const [customIntervalDraft, setCustomIntervalDraft] = useState(String(autoUpdateIntervalMinutes));
  const [showCrawlLimits, setShowCrawlLimits] = useState(false);

  // Direct Stream / DRM quick launcher state
  const [showDirectDrm, setShowDirectDrm] = useState(false);
  const [directStreamUrl, setDirectStreamUrl] = useState('');
  const [directTitle, setDirectTitle] = useState('');
  const [directDrmSystem, setDirectDrmSystem] = useState<'none' | DrmSystemType>('none');
  const [directLicenseUrl, setDirectLicenseUrl] = useState('');
  const [directClearKeys, setDirectClearKeys] = useState('');
  const [directUseProxy, setDirectUseProxy] = useState(false);
  const [directError, setDirectError] = useState<string | null>(null);

  useEffect(() => {
    setCustomIntervalDraft(String(autoUpdateIntervalMinutes));
  }, [autoUpdateIntervalMinutes]);

  if (!isOpen) return null;

  const handleCustomIntervalChange = (rawValue: string) => {
    setCustomIntervalDraft(rawValue);
    if (!onUpdateAutoUpdateInterval) return;
    const trimmed = rawValue.trim();
    if (!trimmed) return;
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed) || parsed < MIN_AUTO_UPDATE_INTERVAL_MINUTES) return;
    const clamped = Math.min(Math.floor(parsed), MAX_AUTO_UPDATE_INTERVAL_MINUTES);
    onUpdateAutoUpdateInterval(clamped);
  };

  const handleCustomIntervalBlur = () => {
    if (!onUpdateAutoUpdateInterval) return;
    const trimmed = customIntervalDraft.trim();
    const parsed = Number(trimmed);
    if (!trimmed || !Number.isFinite(parsed) || parsed < MIN_AUTO_UPDATE_INTERVAL_MINUTES) {
      setCustomIntervalDraft(String(autoUpdateIntervalMinutes));
      return;
    }
    const clamped = Math.max(
      MIN_AUTO_UPDATE_INTERVAL_MINUTES,
      Math.min(Math.floor(parsed), MAX_AUTO_UPDATE_INTERVAL_MINUTES)
    );
    onUpdateAutoUpdateInterval(clamped);
    setCustomIntervalDraft(String(clamped));
  };

  const isDefaultCrawlLimits =
    crawlLimits.maxPagesPerSync === DEFAULT_CRAWL_LIMITS.maxPagesPerSync &&
    crawlLimits.maxCategories === DEFAULT_CRAWL_LIMITS.maxCategories &&
    crawlLimits.maxLinksToResolve === DEFAULT_CRAWL_LIMITS.maxLinksToResolve;

  const updateLimitField = (field: keyof CrawlLimitsConfig, value: number | null) => {
    if (!onUpdateCrawlLimits) return;
    onUpdateCrawlLimits({
      ...crawlLimits,
      [field]: value,
    });
  };

  const handleNumericLimitInput = (field: keyof CrawlLimitsConfig, rawValue: string) => {
    if (!onUpdateCrawlLimits) return;
    const trimmed = rawValue.trim();
    if (!trimmed) {
      updateLimitField(field, null);
      return;
    }
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed) || parsed <= 0) return;
    const clamped = Math.max(1, Math.min(Math.floor(parsed), MAX_CUSTOM_CRAWL_LIMIT));
    updateLimitField(field, clamped);
  };

  const isBusy = Boolean(syncProgress);
  const canAddMore = sources.length < MAX_SAVED_SOURCES;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const normalized = normalizeSourceUrl(urlInput);
    if (!normalized.valid) {
      setFormError(normalized.error);
      return;
    }
    if (isGitHubStreamingUrl(normalized.url) && onLoadGitHubUrl) {
      setUrlInput('');
      setLabelInput('');
      onClose();
      onLoadGitHubUrl(normalized.url);
      return;
    }
    const check = canAddSource(sources, normalized.url, normalized.hostname);
    if (!check.allowed) {
      setFormError(check.reason);
      return;
    }
    onAddAndSyncSource(normalized.url, normalized.hostname, labelInput);
    setUrlInput('');
    setLabelInput('');
  };

  const handleLaunchDirectStream = (e: React.FormEvent) => {
    e.preventDefault();
    if (!onPlayDirectStream) return;
    setDirectError(null);

    const safeStream = getSafeMediaUrl(directStreamUrl.trim());
    if (!safeStream) {
      setDirectError('Enter a valid https:// or http:// stream URL (.mpd, .m3u8, .mp4).');
      return;
    }

    let parsedClearKeys: Record<string, string> | undefined;
    if (directDrmSystem === 'clearkey') {
      parsedClearKeys = parseClearKeyInput(directClearKeys);
      if (!parsedClearKeys) {
        setDirectError('Enter ClearKey pair as keyId:key (32-char hex or base64url).');
        return;
      }
    } else if (directDrmSystem !== 'none' && directLicenseUrl.trim() && !getSafeMediaUrl(directLicenseUrl.trim())) {
      setDirectError('Enter a valid https:// or http:// DRM license URL.');
      return;
    }

    const drmCfg =
      directDrmSystem === 'none'
        ? undefined
        : sanitizeDrmConfig({
            system: directDrmSystem,
            licenseUrl: directDrmSystem !== 'clearkey' ? directLicenseUrl.trim() || undefined : undefined,
            clearKeys: parsedClearKeys,
            useLicenseProxy: directUseProxy,
          });

    const format = isDashStreamUrl(safeStream) ? 'dash' : isHlsStreamUrl(safeStream) ? 'hls' : 'mp4';
    let hostName = 'Direct Stream';
    try {
      hostName = new URL(safeStream).hostname.replace(/^www\./, '');
    } catch {}

    const item: MediaItem = {
      id: 'drm-' + Math.random().toString(36).substring(2, 9),
      title: directTitle.trim() || `${format.toUpperCase()} Stream (${hostName})`,
      description: drmCfg ? 'Direct DRM-protected media stream' : 'Direct media stream',
      sourceUrl: safeStream,
      streamUrl: safeStream,
      mediaType: 'video',
      format,
      resolution: 'Auto',
      duration: 0,
      durationFormatted: 'STREAM',
      thumbnail: '',
      artistOrCreator: hostName,
      category: 'Movies & Features',
      siteCategory: drmCfg ? 'DRM Streams' : 'Direct Streams',
      tags: ['DIRECT', format.toUpperCase(), ...(drmCfg ? ['DRM'] : [])],
      extractedAt: new Date().toISOString(),
      verifiedSafe: true,
      sourceKind: 'stream',
      playMode: 'direct',
      playLinkAttached: true,
      ...(drmCfg ? { drm: drmCfg } : {}),
      securityChecks: {
        ssrfClean: true,
        noXss: true,
        validProtocol: true,
        mimeVerified: true,
      },
    };

    onPlayDirectStream(item);
    setDirectStreamUrl('');
    setDirectTitle('');
    setDirectLicenseUrl('');
    setDirectClearKeys('');
    setDirectError(null);
    onClose();
  };

  const slots = Array.from({ length: MAX_SAVED_SOURCES }, (_, idx) => sources[idx] || null);
  const overallStats = computeLibraryStats(libraryItems);

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/75 backdrop-blur-sm p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sources-modal-title"
    >
      <div className="absolute inset-0" onClick={onClose} aria-hidden="true" />

      <div className="relative w-full max-w-xl bg-[#0d1422] border border-white/10 rounded-t-3xl sm:rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Mobile grab handle */}
        <div className="sm:hidden pt-3 pb-1 flex justify-center">
          <div className="w-10 h-1 rounded-full bg-white/20" />
        </div>

        {/* Header */}
        <div className="px-5 sm:px-6 pt-4 sm:pt-5 pb-4 border-b border-white/[0.08] flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 id="sources-modal-title" className="font-display text-lg sm:text-xl font-bold text-white">
              Saved Video Websites
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 mt-0.5 tabular-nums">
              {overallStats.totalTitles > 0
                ? `${overallStats.totalTitles} video titles · ${overallStats.withThumbnails} thumbnails · ${overallStats.withPreviews} previews · ${overallStats.playLinksAttached} play links ready`
                : `Save up to ${MAX_SAVED_SOURCES} websites — categories, pages, titles & play links organize automatically`}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close website manager"
            className="w-10 h-10 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="p-5 sm:p-6 space-y-5 overflow-y-auto flex-1">
          {/* 3-Stage Live Sync Progress */}
          {syncProgress && (
            <div className="p-4 rounded-xl bg-[#13223b] border border-[#1d7bf5]/35 space-y-3">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Loader2 className="w-4 h-4 text-[#3b9eff] animate-spin shrink-0" />
                  <span className="text-sm font-semibold text-white truncate">
                    Building library for {syncProgress.sourceName}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={onStopSync}
                  className="px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/15 text-xs font-medium text-white inline-flex items-center gap-1 cursor-pointer shrink-0"
                >
                  <Square className="w-3 h-3 fill-current" />
                  Stop
                </button>
              </div>

              {/* 3-Step Pipeline Status */}
              <div className="grid grid-cols-3 gap-2 text-[11px]">
                {[
                  { num: 1 as const, label: '1. Categories' },
                  { num: 2 as const, label: '2. Pages & Titles' },
                  { num: 3 as const, label: '3. Play Links' },
                ].map((s) => {
                  const done = syncProgress.step > s.num;
                  const active = syncProgress.step === s.num;
                  return (
                    <div
                      key={s.num}
                      className={`px-2.5 py-1.5 rounded-lg border flex items-center gap-1.5 truncate ${
                        active
                          ? 'bg-[#1d7bf5]/20 border-[#1d7bf5]/50 text-white font-semibold'
                          : done
                          ? 'bg-emerald-500/10 border-emerald-400/30 text-emerald-300 font-medium'
                          : 'bg-white/[0.03] border-white/[0.06] text-slate-400'
                      }`}
                    >
                      {done && <CheckCircle2 className="w-3 h-3 text-emerald-400 shrink-0" />}
                      <span className="truncate">{s.label}</span>
                    </div>
                  );
                })}
              </div>

              <p className="text-xs text-slate-200 truncate">{syncProgress.stage}</p>
              <p className="text-[11px] text-slate-400 tabular-nums">
                {syncProgress.categoriesFound} categories · {syncProgress.pagesCrawled} pages · {syncProgress.videosFound} video titles ·{' '}
                {syncProgress.thumbnailsFound} thumbs · {syncProgress.previewsFound} previews ·{' '}
                {syncProgress.linksAttached}
                {syncProgress.linksTotal > 0 ? `/${syncProgress.linksTotal}` : ''} play links
              </p>

              <div className="h-1.5 w-full rounded-full bg-white/10 overflow-hidden">
                <div
                  className="h-full bg-[#1d7bf5] transition-all duration-300"
                  style={{ width: `${Math.min(100, getProgressPercent(syncProgress))}%` }}
                />
              </div>
            </div>
          )}

          {/* Cleared Data Confirmation Banner */}
          {clearedNotice && (
            <div className="px-3.5 py-2.5 rounded-xl bg-emerald-500/10 border border-emerald-400/25 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <p className="text-xs text-emerald-200">
                Saved websites, videos, categories, and My List have been cleared.
              </p>
            </div>
          )}

          {/* 3 Website Slots */}
          <div className="space-y-3">
            {slots.map((source, idx) => {
              if (!source) {
                return (
                  <div
                    key={`empty-slot-${idx}`}
                    className="px-4 py-3.5 rounded-xl border border-dashed border-white/[0.12] flex items-center gap-3 text-slate-500"
                  >
                    <div className="w-10 h-10 rounded-lg bg-white/[0.03] flex items-center justify-center shrink-0 font-display font-semibold text-sm tabular-nums">
                      {idx + 1}
                    </div>
                    <span className="text-xs sm:text-sm">Empty website slot</span>
                  </div>
                );
              }

              const liveStats = computeLibraryStats(libraryItems, source.id);
              const titleCount = liveStats.totalTitles || source.videoCount;
              const thumbCount = liveStats.totalTitles > 0 ? liveStats.withThumbnails : (source.thumbnailCount ?? 0);
              const previewCount = liveStats.totalTitles > 0 ? liveStats.withPreviews : (source.previewCount ?? 0);
              const attachedCount = liveStats.totalTitles > 0 ? liveStats.playLinksAttached : (source.attachedLinkCount ?? 0);

              return (
                <div
                  key={source.id}
                  className="p-4 rounded-xl bg-[#111a2b] border border-white/[0.08] flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-3 min-w-0 flex-1">
                    <div className="w-10 h-10 rounded-lg bg-[#1d7bf5]/15 text-[#3b9eff] flex items-center justify-center shrink-0 font-display font-bold text-sm tabular-nums">
                      {idx + 1}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 min-w-0">
                        <h3 className="text-sm font-semibold text-white truncate">
                          {source.name}
                        </h3>
                        {source.status === 'ready' && (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        )}
                        {source.status === 'error' && (
                          <AlertCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        )}
                      </div>
                      <p className="text-xs text-slate-400 truncate mt-0.5 tabular-nums">
                        {source.hostname}
                        {source.lastSyncedAt ? ` · Updated ${formatRelativeSyncTime(source.lastSyncedAt)}` : ''}
                      </p>
                      <p className="text-[11px] text-slate-300 mt-1 leading-relaxed tabular-nums">
                        {source.categoryCount} {source.categoryCount === 1 ? 'category' : 'categories'} ·{' '}
                        {typeof source.pagesScanned === 'number' && source.pagesScanned > 0
                          ? `${source.pagesScanned} ${source.pagesScanned === 1 ? 'page' : 'pages'} · `
                          : ''}
                        {titleCount} video {titleCount === 1 ? 'title' : 'titles'}
                      </p>
                      {titleCount > 0 && (
                        <p className="text-[11px] text-slate-400 leading-relaxed tabular-nums">
                          {thumbCount} thumbs · {previewCount} previews · {attachedCount}/{titleCount} play links attached
                        </p>
                      )}
                      {source.status === 'error' && source.errorMessage && (
                        <p className="text-xs text-amber-300 mt-1 line-clamp-1">
                          {source.errorMessage}
                        </p>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {onAttachSourceLinks &&
                      (liveStats.catalogPending > 0 ||
                        libraryItems.some((m) => m.sourceId === source.id && isRetryableMediaLink(m)) ||
                        (liveStats.totalTitles > 0 && liveStats.withThumbnails < liveStats.totalTitles)) && (
                      <button
                        type="button"
                        onClick={() => onAttachSourceLinks(source)}
                        disabled={isBusy}
                        title={`Find & attach play links across redirects (${liveStats.catalogPending} pending)`}
                        aria-label={`Attach play links for ${source.name}`}
                        className="h-9 px-2.5 rounded-lg bg-[#1d7bf5]/20 hover:bg-[#1d7bf5]/35 text-[#7ec2ff] text-xs font-medium inline-flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-40 whitespace-nowrap"
                      >
                        <Link2 className="w-3.5 h-3.5" />
                        <span className="hidden sm:inline">Attach</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onSyncSource(source)}
                      disabled={isBusy}
                      aria-label={`Sync ${source.name}`}
                      className="w-9 h-9 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 flex items-center justify-center transition-colors cursor-pointer disabled:opacity-40"
                    >
                      <RefreshCw
                        className={`w-4 h-4 ${syncProgress?.sourceId === source.id ? 'animate-spin text-[#3b9eff]' : ''}`}
                      />
                    </button>
                    <button
                      type="button"
                      onClick={() => onRemoveSource(source.id)}
                      disabled={isBusy && syncProgress?.sourceId === source.id}
                      aria-label={`Remove ${source.name}`}
                      className="w-9 h-9 rounded-lg bg-white/[0.06] hover:bg-red-500/20 text-slate-300 hover:text-red-300 flex items-center justify-center transition-colors cursor-pointer disabled:opacity-40"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Automatic Background Update Control */}
          {onToggleAutoUpdate && (
            <div className="rounded-xl bg-[#111a2b] border border-white/[0.08] overflow-hidden">
              <div className="px-4 py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs sm:text-sm font-semibold text-white">
                    Auto-update linked websites
                  </p>
                  <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                    {autoUpdateEnabled
                      ? `Checks saved sites on open & every ${formatAutoUpdateIntervalLabel(autoUpdateIntervalMinutes)} for new videos`
                      : `Paused · Interval set to every ${formatAutoUpdateIntervalLabel(autoUpdateIntervalMinutes)}`}
                  </p>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {onUpdateAutoUpdateInterval && (
                    <button
                      type="button"
                      onClick={() => setShowAutoUpdateTime((prev) => !prev)}
                      aria-expanded={showAutoUpdateTime}
                      aria-label="Set auto-update time interval"
                      className="h-8 px-2.5 rounded-lg bg-white/[0.07] hover:bg-white/[0.12] border border-white/10 text-xs font-semibold text-slate-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer tabular-nums"
                    >
                      <Clock className="w-3.5 h-3.5 text-[#6db5ff]" />
                      <span>{formatAutoUpdateIntervalLabel(autoUpdateIntervalMinutes)}</span>
                      {showAutoUpdateTime ? (
                        <ChevronUp className="w-3.5 h-3.5 text-slate-400" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                      )}
                    </button>
                  )}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={autoUpdateEnabled}
                    aria-label="Toggle auto-update for linked websites"
                    onClick={onToggleAutoUpdate}
                    className={`h-8 px-3 rounded-lg text-xs font-semibold transition-colors cursor-pointer shrink-0 ${
                      autoUpdateEnabled
                        ? 'bg-emerald-500/20 border border-emerald-400/40 text-emerald-300'
                        : 'bg-white/[0.06] border border-white/10 text-slate-300'
                    }`}
                  >
                    {autoUpdateEnabled ? 'Auto On' : 'Off'}
                  </button>
                </div>
              </div>

              {showAutoUpdateTime && onUpdateAutoUpdateInterval && (
                <div className="px-4 pb-3.5 pt-3 border-t border-white/[0.08] space-y-2.5 bg-[#0d1524]">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="auto-update-interval-input" className="text-xs font-semibold text-slate-200">
                      Auto-Update Time Interval
                    </label>
                    <span className="text-[11px] text-[#6db5ff] font-medium tabular-nums">
                      Every {formatAutoUpdateIntervalLabel(autoUpdateIntervalMinutes)}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {AUTO_UPDATE_INTERVAL_PRESETS.map((mins) => {
                      const active = autoUpdateIntervalMinutes === mins;
                      return (
                        <button
                          key={`interval-${mins}`}
                          type="button"
                          onClick={() => onUpdateAutoUpdateInterval(mins)}
                          className={`h-7 px-2.5 rounded-md text-[11px] font-semibold transition-colors cursor-pointer tabular-nums ${
                            active
                              ? 'bg-[#1d7bf5] text-white'
                              : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-300'
                          }`}
                        >
                          {formatAutoUpdateIntervalLabel(mins)}
                        </button>
                      );
                    })}

                    <div className="inline-flex items-center gap-1.5">
                      <input
                        id="auto-update-interval-input"
                        type="number"
                        min={MIN_AUTO_UPDATE_INTERVAL_MINUTES}
                        max={MAX_AUTO_UPDATE_INTERVAL_MINUTES}
                        value={customIntervalDraft}
                        onChange={(e) => handleCustomIntervalChange(e.target.value)}
                        onBlur={handleCustomIntervalBlur}
                        aria-label="Custom auto-update interval in minutes"
                        className="w-20 h-7 px-2 rounded-md bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-[11px] text-white placeholder:text-slate-500 focus:outline-none tabular-nums"
                      />
                      <span className="text-[11px] text-slate-400">min</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                    <p className="text-[11px] text-slate-400">
                      Choose 1–{MAX_AUTO_UPDATE_INTERVAL_MINUTES} minutes (up to 24 hrs). Pauses automatically while watching videos.
                    </p>
                    {autoUpdateIntervalMinutes !== DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES && (
                      <button
                        type="button"
                        onClick={() => onUpdateAutoUpdateInterval(DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES)}
                        className="h-7 px-2.5 rounded-md bg-white/[0.06] hover:bg-white/[0.12] text-[11px] font-medium text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                      >
                        <RotateCcw className="w-3 h-3" />
                        Reset ({DEFAULT_AUTO_UPDATE_INTERVAL_MINUTES} min)
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Manual Crawl & Category Limits Settings */}
          {onUpdateCrawlLimits && (
            <div className="rounded-xl bg-[#111a2b] border border-white/[0.08] overflow-hidden">
              <div className="px-4 py-3 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <div className="w-8 h-8 rounded-lg bg-[#1d7bf5]/15 text-[#6db5ff] flex items-center justify-center shrink-0">
                    <SlidersHorizontal className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-xs sm:text-sm font-semibold text-white">
                      Page &amp; Category Sync Limits
                    </p>
                    <p className="text-[11px] text-slate-400 mt-0.5 tabular-nums truncate">
                      {formatLimitLabel(crawlLimits.maxPagesPerSync, 'page', 'pages')} ·{' '}
                      {formatLimitLabel(crawlLimits.maxCategories, 'category', 'categories')} ·{' '}
                      {formatLimitLabel(crawlLimits.maxLinksToResolve, 'play link', 'play links')}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowCrawlLimits((prev) => !prev)}
                  aria-expanded={showCrawlLimits}
                  aria-label="Customize page and category sync limits"
                  className="h-8 px-3 rounded-lg bg-white/[0.07] hover:bg-white/[0.12] border border-white/10 text-xs font-semibold text-slate-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0"
                >
                  <span>{showCrawlLimits ? 'Hide' : 'Customize'}</span>
                  {showCrawlLimits ? (
                    <ChevronUp className="w-3.5 h-3.5 text-slate-400" />
                  ) : (
                    <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                  )}
                </button>
              </div>

              {showCrawlLimits && (
                <div className="px-4 pb-4 pt-3 border-t border-white/[0.08] space-y-4 bg-[#0d1524]">
                  {/* Max Pages per Sync */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="crawl-max-pages-input" className="text-xs font-semibold text-slate-200">
                        Max Pages per Sync
                      </label>
                      <span className="text-[11px] text-[#6db5ff] font-medium tabular-nums">
                        {crawlLimits.maxPagesPerSync === null ? 'Unlimited' : `${crawlLimits.maxPagesPerSync} pages`}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {[80, 150, 300, 500, null].map((preset) => {
                        const active = crawlLimits.maxPagesPerSync === preset;
                        return (
                          <button
                            key={`pages-${preset ?? 'unlimited'}`}
                            type="button"
                            onClick={() => updateLimitField('maxPagesPerSync', preset)}
                            className={`h-7 px-2.5 rounded-md text-[11px] font-semibold transition-colors cursor-pointer tabular-nums ${
                              active
                                ? 'bg-[#1d7bf5] text-white'
                                : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-300'
                            }`}
                          >
                            {preset === null ? 'Unlimited' : preset}
                          </button>
                        );
                      })}
                      <input
                        id="crawl-max-pages-input"
                        type="number"
                        min={1}
                        max={MAX_CUSTOM_CRAWL_LIMIT}
                        value={crawlLimits.maxPagesPerSync ?? ''}
                        onChange={(e) => handleNumericLimitInput('maxPagesPerSync', e.target.value)}
                        placeholder="Unlimited"
                        aria-label="Custom max pages per sync"
                        className="w-24 h-7 px-2.5 rounded-md bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-[11px] text-white placeholder:text-slate-500 focus:outline-none tabular-nums"
                      />
                    </div>
                  </div>

                  {/* Max Categories */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="crawl-max-categories-input" className="text-xs font-semibold text-slate-200">
                        Max Categories to Load
                      </label>
                      <span className="text-[11px] text-[#6db5ff] font-medium tabular-nums">
                        {crawlLimits.maxCategories === null ? 'Unlimited' : `${crawlLimits.maxCategories} categories`}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {[null, 24, 50, 100].map((preset) => {
                        const active = crawlLimits.maxCategories === preset;
                        return (
                          <button
                            key={`cats-${preset ?? 'unlimited'}`}
                            type="button"
                            onClick={() => updateLimitField('maxCategories', preset)}
                            className={`h-7 px-2.5 rounded-md text-[11px] font-semibold transition-colors cursor-pointer tabular-nums ${
                              active
                                ? 'bg-[#1d7bf5] text-white'
                                : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-300'
                            }`}
                          >
                            {preset === null ? 'Unlimited' : preset}
                          </button>
                        );
                      })}
                      <input
                        id="crawl-max-categories-input"
                        type="number"
                        min={1}
                        max={MAX_CUSTOM_CRAWL_LIMIT}
                        value={crawlLimits.maxCategories ?? ''}
                        onChange={(e) => handleNumericLimitInput('maxCategories', e.target.value)}
                        placeholder="Unlimited"
                        aria-label="Custom max categories"
                        className="w-24 h-7 px-2.5 rounded-md bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-[11px] text-white placeholder:text-slate-500 focus:outline-none tabular-nums"
                      />
                    </div>
                  </div>

                  {/* Max Play Links to Resolve (Stage 3) */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="crawl-max-links-input" className="text-xs font-semibold text-slate-200">
                        Play Links to Resolve (Stage 3)
                      </label>
                      <span className="text-[11px] text-[#6db5ff] font-medium tabular-nums">
                        {crawlLimits.maxLinksToResolve === null ? 'Unlimited' : `${crawlLimits.maxLinksToResolve} links`}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {[80, 150, 300, null].map((preset) => {
                        const active = crawlLimits.maxLinksToResolve === preset;
                        return (
                          <button
                            key={`links-${preset ?? 'unlimited'}`}
                            type="button"
                            onClick={() => updateLimitField('maxLinksToResolve', preset)}
                            className={`h-7 px-2.5 rounded-md text-[11px] font-semibold transition-colors cursor-pointer tabular-nums ${
                              active
                                ? 'bg-[#1d7bf5] text-white'
                                : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-300'
                            }`}
                          >
                            {preset === null ? 'Unlimited' : preset}
                          </button>
                        );
                      })}
                      <input
                        id="crawl-max-links-input"
                        type="number"
                        min={1}
                        max={MAX_CUSTOM_CRAWL_LIMIT}
                        value={crawlLimits.maxLinksToResolve ?? ''}
                        onChange={(e) => handleNumericLimitInput('maxLinksToResolve', e.target.value)}
                        placeholder="Unlimited"
                        aria-label="Custom max play links to resolve"
                        className="w-24 h-7 px-2.5 rounded-md bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-[11px] text-white placeholder:text-slate-500 focus:outline-none tabular-nums"
                      />
                    </div>
                  </div>

                  {/* Footer helper + Reset */}
                  <div className="pt-2 border-t border-white/[0.06] flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[11px] text-slate-400">
                      Applies on your next Sync or Refresh All (up to {MAX_CUSTOM_CRAWL_LIMIT} or Unlimited).
                    </p>
                    {onResetCrawlLimits && !isDefaultCrawlLimits && (
                      <button
                        type="button"
                        onClick={onResetCrawlLimits}
                        className="h-7 px-2.5 rounded-md bg-white/[0.06] hover:bg-white/[0.12] text-[11px] font-medium text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                      >
                        <RotateCcw className="w-3 h-3" />
                        Reset Defaults
                      </button>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Add New Website Form */}
          {canAddMore && (
            <form onSubmit={handleSubmit} className="pt-2 space-y-3 border-t border-white/[0.08]">
              <p className="text-xs font-semibold text-slate-300">
                Add website ({sources.length + 1} of {MAX_SAVED_SOURCES})
              </p>
              <div className="space-y-2.5">
                <input
                  type="url"
                  inputMode="url"
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    if (formError) setFormError(null);
                  }}
                  placeholder="https://example.com or github.com/owner/repo"
                  aria-label="Website or GitHub streaming URL"
                  className="w-full h-11 px-3.5 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-sm text-white placeholder:text-slate-500 focus:outline-none transition-colors"
                />
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="text"
                    value={labelInput}
                    onChange={(e) => setLabelInput(e.target.value)}
                    placeholder="Display name (optional)"
                    aria-label="Display name"
                    maxLength={32}
                    className="w-full sm:flex-1 h-11 shrink-0 px-3.5 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-sm text-white placeholder:text-slate-500 focus:outline-none transition-colors"
                  />
                  <button
                    type="submit"
                    disabled={isBusy}
                    className="h-11 px-5 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-4 h-4" />
                    Save &amp; Auto-Load
                  </button>
                </div>
              </div>
              {formError && (
                <p className="text-xs text-amber-300 flex items-center gap-1.5">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                  {formError}
                </p>
              )}
            </form>
          )}

          {/* Import GitHub Config Quick Row */}
          {onOpenGitHubConfig && (
            <div className="pt-3 border-t border-white/[0.08]">
              <button
                type="button"
                onClick={onOpenGitHubConfig}
                className="w-full px-4 py-3 rounded-xl bg-[#111a2b] hover:bg-[#17233a] border border-white/[0.08] flex items-center justify-between gap-3 transition-colors cursor-pointer text-left"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-9 h-9 rounded-lg bg-[#1d7bf5]/15 text-[#6db5ff] flex items-center justify-center shrink-0">
                    <Github className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-xs sm:text-sm font-semibold text-white truncate">
                      GitHub Free Streaming Hub
                    </p>
                    <p className="text-[11px] text-slate-400 truncate mt-0.5">
                      {activeScraperConfig
                        ? `Active: ${activeScraperConfig.name} (v${activeScraperConfig.version})`
                        : 'Browse free open-source streaming repos or paste any GitHub link'}
                    </p>
                  </div>
                </div>
                <span
                  className={`px-2.5 py-1 rounded-md text-[11px] font-semibold shrink-0 whitespace-nowrap ${
                    activeScraperConfig
                      ? 'bg-emerald-500/20 text-emerald-300'
                      : 'bg-white/[0.08] text-slate-200'
                  }`}
                >
                  {activeScraperConfig ? 'Active' : 'Open'}
                </span>
              </button>
            </div>
          )}

          {/* Direct Stream / DRM Link Launcher */}
          {onPlayDirectStream && (
            <div className="pt-3 border-t border-white/[0.08] space-y-3">
              <button
                type="button"
                onClick={() => setShowDirectDrm((prev) => !prev)}
                className="w-full flex items-center justify-between text-xs font-semibold text-slate-200 hover:text-white transition-colors cursor-pointer"
              >
                <span className="inline-flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-[#6db5ff]" />
                  <span>Play Direct Stream / DRM Link (.mpd / .m3u8)</span>
                </span>
                {showDirectDrm ? (
                  <ChevronUp className="w-4 h-4 text-slate-400" />
                ) : (
                  <ChevronDown className="w-4 h-4 text-slate-400" />
                )}
              </button>

              {showDirectDrm && (
                <form onSubmit={handleLaunchDirectStream} className="p-3.5 rounded-xl bg-[#111a2b] border border-white/[0.08] space-y-2.5">
                  <input
                    type="url"
                    inputMode="url"
                    value={directStreamUrl}
                    onChange={(e) => {
                      setDirectStreamUrl(e.target.value);
                      if (directError) setDirectError(null);
                    }}
                    placeholder="https://cdn.example.com/manifest.mpd or .m3u8"
                    aria-label="Direct stream URL"
                    className="w-full h-10 px-3 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-xs text-white placeholder:text-slate-500 focus:outline-none"
                  />

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <input
                      type="text"
                      value={directTitle}
                      onChange={(e) => setDirectTitle(e.target.value)}
                      placeholder="Title (optional)"
                      aria-label="Stream title"
                      maxLength={80}
                      className="h-10 px-3 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-xs text-white placeholder:text-slate-500 focus:outline-none"
                    />
                    <select
                      value={directDrmSystem}
                      onChange={(e) => setDirectDrmSystem(e.target.value as 'none' | DrmSystemType)}
                      aria-label="DRM key system"
                      className="h-10 px-3 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-xs text-white focus:outline-none"
                    >
                      <option value="none">No DRM (Standard / DASH)</option>
                      <option value="widevine">Widevine DRM</option>
                      <option value="playready">PlayReady DRM</option>
                      <option value="clearkey">ClearKey DRM (kid:key)</option>
                      <option value="fairplay">FairPlay DRM</option>
                      <option value="auto">Auto (Widevine / PlayReady)</option>
                    </select>
                  </div>

                  {directDrmSystem === 'clearkey' && (
                    <input
                      type="text"
                      value={directClearKeys}
                      onChange={(e) => setDirectClearKeys(e.target.value)}
                      placeholder="keyIdHex:keyHex (32-char hex or base64url)"
                      aria-label="ClearKey pair"
                      className="w-full h-10 px-3 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-xs font-mono text-white placeholder:text-slate-500 focus:outline-none"
                    />
                  )}

                  {directDrmSystem !== 'none' && directDrmSystem !== 'clearkey' && (
                    <div className="space-y-2">
                      <input
                        type="url"
                        inputMode="url"
                        value={directLicenseUrl}
                        onChange={(e) => setDirectLicenseUrl(e.target.value)}
                        placeholder="DRM License Server URL (https://...)"
                        aria-label="DRM license URL"
                        className="w-full h-10 px-3 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-xs text-white placeholder:text-slate-500 focus:outline-none"
                      />
                      <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={directUseProxy}
                          onChange={(e) => setDirectUseProxy(e.target.checked)}
                          className="rounded border-white/20 bg-[#070b14] accent-[#1d7bf5]"
                        />
                        <span>Proxy license request via server (bypass CORS)</span>
                      </label>
                    </div>
                  )}

                  {directError && (
                    <p className="text-xs text-amber-300 flex items-center gap-1.5">
                      <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                      {directError}
                    </p>
                  )}

                  <div className="flex justify-end">
                    <button
                      type="submit"
                      className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
                    >
                      <Play className="w-3.5 h-3.5 fill-current" />
                      Play Stream
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}

          {/* Clear Saved Data Section */}
          {onClearSavedData && (hasSavedData || sources.length > 0) && (
            <div className="pt-3 border-t border-white/[0.08]">
              {confirmClear ? (
                <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-400/25 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <p className="text-xs text-red-100 leading-relaxed">
                    Remove all saved websites, loaded videos, categories, My List, and quality preference?
                  </p>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setConfirmClear(false)}
                      className="h-8 px-3 rounded-lg bg-white/10 hover:bg-white/15 text-xs font-medium text-white cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onClearSavedData();
                        setConfirmClear(false);
                        setClearedNotice(true);
                        setTimeout(() => setClearedNotice(false), 4000);
                      }}
                      className="h-8 px-3 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white cursor-pointer"
                    >
                      Clear All
                    </button>
                  </div>
                </div>
              ) : (
                <div className="flex items-center justify-between gap-3">
                  <p className="text-xs text-slate-400">
                    Remove all locally saved websites, videos, and My List.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setClearedNotice(false);
                      setConfirmClear(true);
                    }}
                    className="h-8 px-3 rounded-lg bg-white/[0.06] hover:bg-red-500/20 text-xs font-medium text-slate-300 hover:text-red-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Clear Saved Data
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="px-5 sm:px-6 py-4 border-t border-white/[0.08] bg-[#0a101c] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3.5 sm:gap-4">
            <button
              type="button"
              onClick={onOpenServerSettings}
              className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Server className="w-3.5 h-3.5" />
              Server URL
            </button>
            {onOpenVpn && (
              <button
                type="button"
                onClick={onOpenVpn}
                className={`text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                  vpnEnabled ? 'text-emerald-400 hover:text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Shield className="w-3.5 h-3.5" />
                {vpnEnabled ? 'VPN On' : 'VPN'}
              </button>
            )}
            {onOpenGitHubConfig && (
              <button
                type="button"
                onClick={onOpenGitHubConfig}
                className={`text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                  activeScraperConfig ? 'text-emerald-400 hover:text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Github className="w-3.5 h-3.5" />
                {activeScraperConfig ? 'GitHub On' : 'GitHub'}
              </button>
            )}
            {onOpenAppLock && (
              <button
                type="button"
                onClick={onOpenAppLock}
                className={`text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                  appLockEnabled ? 'text-[#6db5ff] hover:text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Lock className="w-3.5 h-3.5" />
                {appLockEnabled ? 'App Lock On' : 'App Lock'}
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {sources.length > 0 && (
              <button
                type="button"
                onClick={onSyncAll}
                disabled={isBusy}
                className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-40 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Refresh All
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="h-9 px-4 rounded-lg bg-white text-[#070b14] hover:bg-slate-200 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
            >
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
