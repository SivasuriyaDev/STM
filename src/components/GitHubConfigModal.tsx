import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Github,
  X,
  CheckCircle2,
  AlertTriangle,
  Code,
  ShieldCheck,
  Loader2,
  RotateCcw,
  Sparkles,
  ChevronDown,
  ChevronUp,
  Plus,
  Film,
  Globe,
  FileCode2,
  Star,
  Play,
  Search,
  Trash2,
  ListVideo,
  Tv,
} from 'lucide-react';
import {
  GitHubDetectedType,
  GitHubDiscoveredSite,
  GitHubPlaylistOption,
  GitHubRepoAnalysisResult,
  MediaItem,
  ScraperConfig,
} from '../types/index.ts';
import { PRESET_GITHUB_CONFIGS } from '../services/scraperPresets.ts';
import {
  FREE_GITHUB_STREAMING_REPOS,
  STREAMING_REPO_GROUPS,
  type StreamingRepoGroup,
} from '../services/githubStreamingCatalog.ts';
import { apiUrl, safeParseJsonResponse } from '../utils/apiClient.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import { MAX_SAVED_SOURCES } from '../utils/sourceManager.ts';

interface GitHubConfigModalProps {
  isOpen: boolean;
  onClose: () => void;
  activeConfig?: ScraperConfig | null;
  onApplyConfig: (config: ScraperConfig) => void;
  onResetConfig?: () => void;
  onImportMediaItems?: (items: MediaItem[], label: string) => number;
  onClearGitHubStreams?: () => void;
  githubStreamCount?: number;
  onPlayStream?: (item: MediaItem) => void;
  onAddDiscoveredSource?: (url: string, name?: string) => { ok: boolean; error?: string };
  savedSourceCount?: number;
  maxSources?: number;
  initialAnalysis?: GitHubRepoAnalysisResult | null;
  onClearInitialAnalysis?: () => void;
}

const DETECTED_TYPE_LABELS: Record<GitHubDetectedType, string> = {
  'scraper-config': 'Scraper Config',
  'm3u-playlist': 'Video / IPTV Playlist',
  'media-catalog': 'Media Catalog',
  'site-list': 'Website Sources',
  'repo-auto-config': 'Auto-Derived Rules',
  'app-source-repo': 'App Source (No Direct Streams)',
  'readme-only': 'Repository Overview',
};

const ANALYSIS_STAGES = [
  'Connecting to GitHub securely...',
  'Scanning repository structure & playlists...',
  'Extracting playable streams & rules...',
  'Validating & applying safely to app...',
];

export const GitHubConfigModal: React.FC<GitHubConfigModalProps> = ({
  isOpen,
  onClose,
  activeConfig,
  onApplyConfig,
  onResetConfig,
  onImportMediaItems,
  onClearGitHubStreams,
  githubStreamCount = 0,
  onPlayStream,
  onAddDiscoveredSource,
  savedSourceCount = 0,
  maxSources = MAX_SAVED_SOURCES,
  initialAnalysis = null,
  onClearInitialAnalysis,
}) => {
  const [githubUrl, setGithubUrl] = useState('');
  const [jsonText, setJsonText] = useState(
    JSON.stringify(activeConfig || PRESET_GITHUB_CONFIGS[0], null, 2)
  );
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [loadingTarget, setLoadingTarget] = useState<string | null>(null);
  const [analysisStageIdx, setAnalysisStageIdx] = useState(0);
  const [isApplying, setIsApplying] = useState(false);
  const [appliedNotice, setAppliedNotice] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [analysisReport, setAnalysisReport] = useState<GitHubRepoAnalysisResult | null>(null);
  const [importedCount, setImportedCount] = useState(0);
  const [addedHosts, setAddedHosts] = useState<Record<string, boolean>>({});
  const [siteAddError, setSiteAddError] = useState<string | null>(null);
  const [showManualEditor, setShowManualEditor] = useState(false);
  const [selectedRepoGroup, setSelectedRepoGroup] = useState<'All' | StreamingRepoGroup>('All');
  const [playlistSearch, setPlaylistSearch] = useState('');
  const [streamSearch, setStreamSearch] = useState('');
  const [brokenLogos, setBrokenLogos] = useState<Record<string, boolean>>({});
  const [validationResult, setValidationResult] = useState<{
    isValid: boolean;
    error?: string;
    checksum?: string;
    sanitizedConfig?: ScraperConfig;
  } | null>(null);

  const wasOpenRef = useRef(false);
  const reportAnchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (isOpen && !wasOpenRef.current) {
      setJsonText(JSON.stringify(activeConfig || PRESET_GITHUB_CONFIGS[0], null, 2));
      setAppliedNotice(null);
      setErrorMessage(null);
      setValidationResult(null);
      setSiteAddError(null);
      if (initialAnalysis) {
        setAnalysisReport(initialAnalysis);
        setGithubUrl(initialAnalysis.target.canonicalUrl);
        setImportedCount(initialAnalysis.mediaItems?.length || 0);
        if (
          initialAnalysis.detectedType !== 'app-source-repo' &&
          initialAnalysis.availablePlaylists &&
          initialAnalysis.availablePlaylists.length > 1 &&
          initialAnalysis.mediaItems.length === 0
        ) {
          setAppliedNotice(
            `Found ${initialAnalysis.availablePlaylists.length} playlists in this repository — pick one below to load streams.`
          );
        }
        onClearInitialAnalysis?.();
        setTimeout(() => {
          reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }, 80);
      }
    }
    wasOpenRef.current = isOpen;
  }, [isOpen, activeConfig, initialAnalysis, onClearInitialAnalysis]);

  useEffect(() => {
    if (!isAnalyzing) {
      setAnalysisStageIdx(0);
      return;
    }
    const timer = setInterval(() => {
      setAnalysisStageIdx((prev) => Math.min(prev + 1, ANALYSIS_STAGES.length - 1));
    }, 900);
    return () => clearInterval(timer);
  }, [isAnalyzing]);

  const filteredCuratedRepos = useMemo(() => {
    if (selectedRepoGroup === 'All') return FREE_GITHUB_STREAMING_REPOS;
    return FREE_GITHUB_STREAMING_REPOS.filter((r) => r.group === selectedRepoGroup);
  }, [selectedRepoGroup]);

  const filteredRepoPlaylists = useMemo(() => {
    const list = analysisReport?.availablePlaylists || [];
    const q = playlistSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (p) =>
        p.label.toLowerCase().includes(q) ||
        p.path.toLowerCase().includes(q) ||
        p.folder.toLowerCase().includes(q)
    );
  }, [analysisReport?.availablePlaylists, playlistSearch]);

  const filteredImportedStreams = useMemo(() => {
    const list = analysisReport?.mediaItems || [];
    const q = streamSearch.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (m) =>
        m.title.toLowerCase().includes(q) ||
        (m.siteCategory || '').toLowerCase().includes(q) ||
        m.category.toLowerCase().includes(q)
    );
  }, [analysisReport?.mediaItems, streamSearch]);

  if (!isOpen) return null;

  const runGitHubAnalysis = async (
    rawUrl: string,
    opts?: { preferredPlaylistPath?: string; targetKey?: string }
  ) => {
    const trimmed = rawUrl.trim();
    if (!trimmed) {
      setErrorMessage('Paste a GitHub repository, folder, playlist, or config link.');
      return;
    }

    setGithubUrl(trimmed);
    setIsAnalyzing(true);
    setLoadingTarget(opts?.targetKey || trimmed);
    setAnalysisStageIdx(0);
    setErrorMessage(null);
    setAppliedNotice(null);
    setValidationResult(null);
    setSiteAddError(null);
    setImportedCount(0);
    setStreamSearch('');
    if (!opts?.preferredPlaylistPath) {
      setPlaylistSearch('');
    }

    try {
      const payload: { githubUrl: string; preferredPlaylistPath?: string } = {
        githubUrl: trimmed,
      };
      if (opts?.preferredPlaylistPath) {
        payload.preferredPlaylistPath = opts.preferredPlaylistPath;
      }

      const res = await fetch(apiUrl('/api/github-repo/analyze'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await safeParseJsonResponse<GitHubRepoAnalysisResult>(res);

      if (!res.ok || !data || !data.success) {
        setErrorMessage(
          data?.error || 'Could not process this GitHub link. Check that it is public and valid.'
        );
        return;
      }

      setAnalysisReport(data);

      const appliedParts: string[] = [];

      if (data.appliedConfig) {
        onApplyConfig(data.appliedConfig);
        setJsonText(JSON.stringify(data.appliedConfig, null, 2));
        setValidationResult({
          isValid: true,
          checksum: data.checksum || data.appliedConfig.checksum,
          sanitizedConfig: data.appliedConfig,
        });
        appliedParts.push(`rules "${data.appliedConfig.name}"`);
      }

      if (Array.isArray(data.mediaItems) && data.mediaItems.length > 0 && onImportMediaItems) {
        const label = data.selectedPlaylistPath
          ? `${data.repo?.fullName || `${data.target.owner}/${data.target.repo}`} · ${
              data.selectedPlaylistPath.split('/').pop()?.replace(/\.(?:m3u8?|json)$/i, '') || ''
            }`
          : data.repo?.fullName || `${data.target.owner}/${data.target.repo}`;
        const added = onImportMediaItems(data.mediaItems, label);
        setImportedCount(added > 0 ? added : data.mediaItems.length);
        appliedParts.push(
          `${data.mediaItems.length} playable stream${data.mediaItems.length === 1 ? '' : 's'}`
        );
      }

      if (appliedParts.length > 0) {
        setAppliedNotice(`Integrated automatically: ${appliedParts.join(' and ')}.`);
      } else if (
        data.detectedType !== 'app-source-repo' &&
        data.availablePlaylists &&
        data.availablePlaylists.length > 1
      ) {
        setAppliedNotice(
          `Found ${data.availablePlaylists.length} playlists in this repository — pick one below to load streams.`
        );
      } else if (data.discoveredSites?.length > 0) {
        setAppliedNotice(
          `Found ${data.discoveredSites.length} public site link${
            data.discoveredSites.length === 1 ? '' : 's'
          } below — click Add to load one.`
        );
      }

      setTimeout(() => {
        reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }, 60);
    } catch (err: unknown) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Network error while inspecting GitHub link.'
      );
    } finally {
      setIsAnalyzing(false);
      setLoadingTarget(null);
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runGitHubAnalysis(githubUrl, { targetKey: 'form' });
  };

  const handlePickPlaylist = (playlist: GitHubPlaylistOption) => {
    if (!analysisReport) return;
    void runGitHubAnalysis(analysisReport.target.canonicalUrl, {
      preferredPlaylistPath: playlist.path,
      targetKey: `pl:${playlist.path}`,
    });
  };

  const handleAddSite = (site: GitHubDiscoveredSite) => {
    if (!onAddDiscoveredSource) return;
    setSiteAddError(null);
    const result = onAddDiscoveredSource(site.url, site.name);
    if (result.ok) {
      setAddedHosts((prev) => ({ ...prev, [site.hostname]: true }));
    } else {
      setSiteAddError(result.error || 'Could not add this website.');
    }
  };

  const handleValidateAndApply = async () => {
    setIsApplying(true);
    setAppliedNotice(null);
    setErrorMessage(null);
    try {
      const res = await fetch(apiUrl('/api/github-config/validate'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonString: jsonText }),
      });
      const data = await safeParseJsonResponse<{
        isValid: boolean;
        error?: string;
        checksum?: string;
        sanitizedConfig?: ScraperConfig;
      }>(res);
      if (!data) {
        setValidationResult({ isValid: false, error: 'Invalid response from server.' });
        return;
      }
      setValidationResult(data);
      if (data.isValid && data.sanitizedConfig) {
        onApplyConfig(data.sanitizedConfig);
        setAppliedNotice(`Implemented "${data.sanitizedConfig.name}" into your app.`);
      }
    } catch (err: unknown) {
      setValidationResult({
        isValid: false,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsApplying(false);
    }
  };

  const handleSelectPreset = (preset: ScraperConfig) => {
    setJsonText(JSON.stringify(preset, null, 2));
    setValidationResult(null);
    setAppliedNotice(null);
    setErrorMessage(null);
  };

  const slotsFull = savedSourceCount >= maxSources;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/75 backdrop-blur-sm p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label="GitHub Free Streaming Repos & Auto-Integrator"
    >
      <div className="absolute inset-0" onClick={onClose} aria-hidden="true" />

      <div className="relative w-full max-w-3xl max-h-[92dvh] bg-[#0d1422] rounded-t-3xl sm:rounded-2xl border border-white/10 shadow-2xl overflow-hidden flex flex-col">
        {/* Mobile grab handle */}
        <div className="sm:hidden pt-3 pb-1 flex justify-center">
          <div className="w-10 h-1 rounded-full bg-white/20" />
        </div>

        {/* Header */}
        <div className="shrink-0 flex items-start justify-between gap-3 px-5 sm:px-6 pt-4 sm:pt-5 pb-4 border-b border-white/[0.08]">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-[#1d7bf5]/15 border border-[#1d7bf5]/35 text-[#6db5ff] flex items-center justify-center shrink-0">
              <Github className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3 className="font-display font-bold text-base sm:text-lg text-white">
                GitHub Free Streaming Hub
              </h3>
              <p className="text-xs text-slate-400">
                Load free open-source streaming repos or paste any GitHub playlist/repo link to play
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close GitHub integration modal"
            className="w-9 h-9 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.08] flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-5 sm:p-6 space-y-5 min-h-0">
          {/* Active Implemented Config / Imported Streams Status */}
          {(activeConfig || githubStreamCount > 0) && (
            <div className="flex flex-col sm:flex-row gap-2.5">
              {activeConfig && (
                <div className="flex-1 min-w-0 p-3 rounded-xl bg-emerald-500/10 border border-emerald-400/30 flex items-center justify-between gap-2.5">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <p className="text-xs font-semibold text-emerald-200 truncate">
                        {activeConfig.name}
                      </p>
                    </div>
                    <p className="text-[11px] text-emerald-300/80 mt-0.5 tabular-nums truncate">
                      {activeConfig.allowedDomains?.length
                        ? `${activeConfig.allowedDomains.length} domains · `
                        : ''}
                      Timeout {Math.round((activeConfig.timeoutMs || 6000) / 1000)}s
                    </p>
                  </div>
                  {onResetConfig && (
                    <button
                      type="button"
                      onClick={() => {
                        onResetConfig();
                        setAppliedNotice('Reset scraper config to default.');
                        setValidationResult(null);
                      }}
                      className="h-7 px-2.5 rounded-lg bg-white/10 hover:bg-white/15 text-[11px] font-medium text-white inline-flex items-center gap-1 cursor-pointer shrink-0 whitespace-nowrap"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Reset
                    </button>
                  )}
                </div>
              )}

              {githubStreamCount > 0 && onClearGitHubStreams && (
                <div className="p-3 rounded-xl bg-[#111a2b] border border-white/[0.1] flex items-center justify-between gap-3 shrink-0">
                  <div className="min-w-0">
                    <p className="text-xs font-semibold text-white tabular-nums flex items-center gap-1.5">
                      <Tv className="w-3.5 h-3.5 text-[#6db5ff]" />
                      {githubStreamCount} GitHub stream{githubStreamCount === 1 ? '' : 's'}
                    </p>
                    <p className="text-[11px] text-slate-400">Loaded in library</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      onClearGitHubStreams();
                      setAppliedNotice('Cleared imported GitHub streams from library.');
                    }}
                    className="h-7 px-2.5 rounded-lg bg-white/[0.08] hover:bg-red-500/20 text-[11px] font-medium text-slate-200 hover:text-red-200 inline-flex items-center gap-1 cursor-pointer shrink-0 whitespace-nowrap transition-colors"
                  >
                    <Trash2 className="w-3 h-3" />
                    Clear
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Universal GitHub Link Paste Form */}
          <form onSubmit={handleFormSubmit} className="space-y-2.5">
            <label htmlFor="github-config-url-input" className="text-xs font-semibold text-slate-200">
              Paste any GitHub Link
            </label>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                id="github-config-url-input"
                type="url"
                inputMode="url"
                value={githubUrl}
                onChange={(e) => {
                  setGithubUrl(e.target.value);
                  if (errorMessage) setErrorMessage(null);
                }}
                placeholder="https://github.com/owner/repo or *.github.io/.../playlist.m3u"
                aria-label="GitHub link URL"
                className="w-full sm:flex-1 min-w-0 h-11 shrink-0 bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] rounded-xl px-3.5 text-xs text-white placeholder:text-slate-500 font-mono focus:outline-none transition-colors"
              />
              <button
                type="submit"
                disabled={isAnalyzing || !githubUrl.trim()}
                className="h-11 w-full sm:w-auto px-4 rounded-xl bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 shrink-0 whitespace-nowrap"
              >
                {isAnalyzing && loadingTarget === 'form' ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Sparkles className="w-4 h-4" />
                )}
                Analyze &amp; Integrate
              </button>
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Supports repos (<span className="font-mono text-slate-300">github.com/owner/repo</span>),{' '}
              folders (<span className="font-mono text-slate-300">/tree/</span>),{' '}
              M3U/M3U8 &amp; JSON playlists, and <span className="font-mono text-slate-300">*.github.io</span> stream lists. Scripts are never executed.
            </p>
          </form>

          {/* Animated Step Progress While Analyzing */}
          {isAnalyzing && (
            <div className="p-4 rounded-xl bg-[#111a2b] border border-[#1d7bf5]/30 space-y-2.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-white">
                <Loader2 className="w-4 h-4 text-[#6db5ff] animate-spin shrink-0" />
                <span>{ANALYSIS_STAGES[analysisStageIdx]}</span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                {['Connect', 'Scan Files', 'Extract', 'Integrate'].map((stepLabel, idx) => {
                  const done = analysisStageIdx > idx;
                  const active = analysisStageIdx === idx;
                  return (
                    <div
                      key={stepLabel}
                      className={`px-2.5 py-1.5 rounded-lg border flex items-center gap-1.5 ${
                        active
                          ? 'bg-[#1d7bf5]/20 border-[#1d7bf5]/50 text-white font-semibold'
                          : done
                          ? 'bg-emerald-500/10 border-emerald-400/30 text-emerald-300'
                          : 'bg-white/[0.03] border-white/[0.06] text-slate-500'
                      }`}
                    >
                      {done && <CheckCircle2 className="w-3 h-3 shrink-0" />}
                      <span className="truncate">{stepLabel}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Error Banner */}
          {errorMessage && (
            <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-400/30 text-xs text-red-200 flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <div className="space-y-0.5 min-w-0">
                <p className="font-semibold">Unable to Load Stream Source</p>
                <p className="text-[11px] opacity-90 break-words">{errorMessage}</p>
              </div>
            </div>
          )}

          {/* Applied Success Notice */}
          {appliedNotice && (
            <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-400/30 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{appliedNotice}</span>
            </div>
          )}

          {/* Integration Report Card (includes Repo Playlist Picker + Instant Play list!) */}
          {analysisReport && (
            <div
              ref={reportAnchorRef}
              className="p-4 rounded-xl bg-[#111a2b] border border-white/[0.1] space-y-4"
            >
              {/* Repo Title & Type */}
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h4 className="text-sm font-bold text-white truncate">
                      {analysisReport.repo?.fullName ||
                        `${analysisReport.target.owner}/${analysisReport.target.repo}`}
                    </h4>
                    <span className="px-2 py-0.5 rounded-md bg-[#1d7bf5]/20 border border-[#1d7bf5]/35 text-[11px] font-semibold text-[#7ec2ff]">
                      {DETECTED_TYPE_LABELS[analysisReport.detectedType]}
                    </span>
                  </div>
                  {(analysisReport.repo?.description || analysisReport.readmeExcerpt) && (
                    <p className="text-xs text-slate-400 line-clamp-2">
                      {analysisReport.repo?.description || analysisReport.readmeExcerpt}
                    </p>
                  )}
                </div>
                <div className="flex items-center gap-3 text-[11px] text-slate-400 shrink-0 tabular-nums">
                  {typeof analysisReport.repo?.stars === 'number' && analysisReport.repo.stars > 0 && (
                    <span className="inline-flex items-center gap-1">
                      <Star className="w-3.5 h-3.5 text-amber-400" />
                      {analysisReport.repo.stars.toLocaleString()}
                    </span>
                  )}
                  <span>{analysisReport.filesScanned.length} scanned</span>
                </div>
              </div>

              {/* Plain-language Summary */}
              <p className="text-xs text-slate-200 leading-relaxed">{analysisReport.summary}</p>

              {/* Quick Outcome Metrics */}
              {(analysisReport.appliedConfig || analysisReport.mediaItems.length > 0) && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {analysisReport.appliedConfig && (
                    <div className="p-3 rounded-lg bg-[#0a101c] border border-white/[0.06] flex items-center gap-2.5">
                      <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                      <div className="min-w-0">
                        <p className="text-[11px] font-semibold text-white truncate">
                          Rules Applied
                        </p>
                        <p className="text-[11px] text-slate-400 truncate tabular-nums">
                          {analysisReport.appliedConfig.allowedDomains?.length || 0} domains ·{' '}
                          {analysisReport.appliedConfig.categoryRules?.length || 0} category rules
                        </p>
                      </div>
                    </div>
                  )}
                  {analysisReport.mediaItems.length > 0 && (
                    <div className="p-3 rounded-lg bg-[#0a101c] border border-white/[0.06] flex items-center gap-2.5">
                      <Film className="w-4 h-4 text-[#6db5ff] shrink-0" />
                      <div className="min-w-0">
                        <p className="text-[11px] font-semibold text-white truncate tabular-nums">
                          {importedCount || analysisReport.mediaItems.length} Streams Ready
                        </p>
                        <p className="text-[11px] text-slate-400 truncate">
                          Organized in your Home library
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Searchable Imported Streams — Instant Play */}
              {analysisReport.mediaItems.length > 0 && (
                <div className="space-y-2.5 pt-2 border-t border-white/[0.08]">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-white flex items-center gap-1.5">
                      <Play className="w-3.5 h-3.5 text-[#6db5ff] fill-current" />
                      Play Imported Streams ({filteredImportedStreams.length})
                    </p>
                    <div className="relative w-full sm:w-52">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={streamSearch}
                        onChange={(e) => setStreamSearch(e.target.value)}
                        placeholder="Filter channels..."
                        aria-label="Filter imported streams"
                        className="w-full h-8 pl-8 pr-2.5 rounded-lg bg-[#070b14] border border-white/10 focus:border-[#1d7bf5] text-[11px] text-white placeholder:text-slate-500 focus:outline-none"
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-56 overflow-y-auto pr-1">
                    {filteredImportedStreams.slice(0, 60).map((item) => {
                      const safeLogo = getSafeMediaUrl(item.thumbnail);
                      return (
                        <div
                          key={item.id}
                          className="flex items-center justify-between gap-2 p-2 rounded-lg bg-[#0a101c] border border-white/[0.06] hover:border-white/[0.15] transition-colors"
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            <div className="w-9 h-9 rounded-md bg-[#111a2b] border border-white/[0.06] overflow-hidden flex items-center justify-center shrink-0">
                              {safeLogo && !brokenLogos[safeLogo] ? (
                                <img
                                  src={safeLogo}
                                  alt=""
                                  loading="lazy"
                                  onError={() =>
                                    setBrokenLogos((prev) =>
                                      prev[safeLogo] ? prev : { ...prev, [safeLogo]: true }
                                    )
                                  }
                                  className="w-full h-full object-contain p-0.5"
                                />
                              ) : (
                                <Tv className="w-4 h-4 text-slate-500" />
                              )}
                            </div>
                            <div className="min-w-0">
                              <p className="text-xs font-medium text-white truncate">
                                {item.title}
                              </p>
                              <p className="text-[10px] text-slate-400 truncate uppercase">
                                {[item.format, item.siteCategory || item.category]
                                  .filter(Boolean)
                                  .join(' · ')}
                              </p>
                            </div>
                          </div>
                          {onPlayStream && (
                            <button
                              type="button"
                              onClick={() => {
                                onClose();
                                onPlayStream(item);
                              }}
                              aria-label={`Play ${item.title}`}
                              className="h-7 px-2.5 rounded-md bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-[11px] font-semibold inline-flex items-center gap-1 shrink-0 cursor-pointer transition-colors"
                            >
                              <Play className="w-3 h-3 fill-current" />
                              Play
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                  {filteredImportedStreams.length > 60 && (
                    <p className="text-[11px] text-slate-400">
                      Showing first 60 matching streams — all {analysisReport.mediaItems.length} are available on your Home screen.
                    </p>
                  )}
                </div>
              )}

              {/* Interactive Repo Playlist Picker */}
              {analysisReport.availablePlaylists && analysisReport.availablePlaylists.length > 1 && (
                <div className="space-y-2.5 pt-2 border-t border-white/[0.08]">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-white flex items-center gap-1.5">
                      <ListVideo className="w-3.5 h-3.5 text-[#6db5ff]" />
                      Switch Playlist in Repo ({analysisReport.availablePlaylists.length})
                    </p>
                    <div className="relative w-full sm:w-52">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={playlistSearch}
                        onChange={(e) => setPlaylistSearch(e.target.value)}
                        placeholder="Search country / topic..."
                        aria-label="Search playlists in repository"
                        className="w-full h-8 pl-8 pr-2.5 rounded-lg bg-[#070b14] border border-white/10 focus:border-[#1d7bf5] text-[11px] text-white placeholder:text-slate-500 focus:outline-none"
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-44 overflow-y-auto pr-1">
                    {filteredRepoPlaylists.map((pl) => {
                      const isCurrent = analysisReport.selectedPlaylistPath === pl.path;
                      const isThisLoading = isAnalyzing && loadingTarget === `pl:${pl.path}`;
                      return (
                        <button
                          key={pl.path}
                          type="button"
                          onClick={() => handlePickPlaylist(pl)}
                          disabled={isAnalyzing}
                          className={`flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-left transition-colors cursor-pointer disabled:opacity-60 ${
                            isCurrent
                              ? 'bg-[#1d7bf5]/15 border-[#1d7bf5]/45 text-white'
                              : 'bg-[#0a101c] border-white/[0.06] hover:border-white/[0.18] text-slate-200'
                          }`}
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-medium truncate">{pl.label}</p>
                            <p className="text-[10px] text-slate-400 truncate font-mono">
                              {pl.folder || pl.format.toUpperCase()}
                            </p>
                          </div>
                          <span className="text-[10px] font-semibold uppercase shrink-0 text-[#7ec2ff] inline-flex items-center gap-1">
                            {isThisLoading ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : isCurrent ? (
                              'Loaded'
                            ) : (
                              'Load'
                            )}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Step-by-Step Actions */}
              {analysisReport.steps.length > 0 && (
                <div className="space-y-1.5 pt-2 border-t border-white/[0.08]">
                  <p className="text-[11px] font-semibold text-slate-300">Integration Steps</p>
                  <div className="space-y-1.5">
                    {analysisReport.steps.map((step, idx) => (
                      <div
                        key={idx}
                        className="flex items-start gap-2 text-[11px] text-slate-300"
                      >
                        {step.status === 'warning' ? (
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                        ) : (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                        )}
                        <span className="min-w-0 break-words">
                          <strong className="text-white font-medium">{step.label}:</strong>{' '}
                          {step.detail}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Capabilities Detected */}
              {analysisReport.capabilitiesDetected.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {analysisReport.capabilitiesDetected.map((cap) => (
                    <span
                      key={cap}
                      className="px-2 py-1 rounded-md bg-white/[0.06] border border-white/[0.08] text-[11px] text-slate-200"
                    >
                      {cap}
                    </span>
                  ))}
                </div>
              )}

              {/* Discovered Websites Quick Add */}
              {analysisReport.discoveredSites.length > 0 && onAddDiscoveredSource && (
                <div className="space-y-2 pt-2 border-t border-white/[0.08]">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-[11px] font-semibold text-slate-200 flex items-center gap-1.5">
                      <Globe className="w-3.5 h-3.5 text-[#6db5ff]" />
                      Discovered Streaming Sites
                    </p>
                    <span className="text-[11px] text-slate-400 tabular-nums">
                      Slots {savedSourceCount}/{maxSources}
                    </span>
                  </div>
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                    {analysisReport.discoveredSites.map((site) => {
                      const added = Boolean(addedHosts[site.hostname]);
                      return (
                        <div
                          key={site.hostname}
                          className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[#0a101c] border border-white/[0.06]"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-medium text-white truncate capitalize">
                              {site.name}
                            </p>
                            <p className="text-[11px] text-slate-400 truncate font-mono">
                              {site.hostname}
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => handleAddSite(site)}
                            disabled={added || slotsFull}
                            className={`h-7 px-2.5 rounded-md text-[11px] font-semibold inline-flex items-center gap-1 shrink-0 whitespace-nowrap transition-colors cursor-pointer disabled:cursor-not-allowed ${
                              added
                                ? 'bg-emerald-500/20 text-emerald-300'
                                : slotsFull
                                ? 'bg-white/[0.06] text-slate-500'
                                : 'bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white'
                            }`}
                          >
                            {added ? (
                              <>
                                <CheckCircle2 className="w-3 h-3" />
                                Added
                              </>
                            ) : slotsFull ? (
                              'Full'
                            ) : (
                              <>
                                <Plus className="w-3 h-3" />
                                Add
                              </>
                            )}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                  {siteAddError && (
                    <p className="text-[11px] text-amber-300">{siteAddError}</p>
                  )}
                </div>
              )}

              {/* Files Scanned */}
              {analysisReport.filesScanned.length > 0 && (
                <div className="pt-2 border-t border-white/[0.08] flex items-start gap-2 text-[11px] text-slate-400">
                  <FileCode2 className="w-3.5 h-3.5 shrink-0 mt-0.5 text-slate-500" />
                  <p className="break-all font-mono">
                    {analysisReport.filesScanned.join(', ')}
                  </p>
                </div>
              )}

              {/* Honest Warnings */}
              {analysisReport.warnings.length > 0 && (
                <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-400/25 space-y-1">
                  {analysisReport.warnings.map((warn, idx) => (
                    <p key={idx} className="text-[11px] text-amber-200 flex items-start gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                      <span>{warn}</span>
                    </p>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Free Open-Source Streaming Repos Catalog (1-Click Load & Play) */}
          <div className="space-y-3 pt-2 border-t border-white/[0.08]">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h4 className="text-xs sm:text-sm font-semibold text-white">
                  Free Open-Source Streaming Repos
                </h4>
                <p className="text-[11px] text-slate-400">
                  Public community-maintained GitHub channel lists — tap Load to stream right away
                </p>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Streaming repo categories">
              {STREAMING_REPO_GROUPS.map((group) => (
                <button
                  key={group}
                  type="button"
                  role="tab"
                  aria-selected={selectedRepoGroup === group}
                  onClick={() => setSelectedRepoGroup(group)}
                  className={`h-8 px-3 rounded-lg text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    selectedRepoGroup === group
                      ? 'bg-[#1d7bf5] text-white'
                      : 'bg-[#111a2b] hover:bg-[#18253d] text-slate-300 border border-white/[0.06]'
                  }`}
                >
                  {group}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {filteredCuratedRepos.map((source) => {
                const isThisLoading = isAnalyzing && loadingTarget === `curated:${source.id}`;
                return (
                  <div
                    key={source.id}
                    className="p-3.5 rounded-xl bg-[#111a2b] border border-white/[0.08] flex flex-col justify-between gap-3"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <h5 className="text-xs sm:text-sm font-semibold text-white truncate">
                            {source.title}
                          </h5>
                          <p className="text-[11px] text-slate-400 font-mono truncate">
                            {source.repoLabel}
                          </p>
                        </div>
                        <span className="text-[10px] font-medium text-[#7ec2ff] whitespace-nowrap shrink-0">
                          {source.formatLabel}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed line-clamp-2">
                        {source.description}
                      </p>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-1 border-t border-white/[0.05]">
                      <span className="text-[11px] text-slate-400 tabular-nums">
                        {source.channelHint}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          void runGitHubAnalysis(source.url, {
                            targetKey: `curated:${source.id}`,
                          })
                        }
                        disabled={isAnalyzing}
                        aria-label={`Load ${source.title}`}
                        className="h-8 px-3 rounded-lg bg-[#1d7bf5]/20 hover:bg-[#1d7bf5] text-[#7ec2ff] hover:text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                      >
                        {isThisLoading ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Play className="w-3 h-3 fill-current" />
                        )}
                        Load
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Collapsible Manual JSON Config Editor & Presets */}
          <div className="pt-3 border-t border-white/[0.08] space-y-3">
            <button
              type="button"
              onClick={() => setShowManualEditor((prev) => !prev)}
              className="w-full flex items-center justify-between text-xs font-semibold text-slate-300 hover:text-white transition-colors cursor-pointer"
            >
              <span className="inline-flex items-center gap-2">
                <Code className="w-4 h-4 text-[#3b9eff]" />
                <span>Manual JSON Config Editor &amp; Presets</span>
              </span>
              {showManualEditor ? (
                <ChevronUp className="w-4 h-4 text-slate-400" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400" />
              )}
            </button>

            {showManualEditor && (
              <div className="space-y-4">
                <div className="space-y-2">
                  <p className="text-xs font-semibold text-slate-300">Ready-to-Use Presets</p>
                  <div className="flex flex-wrap gap-2">
                    {PRESET_GITHUB_CONFIGS.map((preset, idx) => (
                      <button
                        key={idx}
                        type="button"
                        onClick={() => handleSelectPreset(preset)}
                        className="px-3 py-1.5 rounded-lg bg-[#111a2b] hover:bg-[#19263e] border border-white/10 text-xs text-slate-200 hover:text-white transition-colors cursor-pointer"
                      >
                        {preset.name}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                    <span className="font-mono text-[11px]">Schema-Validated JSON</span>
                    {validationResult?.checksum && (
                      <span className="font-mono text-[10px] text-slate-400 break-all">
                        SHA-256: {validationResult.checksum.substring(0, 16)}...
                      </span>
                    )}
                  </div>
                  <textarea
                    value={jsonText}
                    onChange={(e) => setJsonText(e.target.value)}
                    aria-label="Scraper JSON configuration editor"
                    className="w-full h-44 bg-[#070b14] border border-white/15 rounded-xl p-3.5 text-xs text-emerald-300 font-mono focus:outline-none focus:border-[#1d7bf5]"
                    spellCheck={false}
                  />
                </div>

                {validationResult && !appliedNotice && (
                  <div
                    className={`p-3 rounded-xl border text-xs flex items-start gap-2.5 ${
                      validationResult.isValid
                        ? 'bg-emerald-500/10 border-emerald-400/30 text-emerald-200'
                        : 'bg-red-500/10 border-red-400/30 text-red-200'
                    }`}
                  >
                    {validationResult.isValid ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                    )}
                    <div className="space-y-0.5 min-w-0">
                      <p className="font-semibold">
                        {validationResult.isValid
                          ? 'Configuration Verified & Safe'
                          : 'Configuration Rejected'}
                      </p>
                      <p className="text-[11px] opacity-90 break-words">
                        {validationResult.error ||
                          'Schema valid. No unsafe execution patterns detected.'}
                      </p>
                    </div>
                  </div>
                )}

                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={handleValidateAndApply}
                    disabled={isApplying}
                    className="h-9 px-4 rounded-xl bg-white/[0.08] hover:bg-white/[0.15] text-white font-semibold text-xs flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    {isApplying ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                    )}
                    <span>Audit &amp; Apply JSON</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="shrink-0 flex items-center justify-end gap-2 sm:gap-3 px-5 sm:px-6 py-4 border-t border-white/[0.08] bg-[#0a101c]">
          <button
            type="button"
            onClick={onClose}
            className="h-10 px-5 rounded-xl bg-white text-[#070b14] hover:bg-slate-200 text-xs font-semibold transition-colors cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
