import React, { useState, useRef, useEffect, useMemo, useCallback } from 'react';
import {
  Play,
  Pause,
  Volume2,
  VolumeX,
  Maximize2,
  Minimize2,
  RotateCcw,
  RotateCw,
  X,
  ExternalLink,
  ListMusic,
  Share2,
  Check,
  Music,
  Film,
  Settings,
  Smartphone,
  Monitor,
  RefreshCw,
} from 'lucide-react';
import { MediaItem, VpnConfig, VpnLocation } from '../types/index.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import {
  OrientationMode,
  PREFERRED_QUALITY_STORAGE_KEY,
  QualityTier,
  ResolvedQualityOption,
  buildQualityOptions,
  getNextOrientationMode,
  getNextRotationDeg,
  isValidQualityTier,
  selectInitialQualityOption,
} from '../utils/playerOptions.ts';

interface VideoPlayerModalProps {
  media: MediaItem | null;
  onClose: () => void;
  playlist: MediaItem[];
  onSelectFromPlaylist: (item: MediaItem) => void;
  vpnConfig: VpnConfig;
  vpnLocation: VpnLocation;
}

type OrientationApi = ScreenOrientation & {
  lock?: (orientation: 'portrait' | 'landscape' | 'any') => Promise<void>;
  unlock?: () => void;
};

export const VideoPlayerModal: React.FC<VideoPlayerModalProps> = ({
  media,
  onClose,
  playlist,
  onSelectFromPlaylist,
}) => {
  const videoRef = useRef<HTMLVideoElement>(null);
  const audioRef = useRef<HTMLAudioElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const qualityMenuRef = useRef<HTMLDivElement>(null);
  const controlsTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSeekRef = useRef<{ time: number; resumePlay: boolean } | null>(null);

  const [isPlaying, setIsPlaying] = useState(false);
  const [hasStartedPlayback, setHasStartedPlayback] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [volume, setVolume] = useState(1);
  const [isMuted, setIsMuted] = useState(false);
  const [playbackRate, setPlaybackRate] = useState(1);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [showControls, setShowControls] = useState(true);
  const [showQueue, setShowQueue] = useState(false);
  const [showQualityMenu, setShowQualityMenu] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  // Quality preference persisted safely (up to 4K UHD)
  const [preferredQuality, setPreferredQuality] = useState<QualityTier>(() => {
    try {
      const saved = localStorage.getItem(PREFERRED_QUALITY_STORAGE_KEY);
      if (isValidQualityTier(saved)) return saved;
    } catch {}
    return 'auto';
  });

  // Orientation & visual rotation state (works with native Android/browser API + CSS fallback)
  const [orientationMode, setOrientationMode] = useState<OrientationMode>('auto');
  const [rotationDeg, setRotationDeg] = useState<0 | 90 | 180 | 270>(0);
  const [orientationNotice, setOrientationNotice] = useState<string | null>(null);

  // Find matching same-title alternates from playlist (if the site listed 4K/1080p/720p as separate rows)
  const qualityOptions = useMemo<ResolvedQualityOption[]>(() => {
    if (!media || media.mediaType !== 'video') return [];
    const baseTitle = media.title.toLowerCase().replace(/\b(?:4k|uhd|2160p|2k|qhd|1440p|fhd|1080p|720p|480p|360p|hd|sd)\b/g, '').trim();
    const matchingAlternates = baseTitle.length >= 4
      ? playlist.filter((p) => {
          if (p.id === media.id || p.mediaType !== 'video' || p.playMode === 'external') return false;
          const pBase = p.title.toLowerCase().replace(/\b(?:4k|uhd|2160p|2k|qhd|1440p|fhd|1080p|720p|480p|360p|hd|sd)\b/g, '').trim();
          return pBase === baseTitle;
        })
      : [];
    return buildQualityOptions(media, matchingAlternates);
  }, [media, playlist]);

  const [selectedQualityTier, setSelectedQualityTier] = useState<QualityTier>('auto');

  // Re-evaluate initial quality selection whenever media changes
  useEffect(() => {
    if (!media || media.mediaType !== 'video') return;
    const initial = selectInitialQualityOption(qualityOptions, preferredQuality);
    setSelectedQualityTier(initial.tier);
    setCurrentTime(0);
    setDuration(media.duration || 0);
    setHasStartedPlayback(false);
    setShowQualityMenu(false);
    setOrientationMode('auto');
    setRotationDeg(0);
    setOrientationNotice(null);
    pendingSeekRef.current = null;
  }, [media?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const activeQualityOption = useMemo<ResolvedQualityOption | undefined>(() => {
    if (qualityOptions.length === 0) return undefined;
    const exact = qualityOptions.find((o) => o.tier === selectedQualityTier && o.available);
    if (exact) return exact;
    return selectInitialQualityOption(qualityOptions, preferredQuality);
  }, [qualityOptions, selectedQualityTier, preferredQuality]);

  const activeStreamUrl = useMemo(() => {
    if (!media) return '';
    if (media.mediaType === 'video' && activeQualityOption?.streamUrl) {
      return getSafeMediaUrl(activeQualityOption.streamUrl);
    }
    return getSafeMediaUrl(media.streamUrl);
  }, [media, activeQualityOption]);

  const getActiveMediaEl = (): HTMLMediaElement | null =>
    media?.mediaType === 'audio' ? audioRef.current : videoRef.current;

  const flashOrientationNotice = useCallback((text: string) => {
    setOrientationNotice(text);
    setTimeout(() => setOrientationNotice((prev) => (prev === text ? null : prev)), 2200);
  }, []);

  const unlockNativeOrientation = useCallback(() => {
    try {
      const ori = (typeof screen !== 'undefined' ? screen.orientation : undefined) as OrientationApi | undefined;
      ori?.unlock?.();
    } catch {
      // Ignore unsupported orientation API
    }
  }, []);

  const applyOrientationMode = useCallback(
    async (mode: OrientationMode) => {
      setOrientationMode(mode);
      const ori = (typeof screen !== 'undefined' ? screen.orientation : undefined) as OrientationApi | undefined;

      if (mode === 'auto') {
        setRotationDeg(0);
        unlockNativeOrientation();
        flashOrientationNotice('Orientation: Auto');
        return;
      }

      let nativeLocked = false;
      if (ori && typeof ori.lock === 'function') {
        try {
          await ori.lock(mode);
          nativeLocked = true;
          setRotationDeg(0);
        } catch {
          nativeLocked = false;
        }
      }

      if (nativeLocked) {
        flashOrientationNotice(`Locked to ${mode === 'landscape' ? 'Landscape' : 'Portrait'}`);
      } else {
        // Clean CSS orientation fallback when native lock isn't permitted (desktop/iOS/iframe)
        const isCurrentlyLandscape = typeof window !== 'undefined' ? window.innerWidth >= window.innerHeight : true;
        if (mode === 'landscape') {
          setRotationDeg(isCurrentlyLandscape ? 0 : 90);
          flashOrientationNotice(isCurrentlyLandscape ? 'Landscape fit' : 'Rotated to Landscape');
        } else {
          setRotationDeg(isCurrentlyLandscape ? 0 : 0);
          flashOrientationNotice('Portrait fit');
        }
      }
    },
    [unlockNativeOrientation, flashOrientationNotice]
  );

  const handleCycleOrientation = () => {
    const next = getNextOrientationMode(orientationMode);
    void applyOrientationMode(next);
  };

  const handleRotate90 = () => {
    const next = getNextRotationDeg(rotationDeg);
    setRotationDeg(next);
    flashOrientationNotice(`Rotated ${next}°`);
  };

  const handleSelectQuality = (opt: ResolvedQualityOption) => {
    setPreferredQuality(opt.tier);
    try {
      localStorage.setItem(PREFERRED_QUALITY_STORAGE_KEY, opt.tier);
    } catch {}
    setShowQualityMenu(false);

    if (!opt.available || !opt.streamUrl) {
      flashOrientationNotice(`Preferred ${opt.shortLabel} saved`);
      return;
    }

    const currentEl = getActiveMediaEl();
    const targetUrl = getSafeMediaUrl(opt.streamUrl);
    if (!targetUrl) return;

    if (currentEl && targetUrl !== activeStreamUrl) {
      pendingSeekRef.current = {
        time: currentEl.currentTime || 0,
        resumePlay: !currentEl.paused,
      };
    }
    setSelectedQualityTier(opt.tier);
    flashOrientationNotice(`Quality: ${opt.shortLabel}`);
  };

  // Sync playback rate
  useEffect(() => {
    const el = getActiveMediaEl();
    if (el) {
      el.playbackRate = playbackRate;
    }
  }, [playbackRate, media]);

  // Restore play state & seek time seamlessly after quality switch
  useEffect(() => {
    const el = videoRef.current;
    if (!media || media.mediaType !== 'video' || !el || !activeStreamUrl) return;
    if (pendingSeekRef.current) {
      // Wait for loadedmetadata handler to restore time & resume
      return;
    }
    el.play()
      .then(() => {
        setIsPlaying(true);
        setHasStartedPlayback(true);
      })
      .catch(() => setIsPlaying(false));
  }, [activeStreamUrl, media]);

  // Close quality menu on outside click
  useEffect(() => {
    if (!showQualityMenu) return;
    const onOutside = (e: MouseEvent) => {
      if (qualityMenuRef.current && !qualityMenuRef.current.contains(e.target as Node)) {
        setShowQualityMenu(false);
      }
    };
    document.addEventListener('mousedown', onOutside);
    return () => document.removeEventListener('mousedown', onOutside);
  }, [showQualityMenu]);

  // Track fullscreen & cleanly unlock orientation on unmount
  useEffect(() => {
    const onFsChange = () => {
      const fs = Boolean(document.fullscreenElement);
      setIsFullscreen(fs);
      if (!fs && orientationMode !== 'auto') {
        unlockNativeOrientation();
      }
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => {
      document.removeEventListener('fullscreenchange', onFsChange);
      if (controlsTimeoutRef.current) clearTimeout(controlsTimeoutRef.current);
      unlockNativeOrientation();
    };
  }, [orientationMode, unlockNativeOrientation]);

  if (!media) return null;

  const safeThumbUrl = getSafeMediaUrl(media.thumbnail);
  const safePosterUrl = getSafeMediaUrl(media.backdrop || media.thumbnail);
  const safeSourceUrl = getSafeMediaUrl(media.sourceUrl);
  const isVideo = media.mediaType === 'video';
  const isRotatedSideways = rotationDeg === 90 || rotationDeg === 270;
  const activeQualityBadge = activeQualityOption?.shortLabel || media.qualityLabel || media.resolution || 'Auto';

  const togglePlay = () => {
    const el = getActiveMediaEl();
    if (!el) return;
    if (el.paused) {
      el.play()
        .then(() => {
          setIsPlaying(true);
          setHasStartedPlayback(true);
        })
        .catch(() => setIsPlaying(false));
    } else {
      el.pause();
      setIsPlaying(false);
    }
  };

  const handleTimeUpdate = () => {
    const el = getActiveMediaEl();
    if (el) {
      setCurrentTime(el.currentTime);
      setDuration(el.duration || media.duration || 0);
    }
  };

  const handleLoadedMetadata = () => {
    const el = videoRef.current;
    if (!el) return;
    setDuration(el.duration || media.duration || 0);
    el.playbackRate = playbackRate;
    el.volume = volume;
    el.muted = isMuted;

    if (pendingSeekRef.current) {
      const { time, resumePlay } = pendingSeekRef.current;
      pendingSeekRef.current = null;
      try {
        el.currentTime = Math.min(time, el.duration || time);
        setCurrentTime(el.currentTime);
      } catch {}
      if (resumePlay) {
        el.play()
          .then(() => {
            setIsPlaying(true);
            setHasStartedPlayback(true);
          })
          .catch(() => setIsPlaying(false));
      }
    }
  };

  const handleSeek = (e: React.ChangeEvent<HTMLInputElement>) => {
    const time = parseFloat(e.target.value);
    setCurrentTime(time);
    const el = getActiveMediaEl();
    if (el) el.currentTime = time;
  };

  const handleVolumeChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const vol = parseFloat(e.target.value);
    setVolume(vol);
    setIsMuted(vol === 0);
    const el = getActiveMediaEl();
    if (el) {
      el.volume = vol;
      el.muted = vol === 0;
    }
  };

  const toggleMute = () => {
    const el = getActiveMediaEl();
    const nextMute = !isMuted;
    setIsMuted(nextMute);
    if (el) el.muted = nextMute;
  };

  const skipTime = (seconds: number) => {
    const el = getActiveMediaEl();
    if (el) {
      const target = Math.max(0, Math.min(el.currentTime + seconds, duration || 0));
      el.currentTime = target;
      setCurrentTime(target);
    }
  };

  const toggleFullscreen = () => {
    const container = containerRef.current;
    if (!container) return;
    if (!document.fullscreenElement) {
      container.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  };

  const formatSeconds = (sec: number) => {
    if (!Number.isFinite(sec) || sec < 0) return '0:00';
    const m = Math.floor(sec / 60);
    const s = Math.floor(sec % 60);
    return `${m}:${s < 10 ? '0' : ''}${s}`;
  };

  const handleCopyLink = () => {
    if (!activeStreamUrl) return;
    navigator.clipboard
      ?.writeText(activeStreamUrl)
      .then(() => {
        setCopiedLink(true);
        setTimeout(() => setCopiedLink(false), 2000);
      })
      .catch(() => setCopiedLink(false));
  };

  const handleClose = () => {
    unlockNativeOrientation();
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-[#070b14]/95 backdrop-blur-xl flex items-center justify-center p-0 sm:p-4 lg:p-6"
      role="dialog"
      aria-modal="true"
      aria-label={`Playing ${media.title}`}
    >
      <div
        ref={containerRef}
        id="player-container"
        className={`relative w-full bg-[#090f1d] sm:rounded-2xl border-0 sm:border border-white/10 shadow-2xl overflow-hidden flex flex-col transition-all duration-200 ${
          orientationMode === 'portrait' && !isFullscreen
            ? 'max-w-[440px] max-h-[96dvh]'
            : 'max-w-6xl max-h-[100dvh] sm:max-h-[94dvh]'
        }`}
        onMouseMove={() => {
          setShowControls(true);
          if (controlsTimeoutRef.current) clearTimeout(controlsTimeoutRef.current);
          controlsTimeoutRef.current = setTimeout(() => setShowControls(false), 3500);
        }}
      >
        {/* Top Bar */}
        <div className="shrink-0 z-30 px-3 sm:px-4 py-2.5 sm:py-3 bg-[#090f1d] border-b border-white/[0.08] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <h3 className="font-display text-white font-bold text-sm sm:text-base truncate">
              {media.title}
            </h3>
            <span className="hidden sm:inline text-xs text-slate-400 shrink-0">
              {media.siteCategory || media.category}
            </span>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyLink}
              disabled={!activeStreamUrl}
              className="h-8 px-2.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition cursor-pointer disabled:opacity-40"
              title="Copy stream URL"
              aria-label="Copy stream link"
            >
              {copiedLink ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Share2 className="w-3.5 h-3.5" />}
              <span className="hidden sm:inline">{copiedLink ? 'Copied' : 'Share'}</span>
            </button>
            <button
              type="button"
              onClick={() => setShowQueue((prev) => !prev)}
              className={`h-8 px-2.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition cursor-pointer ${
                showQueue ? 'bg-[#1d7bf5] text-white' : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-200'
              }`}
              title="Toggle Up Next Queue"
              aria-label="Toggle playback queue"
            >
              <ListMusic className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Up Next</span>
            </button>
            <button
              type="button"
              onClick={handleClose}
              className="w-8 h-8 rounded-full bg-white/[0.06] hover:bg-white/[0.15] text-slate-200 hover:text-white flex items-center justify-center transition cursor-pointer"
              aria-label="Close player"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Video / Audio Canvas */}
        <div
          className={`relative flex-1 bg-black flex items-center justify-center overflow-hidden ${
            orientationMode === 'portrait'
              ? 'aspect-[9/16] max-h-[68vh] mx-auto w-full'
              : 'min-h-[240px] sm:min-h-[380px] lg:min-h-[460px]'
          }`}
        >
          {!isVideo ? (
            <div className="w-full h-full flex flex-col items-center justify-center p-6 bg-gradient-to-b from-[#0f1829] to-[#070b14] text-center space-y-5">
              {safeThumbUrl ? (
                <div className={`w-32 h-32 sm:w-44 sm:h-44 rounded-2xl overflow-hidden shadow-2xl border border-white/10 ${isPlaying ? 'animate-pulse' : ''}`}>
                  <img src={safeThumbUrl} alt={media.title} className="w-full h-full object-cover" />
                </div>
              ) : (
                <div className={`w-32 h-32 sm:w-44 sm:h-44 rounded-2xl bg-[#11192a] border border-white/10 flex items-center justify-center ${isPlaying ? 'animate-pulse' : ''}`}>
                  <Music className="w-14 h-14 text-[#6db5ff]" />
                </div>
              )}
              <div className="space-y-1 max-w-md">
                <h2 className="font-display text-lg sm:text-2xl font-bold text-white break-words">{media.title}</h2>
                <p className="text-xs sm:text-sm text-slate-400">{media.artistOrCreator || 'Audio Stream'}</p>
              </div>
              {activeStreamUrl ? (
                <audio
                  ref={audioRef}
                  src={activeStreamUrl}
                  playsInline
                  onPlay={() => setIsPlaying(true)}
                  onPause={() => setIsPlaying(false)}
                  onTimeUpdate={handleTimeUpdate}
                  onEnded={() => setIsPlaying(false)}
                />
              ) : (
                <p className="text-xs text-amber-300">Stream URL unavailable or blocked.</p>
              )}
            </div>
          ) : activeStreamUrl ? (
            <>
              <video
                ref={videoRef}
                key={activeStreamUrl}
                src={activeStreamUrl}
                poster={safePosterUrl || undefined}
                playsInline
                onClick={togglePlay}
                onLoadedMetadata={handleLoadedMetadata}
                onPlay={() => {
                  setIsPlaying(true);
                  setHasStartedPlayback(true);
                }}
                onPause={() => setIsPlaying(false)}
                onTimeUpdate={handleTimeUpdate}
                onEnded={() => setIsPlaying(false)}
                style={{
                  transform:
                    rotationDeg !== 0
                      ? `rotate(${rotationDeg}deg) ${isRotatedSideways ? 'scale(0.62)' : ''}`
                      : undefined,
                }}
                className="w-full h-full max-h-[64vh] object-contain cursor-pointer transition-transform duration-300"
              />

              {/* Subtle floating orientation quick-toggle once video starts playing */}
              {(isPlaying || hasStartedPlayback) && (
                <div
                  className={`absolute top-3 right-3 z-20 flex items-center gap-1.5 transition-opacity duration-200 ${
                    showControls ? 'opacity-100' : 'opacity-60 hover:opacity-100'
                  }`}
                >
                  <button
                    type="button"
                    onClick={handleCycleOrientation}
                    aria-label={`Change orientation (current: ${orientationMode})`}
                    className="h-8 px-2.5 rounded-lg bg-black/65 hover:bg-black/85 backdrop-blur-md border border-white/15 text-xs font-medium text-white inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    {orientationMode === 'portrait' ? (
                      <Smartphone className="w-3.5 h-3.5 text-[#6db5ff]" />
                    ) : (
                      <Monitor className="w-3.5 h-3.5 text-[#6db5ff]" />
                    )}
                    <span className="capitalize">{orientationMode}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleRotate90}
                    aria-label="Rotate video 90 degrees"
                    title="Rotate 90°"
                    className="w-8 h-8 rounded-lg bg-black/65 hover:bg-black/85 backdrop-blur-md border border-white/15 text-white inline-flex items-center justify-center cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}

              {/* Quiet transient feedback toast (Quality / Orientation change) */}
              {orientationNotice && (
                <div className="pointer-events-none absolute top-3 left-3 z-20 px-3 py-1.5 rounded-lg bg-black/75 backdrop-blur-md border border-white/10 text-xs font-medium text-white">
                  {orientationNotice}
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-amber-300 p-6">Stream URL unavailable or blocked.</p>
          )}

          {/* Up Next Queue Drawer */}
          {showQueue && (
            <div className="absolute right-0 top-0 bottom-0 w-full sm:w-80 bg-[#090f1d]/98 backdrop-blur-md border-l border-white/10 z-30 flex flex-col">
              <div className="shrink-0 p-3.5 border-b border-white/[0.08] flex items-center justify-between">
                <h4 className="font-display font-bold text-sm text-white flex items-center gap-2">
                  <span>Up Next</span>
                  <span className="text-xs text-slate-400 font-normal tabular-nums">{playlist.length}</span>
                </h4>
                <button
                  type="button"
                  onClick={() => setShowQueue(false)}
                  aria-label="Close queue drawer"
                  className="w-7 h-7 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-300 hover:text-white flex items-center justify-center cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto p-3 space-y-1.5">
                {playlist.map((item) => {
                  const thumb = getSafeMediaUrl(item.thumbnail);
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        onSelectFromPlaylist(item);
                        setShowQueue(false);
                      }}
                      className={`w-full text-left p-2 rounded-xl flex items-center gap-3 transition cursor-pointer ${
                        item.id === media.id
                          ? 'bg-[#1d7bf5]/20 border border-[#1d7bf5]/50'
                          : 'hover:bg-white/[0.05] border border-transparent'
                      }`}
                    >
                      {thumb ? (
                        <img src={thumb} alt={item.title} className="w-14 h-10 object-cover rounded-lg shrink-0" />
                      ) : (
                        <div className="w-14 h-10 rounded-lg shrink-0 bg-[#11192a] flex items-center justify-center">
                          {item.mediaType === 'audio' ? (
                            <Music className="w-4 h-4 text-[#6db5ff]" />
                          ) : (
                            <Film className="w-4 h-4 text-[#6db5ff]" />
                          )}
                        </div>
                      )}
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-white truncate">{item.title}</p>
                        <p className="text-[11px] text-slate-400 truncate tabular-nums">
                          {item.durationFormatted} · {item.siteCategory || item.category}
                        </p>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Control Bar */}
        <div className={`shrink-0 p-3 sm:p-4 bg-[#090f1d] border-t border-white/[0.08] transition-opacity duration-300 ${showControls ? 'opacity-100' : 'opacity-90'}`}>
          {/* Seek Bar */}
          <div className="space-y-1">
            <input
              type="range"
              min={0}
              max={duration || 100}
              step={0.1}
              value={currentTime}
              onChange={handleSeek}
              aria-label="Seek timeline"
              className="w-full h-1.5 bg-white/15 rounded-lg appearance-none cursor-pointer accent-[#1d7bf5]"
            />
            <div className="flex justify-between text-[11px] text-slate-400 tabular-nums">
              <span>{formatSeconds(currentTime)}</span>
              <span>{formatSeconds(duration)}</span>
            </div>
          </div>

          {/* Primary Controls Row */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <div className="flex items-center gap-1 sm:gap-2">
              <button
                type="button"
                onClick={() => skipTime(-10)}
                className="p-2 rounded-lg hover:bg-white/[0.08] text-slate-300 hover:text-white transition cursor-pointer"
                title="Rewind 10 seconds"
                aria-label="Rewind 10 seconds"
              >
                <RotateCcw className="w-4 h-4" />
              </button>

              <button
                type="button"
                onClick={togglePlay}
                className="w-10 h-10 rounded-full bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white flex items-center justify-center shadow-lg transition cursor-pointer shrink-0"
                title={isPlaying ? 'Pause' : 'Play'}
                aria-label={isPlaying ? 'Pause playback' : 'Start playback'}
              >
                {isPlaying ? <Pause className="w-5 h-5 fill-white" /> : <Play className="w-5 h-5 fill-white ml-0.5" />}
              </button>

              <button
                type="button"
                onClick={() => skipTime(10)}
                className="p-2 rounded-lg hover:bg-white/[0.08] text-slate-300 hover:text-white transition cursor-pointer"
                title="Forward 10 seconds"
                aria-label="Forward 10 seconds"
              >
                <RotateCw className="w-4 h-4" />
              </button>

              {/* Volume */}
              <div className="flex items-center gap-1 ml-1 sm:ml-2">
                <button
                  type="button"
                  onClick={toggleMute}
                  aria-label={isMuted ? 'Unmute' : 'Mute'}
                  className="p-1.5 rounded-lg hover:bg-white/[0.08] text-slate-300 hover:text-white transition cursor-pointer"
                >
                  {isMuted || volume === 0 ? <VolumeX className="w-4 h-4 text-slate-400" /> : <Volume2 className="w-4 h-4" />}
                </button>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  value={isMuted ? 0 : volume}
                  onChange={handleVolumeChange}
                  aria-label="Volume"
                  className="hidden sm:block w-20 md:w-24 h-1.5 bg-white/15 rounded-lg appearance-none cursor-pointer accent-[#1d7bf5]"
                />
              </div>
            </div>

            {/* Right Controls: Quality (up to 4K) + Orientation + Speed + Fullscreen */}
            <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
              {isVideo && qualityOptions.length > 0 && (
                <div className="relative" ref={qualityMenuRef}>
                  <button
                    type="button"
                    onClick={() => setShowQualityMenu((prev) => !prev)}
                    aria-label="Select video quality"
                    aria-expanded={showQualityMenu}
                    className={`h-8 px-2.5 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer tabular-nums ${
                      showQualityMenu
                        ? 'bg-[#1d7bf5] border-[#1d7bf5] text-white'
                        : 'bg-[#11192a] border-white/15 hover:border-white/30 text-slate-100'
                    }`}
                  >
                    <Settings className="w-3.5 h-3.5" />
                    <span>{activeQualityBadge}</span>
                  </button>

                  {showQualityMenu && (
                    <div
                      role="menu"
                      aria-label="Video quality options"
                      className="absolute right-0 bottom-10 w-60 rounded-xl bg-[#0d1422] border border-white/15 shadow-2xl p-1.5 z-40"
                    >
                      <div className="px-2.5 py-1.5 text-[11px] font-semibold text-slate-400 border-b border-white/[0.07] mb-1">
                        Quality (up to 4K UHD)
                      </div>
                      {qualityOptions.map((opt) => {
                        const isSelected = activeQualityOption?.tier === opt.tier;
                        const isPreferred = preferredQuality === opt.tier;
                        return (
                          <button
                            key={opt.tier}
                            type="button"
                            role="menuitem"
                            onClick={() => handleSelectQuality(opt)}
                            className={`w-full px-2.5 py-2 rounded-lg text-left text-xs flex items-center justify-between gap-2 transition cursor-pointer ${
                              isSelected
                                ? 'bg-[#1d7bf5]/20 text-white font-semibold'
                                : opt.available
                                ? 'text-slate-200 hover:bg-white/[0.06]'
                                : 'text-slate-500 hover:bg-white/[0.04]'
                            }`}
                          >
                            <div className="min-w-0">
                              <span className="block truncate">{opt.label}</span>
                              {!opt.available && (
                                <span className="text-[10px] text-slate-500">
                                  {isPreferred ? 'Preferred · Not in source' : 'Not in source'}
                                </span>
                              )}
                            </div>
                            <span className="shrink-0 flex items-center gap-1">
                              {opt.tier === '2160p' && opt.available && (
                                <span className="text-[10px] text-[#6db5ff] font-bold">UHD</span>
                              )}
                              {isSelected && <Check className="w-3.5 h-3.5 text-[#3b9eff]" />}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {isVideo && (
                <button
                  type="button"
                  onClick={handleCycleOrientation}
                  aria-label={`Orientation mode: ${orientationMode}`}
                  title="Switch orientation (Auto / Landscape / Portrait)"
                  className="hidden sm:inline-flex h-8 px-2.5 rounded-lg bg-[#11192a] border border-white/15 hover:border-white/30 text-xs font-medium text-slate-200 items-center gap-1.5 transition cursor-pointer capitalize"
                >
                  {orientationMode === 'portrait' ? (
                    <Smartphone className="w-3.5 h-3.5 text-[#6db5ff]" />
                  ) : (
                    <Monitor className="w-3.5 h-3.5 text-[#6db5ff]" />
                  )}
                  <span>{orientationMode}</span>
                </button>
              )}

              <select
                value={playbackRate}
                onChange={(e) => setPlaybackRate(parseFloat(e.target.value))}
                aria-label="Playback speed"
                className="h-8 bg-[#11192a] border border-white/15 rounded-lg px-2 text-xs text-slate-200 focus:outline-none focus:border-[#1d7bf5] cursor-pointer tabular-nums"
              >
                <option value={0.5}>0.5x</option>
                <option value={0.75}>0.75x</option>
                <option value={1}>1.0x</option>
                <option value={1.25}>1.25x</option>
                <option value={1.5}>1.5x</option>
                <option value={2}>2.0x</option>
              </select>

              <button
                type="button"
                onClick={toggleFullscreen}
                className="p-2 rounded-lg hover:bg-white/[0.08] text-slate-300 hover:text-white transition cursor-pointer"
                title="Toggle Fullscreen"
                aria-label={isFullscreen ? 'Exit fullscreen' : 'Enter fullscreen'}
              >
                {isFullscreen ? <Minimize2 className="w-4 h-4" /> : <Maximize2 className="w-4 h-4" />}
              </button>
            </div>
          </div>
        </div>

        {/* Clean Unboxed Metadata Footer */}
        <div className="shrink-0 bg-[#070b14] px-3 sm:px-4 py-2.5 border-t border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="text-slate-200 font-medium">{media.artistOrCreator || media.sourceName || 'Verified Stream'}</span>
            {media.views && <span>· {media.views}</span>}
            <span>· {media.format.toUpperCase()}</span>
            {activeQualityOption && <span>· {activeQualityOption.shortLabel}</span>}
          </div>

          {safeSourceUrl && (
            <a
              href={safeSourceUrl}
              target="_blank"
              rel="noreferrer noopener"
              className="text-[#6db5ff] hover:text-white inline-flex items-center gap-1 shrink-0 transition-colors"
            >
              Source <ExternalLink className="w-3.5 h-3.5" />
            </a>
          )}
        </div>
      </div>
    </div>
  );
};
