import React, { useState, useRef, useEffect, useMemo, useCallback } from 'react';
import Hls from 'hls.js';
import shaka from 'shaka-player';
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
  Loader2,
  AlertTriangle,
  KeyRound,
  ShieldCheck,
  SkipBack,
  SkipForward,
  Tv,
  Layers,
} from 'lucide-react';
import { DrmConfig, DrmSystemType, MediaItem, PlayerEnginePreference, VpnConfig, VpnLocation } from '../types/index.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import {
  buildDrmLicenseProxyUrl,
  buildMediaProxyUrl,
  canUseDrmLicenseProxy,
  canUseMediaProxy,
  isNativeAndroidApp,
} from '../utils/apiClient.ts';
import {
  collectPlayableFallbackCandidates,
  isExternalEmbedItem,
  isHlsStreamUrl,
  isUnplayablePageItem,
} from '../utils/playbackRecovery.ts';
import {
  DeviceDrmCapabilities,
  buildShakaDrmConfiguration,
  detectDeviceDrmCapabilities,
  formatClearKeysToText,
  getDrmBadgeLabel,
  hasDrmConfiguration,
  isDashStreamUrl,
  parseClearKeyInput,
  sanitizeDrmConfig,
  shouldUseShakaEngine,
} from '../utils/drmSupport.ts';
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
import { getSeriesPlaybackContext } from '../utils/episodeOrganizer.ts';
import {
  NativePlayerSession,
  buildAndroidExternalPlayerIntentUrl,
  buildNativePlayerOptions,
  isAndroidBrowserOrDevice,
  isBrowserUnsupportedMediaError,
  launchNativeVideoPlayer,
  loadStoredPlayerEngine,
  saveStoredPlayerEngine,
  shouldUseNativeExoPlayer,
} from '../utils/nativePlayer.ts';

let shakaPolyfillsInstalled = false;

interface VideoPlayerModalProps {
  media: MediaItem | null;
  onClose: () => void;
  playlist: MediaItem[];
  onSelectFromPlaylist: (item: MediaItem) => void;
  onRefreshMedia?: (item: MediaItem) => Promise<MediaItem | null>;
  onUpdateMediaDrm?: (itemId: string, drm?: DrmConfig) => void;
  isResolving?: boolean;
  vpnConfig: VpnConfig;
  vpnLocation: VpnLocation;
}

type OrientationApi = ScreenOrientation & {
  lock?: (orientation: 'portrait' | 'landscape' | 'any') => Promise<void>;
  unlock?: () => void;
};

type PlaybackStatus = 'idle' | 'loading' | 'ready' | 'retrying' | 'error';

export const VideoPlayerModal: React.FC<VideoPlayerModalProps> = ({
  media,
  onClose,
  playlist,
  onSelectFromPlaylist,
  onRefreshMedia,
  onUpdateMediaDrm,
  isResolving = false,
  vpnConfig,
}) => {
  const videoRef = useRef<HTMLVideoElement>(null);
  const audioRef = useRef<HTMLAudioElement>(null);
  const hlsRef = useRef<Hls | null>(null);
  const shakaRef = useRef<shaka.Player | null>(null);
  const shakaDestroyPromiseRef = useRef<Promise<void>>(Promise.resolve());
  const nativeSessionRef = useRef<NativePlayerSession | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const qualityMenuRef = useRef<HTMLDivElement>(null);
  const controlsTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSeekRef = useRef<{ time: number; resumePlay: boolean } | null>(null);
  const hlsMediaRecoveryCountRef = useRef(0);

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

  // Player engine preference (Auto launches Native Android ExoPlayer in APK; Web uses HTML5/HLS/Shaka)
  const [playerEngine, setPlayerEngine] = useState<PlayerEnginePreference>(() => loadStoredPlayerEngine());
  const [nativeStatus, setNativeStatus] = useState<'idle' | 'launching' | 'active' | 'ended' | 'error'>('idle');
  const [nativeErrorMsg, setNativeErrorMsg] = useState<string | null>(null);
  const [nativeLaunchNonce, setNativeLaunchNonce] = useState(0);

  // Automatic playback recovery state (direct -> media proxy -> mirror candidates -> re-resolve)
  const [candidateIdx, setCandidateIdx] = useState(0);
  const [useProxy, setUseProxy] = useState(false);
  const [retryNonce, setRetryNonce] = useState(0);
  const [playbackStatus, setPlaybackStatus] = useState<PlaybackStatus>('idle');
  const [playbackErrorMsg, setPlaybackErrorMsg] = useState<string | null>(null);
  const [isRefreshingLink, setIsRefreshingLink] = useState(false);

  // DRM configuration & browser EME capability state
  const [localDrm, setLocalDrm] = useState<DrmConfig | undefined>(() => sanitizeDrmConfig(media?.drm));
  const localDrmKey = useMemo(() => JSON.stringify(localDrm || null), [localDrm]);
  const localDrmRef = useRef<DrmConfig | undefined>(localDrm);
  localDrmRef.current = localDrm;
  const [showDrmPanel, setShowDrmPanel] = useState(false);
  const [drmCaps, setDrmCaps] = useState<DeviceDrmCapabilities | null>(null);
  const [drmSystemInput, setDrmSystemInput] = useState<DrmSystemType>(media?.drm?.system || 'auto');
  const [drmLicenseInput, setDrmLicenseInput] = useState(media?.drm?.licenseUrl || '');
  const [drmCertInput, setDrmCertInput] = useState(media?.drm?.certificateUrl || '');
  const [drmClearKeyInput, setDrmClearKeyInput] = useState(formatClearKeysToText(media?.drm?.clearKeys));
  const [drmHeaderNameInput, setDrmHeaderNameInput] = useState('');
  const [drmHeaderValueInput, setDrmHeaderValueInput] = useState('');
  const [drmProxyToggle, setDrmProxyToggle] = useState(Boolean(media?.drm?.useLicenseProxy));
  const [drmFormError, setDrmFormError] = useState<string | null>(null);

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
          if (p.id === media.id || p.mediaType !== 'video' || p.playMode === 'external' || p.format === 'page') return false;
          const pBase = p.title.toLowerCase().replace(/\b(?:4k|uhd|2160p|2k|qhd|1440p|fhd|1080p|720p|480p|360p|hd|sd)\b/g, '').trim();
          return pBase === baseTitle;
        })
      : [];
    return buildQualityOptions(media, matchingAlternates);
  }, [media, playlist]);

  const [selectedQualityTier, setSelectedQualityTier] = useState<QualityTier>('auto');

  const isPageCard = isUnplayablePageItem(media);
  const isExternalPlayer = isExternalEmbedItem(media);

  const isNativeAndroid = isNativeAndroidApp();
  const isAndroidEnv = isNativeAndroid || isAndroidBrowserOrDevice();
  const seriesContext = useMemo(
    () => getSeriesPlaybackContext(media, playlist),
    [media, playlist]
  );

  // Re-evaluate initial quality & recovery state whenever media or resolved stream URL changes
  useEffect(() => {
    if (!media) return;
    if (media.mediaType === 'video') {
      const initial = selectInitialQualityOption(qualityOptions, preferredQuality);
      setSelectedQualityTier(initial.tier);
    }
    setCurrentTime(0);
    setDuration(media.duration || 0);
    setIsPlaying(false);
    setHasStartedPlayback(false);
    setShowQualityMenu(false);
    setOrientationMode('auto');
    setRotationDeg(0);
    setOrientationNotice(null);
    setCandidateIdx(0);
    setUseProxy(false);
    setPlaybackErrorMsg(null);
    setNativeStatus('idle');
    setNativeErrorMsg(null);
    setPlaybackStatus(isUnplayablePageItem(media) || isExternalEmbedItem(media) ? 'idle' : 'loading');
    const cleanDrm = sanitizeDrmConfig(media.drm);
    const nextDrmKey = JSON.stringify(cleanDrm || null);
    setLocalDrm((prev) => (JSON.stringify(prev || null) === nextDrmKey ? prev : cleanDrm));
    setShowDrmPanel(false);
    setDrmSystemInput(cleanDrm?.system || (cleanDrm?.clearKeys ? 'clearkey' : 'auto'));
    setDrmLicenseInput(cleanDrm?.licenseUrl || '');
    setDrmCertInput(cleanDrm?.certificateUrl || '');
    setDrmClearKeyInput(formatClearKeysToText(cleanDrm?.clearKeys));
    const firstHeader = cleanDrm?.headers ? Object.entries(cleanDrm.headers)[0] : undefined;
    setDrmHeaderNameInput(firstHeader?.[0] || '');
    setDrmHeaderValueInput(firstHeader?.[1] || '');
    setDrmProxyToggle(Boolean(cleanDrm?.useLicenseProxy));
    setDrmFormError(null);
    hlsMediaRecoveryCountRef.current = 0;
    pendingSeekRef.current = null;
  }, [media?.id, media?.streamUrl, media?.format, media?.playLinkAttached, media?.drm]); // eslint-disable-line react-hooks/exhaustive-deps

  // Probe real EME DRM capabilities once when modal mounts
  useEffect(() => {
    let active = true;
    detectDeviceDrmCapabilities()
      .then((caps) => {
        if (active) setDrmCaps(caps);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const activeQualityOption = useMemo<ResolvedQualityOption | undefined>(() => {
    if (qualityOptions.length === 0) return undefined;
    const exact = qualityOptions.find((o) => o.tier === selectedQualityTier && o.available);
    if (exact) return exact;
    return selectInitialQualityOption(qualityOptions, preferredQuality);
  }, [qualityOptions, selectedQualityTier, preferredQuality]);

  const playableCandidates = useMemo(
    () => collectPlayableFallbackCandidates(media, activeQualityOption?.streamUrl, playlist),
    [media, activeQualityOption?.streamUrl, playlist]
  );

  const activeCandidate = playableCandidates[candidateIdx];
  const rawCandidateUrl = activeCandidate?.url || '';
  const isHlsStream = Boolean(activeCandidate && isHlsStreamUrl(activeCandidate.url, activeCandidate.format));
  const isDashStream = Boolean(activeCandidate && isDashStreamUrl(activeCandidate.url, activeCandidate.format));
  const useShakaEngine = Boolean(
    activeCandidate && shouldUseShakaEngine(activeCandidate.url, activeCandidate.format, localDrm)
  );
  const drmBadgeText = getDrmBadgeLabel(localDrm);
  const hasDrmLock = hasDrmConfiguration(localDrm);

  const useNativePlayer = Boolean(
    !isPageCard &&
      !isExternalPlayer &&
      !isResolving &&
      !isRefreshingLink &&
      rawCandidateUrl &&
      !hasDrmLock &&
      shouldUseNativeExoPlayer(media, isNativeAndroid, playerEngine)
  );

  const externalIntentUrl = useMemo(
    () => buildAndroidExternalPlayerIntentUrl(rawCandidateUrl || media?.streamUrl || '', media?.title || 'Video'),
    [rawCandidateUrl, media?.streamUrl, media?.title]
  );

  const isUnsupportedFormatError = isBrowserUnsupportedMediaError(
    undefined,
    playbackErrorMsg,
    rawCandidateUrl,
    activeCandidate?.format || media?.format
  );

  const activeStreamUrl = useMemo(() => {
    if (!media || !rawCandidateUrl) return '';
    if (useProxy && canUseMediaProxy() && !useShakaEngine) {
      return buildMediaProxyUrl(rawCandidateUrl, media.sourceUrl || media.detailPageUrl);
    }
    return rawCandidateUrl;
  }, [media, rawCandidateUrl, useProxy, useShakaEngine]);

  const getActiveMediaEl = (): HTMLMediaElement | null =>
    media?.mediaType === 'audio' ? audioRef.current : videoRef.current;

  const flashOrientationNotice = useCallback((text: string) => {
    setOrientationNotice(text);
    setTimeout(() => setOrientationNotice((prev) => (prev === text ? null : prev)), 2200);
  }, []);

  const triggerPlaybackRecovery = useCallback(
    (reason: string) => {
      if (!useProxy && canUseMediaProxy() && rawCandidateUrl) {
        setUseProxy(true);
        setPlaybackStatus('retrying');
        setPlaybackErrorMsg(null);
        flashOrientationNotice('Retrying via secure media proxy...');
        return;
      }
      if (candidateIdx + 1 < playableCandidates.length) {
        setCandidateIdx((idx) => idx + 1);
        setUseProxy(false);
        hlsMediaRecoveryCountRef.current = 0;
        setPlaybackStatus('retrying');
        setPlaybackErrorMsg(null);
        flashOrientationNotice(`Switching to alternate stream (${candidateIdx + 2}/${playableCandidates.length})`);
        return;
      }
      setIsPlaying(false);
      setOrientationNotice(null);
      setPlaybackStatus('error');
      setPlaybackErrorMsg(reason);
    },
    [useProxy, rawCandidateUrl, candidateIdx, playableCandidates.length, flashOrientationNotice]
  );
  const triggerPlaybackRecoveryRef = useRef(triggerPlaybackRecovery);
  triggerPlaybackRecoveryRef.current = triggerPlaybackRecovery;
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
        const isCurrentlyLandscape = typeof window !== 'undefined' ? window.innerWidth >= window.innerHeight : true;
        if (mode === 'landscape') {
          setRotationDeg(isCurrentlyLandscape ? 0 : 90);
          flashOrientationNotice(isCurrentlyLandscape ? 'Landscape fit' : 'Rotated to Landscape');
        } else {
          setRotationDeg(0);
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

    if (currentEl && targetUrl !== rawCandidateUrl) {
      pendingSeekRef.current = {
        time: currentEl.currentTime || 0,
        resumePlay: !currentEl.paused,
      };
    }
    setCandidateIdx(0);
    setUseProxy(false);
    setPlaybackErrorMsg(null);
    setPlaybackStatus('loading');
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

  const handleSwitchPlayerEngine = useCallback(
    (nextEngine: PlayerEnginePreference) => {
      saveStoredPlayerEngine(nextEngine);
      setPlayerEngine(nextEngine);
      if (nextEngine === 'web') {
        void nativeSessionRef.current?.cleanup();
        nativeSessionRef.current = null;
        setNativeStatus('idle');
        setNativeErrorMsg(null);
        setPlaybackStatus('loading');
        setPlaybackErrorMsg(null);
        setRetryNonce((n) => n + 1);
      } else {
        if (hlsRef.current) {
          hlsRef.current.destroy();
          hlsRef.current = null;
        }
        if (shakaRef.current) {
          void shakaRef.current.destroy().catch(() => {});
          shakaRef.current = null;
        }
        setNativeErrorMsg(null);
        setNativeLaunchNonce((n) => n + 1);
      }
    },
    []
  );

  // Launch Native Android ExoPlayer automatically when inside Capacitor Android APK
  useEffect(() => {
    if (!useNativePlayer || !media || media.mediaType !== 'video' || !rawCandidateUrl) {
      if (nativeSessionRef.current) {
        void nativeSessionRef.current.cleanup();
        nativeSessionRef.current = null;
      }
      return;
    }

    const opts = buildNativePlayerOptions(media, rawCandidateUrl, vpnConfig?.stealthUserAgent);
    if (!opts) {
      setNativeStatus('error');
      setNativeErrorMsg('Invalid or unsupported video stream URL.');
      return;
    }

    let cancelled = false;
    setNativeStatus('launching');
    setNativeErrorMsg(null);

    launchNativeVideoPlayer(opts, {
      onReady: () => {
        if (!cancelled) setNativeStatus('active');
      },
      onEnded: () => {
        if (cancelled) return;
        setNativeStatus('ended');
        if (seriesContext.nextEpisode) {
          onSelectFromPlaylist(seriesContext.nextEpisode);
        }
      },
      onExit: () => {
        if (!cancelled) setNativeStatus('idle');
      },
    }).then((session) => {
      if (cancelled) {
        void session.cleanup();
        return;
      }
      nativeSessionRef.current = session;
      if (!session.ok) {
        setNativeStatus('error');
        setNativeErrorMsg(session.error || 'Native Android ExoPlayer could not play this stream.');
      } else {
        setNativeStatus('active');
      }
    });

    return () => {
      cancelled = true;
      const existing = nativeSessionRef.current;
      nativeSessionRef.current = null;
      if (existing) void existing.cleanup();
    };
  }, [useNativePlayer, media?.id, rawCandidateUrl, nativeLaunchNonce, vpnConfig?.stealthUserAgent]); // eslint-disable-line react-hooks/exhaustive-deps

  // Attach Shaka Player (DASH + Widevine/PlayReady/ClearKey/FairPlay DRM), HLS.js, or direct HTML5 stream cleanly
  useEffect(() => {
    if (hlsRef.current) {
      hlsRef.current.destroy();
      hlsRef.current = null;
    }
    if (shakaRef.current) {
      void shakaRef.current.destroy().catch(() => {});
      shakaRef.current = null;
    }

    const el = videoRef.current;
    if (useNativePlayer || !media || media.mediaType !== 'video' || isPageCard || isExternalPlayer || !el || !rawCandidateUrl) {
      return;
    }

    setPlaybackStatus((prev) => (prev === 'retrying' ? 'retrying' : 'loading'));
    setPlaybackErrorMsg(null);
    hlsMediaRecoveryCountRef.current = 0;

    if (useShakaEngine) {
      if (!shakaPolyfillsInstalled) {
        shaka.polyfill.installAll();
        shakaPolyfillsInstalled = true;
      }

      if (!shaka.Player.isBrowserSupported()) {
        triggerPlaybackRecoveryRef.current('DASH / DRM playback (EME/MSE) is not supported in this browser.');
        return;
      }

      let cancelled = false;
      let handledError = false;
      const shakaPlayer = new shaka.Player();
      shakaRef.current = shakaPlayer;

      const activeDrm = localDrmRef.current;
      const refUrl = media.sourceUrl || media.detailPageUrl || rawCandidateUrl;
      const shouldProxyMedia = useProxy && canUseMediaProxy();
      const shouldProxyLicense = Boolean(activeDrm?.useLicenseProxy || useProxy) && canUseDrmLicenseProxy();

      const drmCfg = buildShakaDrmConfiguration(activeDrm, (licUrl) =>
        shouldProxyLicense ? buildDrmLicenseProxyUrl(licUrl, refUrl) : licUrl
      );

      const shakaRetryParams = {
        maxAttempts: 2,
        baseDelay: 400,
        backoffFactor: 1.5,
        timeout: 8000,
      };

      shakaPlayer.configure({
        drm: {
          ...drmCfg,
          retryParameters: shakaRetryParams,
        },
        manifest: {
          retryParameters: shakaRetryParams,
        },
        streaming: {
          bufferingGoal: 24,
          rebufferingGoal: 4,
          retryParameters: shakaRetryParams,
        },
      });

      const netEngine = shakaPlayer.getNetworkingEngine();
      if (netEngine) {
        netEngine.registerRequestFilter((type, request) => {
          if (
            type === shaka.net.NetworkingEngine.RequestType.MANIFEST ||
            type === shaka.net.NetworkingEngine.RequestType.SEGMENT
          ) {
            if (shouldProxyMedia) {
              request.uris = request.uris.map((u) =>
                u.startsWith('/api/') || u.includes('/api/media-proxy') ? u : buildMediaProxyUrl(u, refUrl)
              );
            }
            return;
          }

          if (type === shaka.net.NetworkingEngine.RequestType.LICENSE) {
            if (activeDrm?.headers) {
              request.headers = {
                ...request.headers,
                ...activeDrm.headers,
              };
            }
            if (shouldProxyLicense) {
              request.uris = request.uris.map((u) =>
                u.startsWith('/api/') || u.includes('/api/drm-license-proxy')
                  ? u
                  : buildDrmLicenseProxyUrl(u, refUrl)
              );
            }
          }
        });
      }

      const formatShakaError = (detail: { code?: number; message?: string } | undefined): string => {
        const code = Number(detail?.code || 0);
        if (code === 6001) return 'DRM key system (Widevine / PlayReady / ClearKey) is unavailable on this browser or device.';
        if (code === 6007 || code === 6008) return 'DRM license request failed or was rejected by the license server.';
        if (code === 6012) return 'DRM license has expired for this stream.';
        if (code === 6014) return 'This encrypted stream requires a DRM license URL or ClearKey key.';
        if (code >= 6000 && code < 7000) return 'DRM decryption failed. Check the DRM system, license URL, or ClearKey key.';
        if (code >= 1000 && code < 2000) return 'DASH/DRM manifest or segments could not be loaded (network or CORS blocked).';
        return detail?.message || 'Unable to play DASH / DRM stream.';
      };

      const failOnce = (detail: { code?: number; message?: string } | undefined) => {
        if (cancelled || handledError) return;
        handledError = true;
        triggerPlaybackRecoveryRef.current(formatShakaError(detail));
      };

      const onShakaError = (evt: Event) => {
        if (cancelled) return;
        const customEvt = evt as Event & { detail?: { code?: number; message?: string; severity?: number } };
        if (customEvt?.detail?.severity === 1) return; // Recoverable warning
        failOnce(customEvt?.detail);
      };

      shakaPlayer.addEventListener('error', onShakaError);

      (async () => {
        try {
          await shakaDestroyPromiseRef.current;
          if (cancelled || !el.isConnected) return;
          await shakaPlayer.attach(el);
          if (cancelled) return;
          await shakaPlayer.load(rawCandidateUrl);
          if (cancelled) return;

          setPlaybackStatus('ready');
          if (pendingSeekRef.current) {
            const { time, resumePlay } = pendingSeekRef.current;
            pendingSeekRef.current = null;
            try {
              el.currentTime = time;
            } catch {}
            if (resumePlay) {
              el.play().then(() => {
                setIsPlaying(true);
                setHasStartedPlayback(true);
              }).catch(() => setIsPlaying(false));
            }
            return;
          }
          el.play()
            .then(() => {
              setIsPlaying(true);
              setHasStartedPlayback(true);
            })
            .catch(() => setIsPlaying(false));
        } catch (err: unknown) {
          failOnce((err as { code?: number; message?: string }) || {});
        }
      })();

      return () => {
        cancelled = true;
        shakaPlayer.removeEventListener('error', onShakaError);
        const destroyPromise = shakaPlayer.destroy().catch(() => {});
        shakaDestroyPromiseRef.current = destroyPromise;
        if (shakaRef.current === shakaPlayer) shakaRef.current = null;
      };
    }

    if (isHlsStream) {
      if (Hls.isSupported()) {
        const hls = new Hls({
          enableWorker: true,
          lowLatencyMode: false,
          emeEnabled: true,
          maxBufferLength: 30,
          manifestLoadingTimeOut: 12000,
          fragLoadingTimeOut: 15000,
        });
        hlsRef.current = hls;

        hls.on(Hls.Events.MANIFEST_PARSED, () => {
          setPlaybackStatus('ready');
          if (pendingSeekRef.current) {
            const { time, resumePlay } = pendingSeekRef.current;
            pendingSeekRef.current = null;
            try {
              el.currentTime = time;
            } catch {}
            if (resumePlay) {
              el.play().then(() => {
                setIsPlaying(true);
                setHasStartedPlayback(true);
              }).catch(() => setIsPlaying(false));
            }
            return;
          }
          el.play()
            .then(() => {
              setIsPlaying(true);
              setHasStartedPlayback(true);
            })
            .catch(() => setIsPlaying(false));
        });

        hls.on(Hls.Events.ERROR, (_event, data) => {
          if (!data?.fatal) return;
          if (data.type === Hls.ErrorTypes.MEDIA_ERROR && hlsMediaRecoveryCountRef.current < 1) {
            hlsMediaRecoveryCountRef.current += 1;
            hls.recoverMediaError();
            return;
          }
          hls.destroy();
          if (hlsRef.current === hls) hlsRef.current = null;
          triggerPlaybackRecoveryRef.current(
            data.type === Hls.ErrorTypes.NETWORK_ERROR
              ? 'HLS manifest or video segments could not be reached.'
              : 'HLS stream failed to decode in this browser.'
          );
        });

        hls.loadSource(activeStreamUrl);
        hls.attachMedia(el);

        return () => {
          hls.destroy();
          if (hlsRef.current === hls) hlsRef.current = null;
        };
      }

      if (el.canPlayType('application/vnd.apple.mpegurl')) {
        el.src = activeStreamUrl;
        el.load();
        el.play()
          .then(() => {
            setIsPlaying(true);
            setHasStartedPlayback(true);
          })
          .catch(() => setIsPlaying(false));
        return;
      }

      triggerPlaybackRecoveryRef.current('HLS playback is not supported in this browser.');
      return;
    }

    // Direct progressive video (MP4 / WebM / M4V / MOV / OGV)
    if (!pendingSeekRef.current) {
      el.play()
        .then(() => {
          setIsPlaying(true);
          setHasStartedPlayback(true);
        })
        .catch(() => setIsPlaying(false));
    }
  }, [useNativePlayer, activeStreamUrl, rawCandidateUrl, isHlsStream, useShakaEngine, localDrmKey, useProxy, isPageCard, isExternalPlayer, media?.id, retryNonce]); // eslint-disable-line react-hooks/exhaustive-deps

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
  const safeSourceUrl = getSafeMediaUrl(media.detailPageUrl || media.sourceUrl);
  const safeExternalPlayerUrl = getSafeMediaUrl(media.streamUrl);
  const isVideo = media.mediaType === 'video';
  const isRotatedSideways = rotationDeg === 90 || rotationDeg === 270;
  const activeQualityBadge = activeQualityOption?.shortLabel || media.qualityLabel || media.resolution || 'Auto';

  const handleManualRetry = () => {
    setCandidateIdx(0);
    setUseProxy(false);
    setPlaybackErrorMsg(null);
    setPlaybackStatus('loading');
    setRetryNonce((n) => n + 1);
  };

  const handleManualRefreshLink = async () => {
    if (!onRefreshMedia || isRefreshingLink) return;
    setIsRefreshingLink(true);
    setPlaybackErrorMsg(null);
    try {
      const updated = await onRefreshMedia(media);
      if (!updated || isUnplayablePageItem(updated)) {
        setPlaybackStatus('error');
        setPlaybackErrorMsg('Could not find a direct video stream on that webpage.');
      } else {
        setCandidateIdx(0);
        setUseProxy(false);
        setRetryNonce((n) => n + 1);
      }
    } finally {
      setIsRefreshingLink(false);
    }
  };

  const togglePlay = () => {
    const el = getActiveMediaEl();
    if (!el || isPageCard || isExternalPlayer) return;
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

  const handleVideoElementError = () => {
    if ((useShakaEngine && shakaRef.current) || (isHlsStream && hlsRef.current)) return; // Handled by Shaka / HLS engine
    const el = videoRef.current;
    const errCode = el?.error?.code;
    const msg =
      errCode === 4
        ? 'Video format or stream source is not supported by this browser.'
        : errCode === 2
        ? 'Network error while loading the video stream.'
        : 'Video could not be loaded from the remote server.';
    triggerPlaybackRecovery(msg);
  };

  const handleAudioElementError = () => {
    triggerPlaybackRecovery('Audio stream could not be loaded from the remote server.');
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
    const target = rawCandidateUrl || safeExternalPlayerUrl;
    if (!target) return;
    navigator.clipboard
      ?.writeText(target)
      .then(() => {
        setCopiedLink(true);
        setTimeout(() => setCopiedLink(false), 2000);
      })
      .catch(() => setCopiedLink(false));
  };

  const handleApplyDrmSettings = (e: React.FormEvent) => {
    e.preventDefault();
    setDrmFormError(null);

    let parsedClearKeys: Record<string, string> | undefined;
    if (drmSystemInput === 'clearkey' && drmClearKeyInput.trim()) {
      parsedClearKeys = parseClearKeyInput(drmClearKeyInput);
      if (!parsedClearKeys) {
        setDrmFormError('Enter ClearKey as kid:key (32-char hex or base64url) or JSON {"kid":"key"}.');
        return;
      }
    }

    if (drmSystemInput !== 'clearkey' && drmLicenseInput.trim() && !getSafeMediaUrl(drmLicenseInput.trim())) {
      setDrmFormError('Enter a valid https:// or http:// DRM license server URL.');
      return;
    }

    if (drmCertInput.trim() && !getSafeMediaUrl(drmCertInput.trim())) {
      setDrmFormError('Enter a valid https:// or http:// server certificate URL.');
      return;
    }

    const headerMap =
      drmHeaderNameInput.trim() && drmHeaderValueInput.trim()
        ? { [drmHeaderNameInput.trim()]: drmHeaderValueInput.trim() }
        : undefined;

    const nextDrm = sanitizeDrmConfig({
      system: drmSystemInput,
      licenseUrl: drmSystemInput !== 'clearkey' ? drmLicenseInput.trim() || undefined : undefined,
      certificateUrl: drmCertInput.trim() || undefined,
      clearKeys: parsedClearKeys,
      headers: headerMap,
      useLicenseProxy: drmProxyToggle,
      detectedSystems: localDrm?.detectedSystems,
    });

    setLocalDrm(nextDrm);
    if (media && onUpdateMediaDrm) {
      onUpdateMediaDrm(media.id, nextDrm);
    }
    setShowDrmPanel(false);
    setCandidateIdx(0);
    setUseProxy(false);
    setPlaybackErrorMsg(null);
    setPlaybackStatus('loading');
    setRetryNonce((n) => n + 1);
    flashOrientationNotice(nextDrm ? 'DRM settings applied' : 'DRM cleared');
  };

  const handleClearDrmSettings = () => {
    setDrmSystemInput('auto');
    setDrmLicenseInput('');
    setDrmCertInput('');
    setDrmClearKeyInput('');
    setDrmHeaderNameInput('');
    setDrmHeaderValueInput('');
    setDrmProxyToggle(false);
    setDrmFormError(null);
    setLocalDrm(undefined);
    if (media && onUpdateMediaDrm) {
      onUpdateMediaDrm(media.id, undefined);
    }
    setShowDrmPanel(false);
    setPlaybackErrorMsg(null);
    setRetryNonce((n) => n + 1);
    flashOrientationNotice('DRM settings cleared');
  };

  const handleClose = () => {
    if (nativeSessionRef.current) {
      void nativeSessionRef.current.cleanup();
      nativeSessionRef.current = null;
    }
    if (hlsRef.current) {
      hlsRef.current.destroy();
      hlsRef.current = null;
    }
    if (shakaRef.current) {
      void shakaRef.current.destroy().catch(() => {});
      shakaRef.current = null;
    }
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
          showDrmPanel || showQueue ? 'min-h-[78dvh] sm:min-h-0 ' : ''
        }${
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
          <div className="flex items-center gap-2 min-w-0">
            <h3 className="font-display text-white font-bold text-sm sm:text-base truncate">
              {media.title}
            </h3>
            {media.episodeLabel && (
              <span className="text-xs font-semibold text-[#6db5ff] shrink-0 tabular-nums">
                {media.episodeLabel}
              </span>
            )}
            <span className="hidden md:inline text-xs text-slate-400 shrink-0">
              {media.siteCategory || media.category}
            </span>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            {isVideo && !isPageCard && !isExternalPlayer && isNativeAndroid && !hasDrmLock && (
              <button
                type="button"
                onClick={() => handleSwitchPlayerEngine(useNativePlayer ? 'web' : 'native')}
                className={`h-8 px-2.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition cursor-pointer ${
                  useNativePlayer
                    ? 'bg-[#1d7bf5] text-white'
                    : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-200'
                }`}
                title={useNativePlayer ? 'Switch to in-app Web Player' : 'Play with Native Android ExoPlayer'}
                aria-label={useNativePlayer ? 'Switch to Web Player' : 'Switch to Native Player'}
              >
                <Tv className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{useNativePlayer ? 'Native' : 'Web'}</span>
              </button>
            )}
            {isVideo && !isPageCard && !isExternalPlayer && (
              <button
                type="button"
                onClick={() => {
                  setShowQueue(false);
                  setShowDrmPanel((prev) => !prev);
                }}
                className={`h-8 px-2.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition cursor-pointer ${
                  showDrmPanel || hasDrmConfiguration(localDrm) || isDashStream
                    ? 'bg-[#1d7bf5] text-white'
                    : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-200'
                }`}
                title="Configure Widevine / PlayReady / ClearKey DRM"
                aria-label="DRM settings"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">{drmBadgeText || 'DRM'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleCopyLink}
              disabled={!rawCandidateUrl && !safeExternalPlayerUrl}
              className="h-8 px-2.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 transition cursor-pointer disabled:opacity-40"
              title="Copy stream URL"
              aria-label="Copy stream link"
            >
              {copiedLink ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Share2 className="w-3.5 h-3.5" />}
              <span className="hidden sm:inline">{copiedLink ? 'Copied' : 'Share'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setShowDrmPanel(false);
                setShowQueue((prev) => !prev);
              }}
              className={`h-8 px-2.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 transition cursor-pointer ${
                showQueue ? 'bg-[#1d7bf5] text-white' : 'bg-white/[0.06] hover:bg-white/[0.12] text-slate-200'
              }`}
              title={seriesContext.isSeries ? 'Toggle Episodes' : 'Toggle Up Next Queue'}
              aria-label="Toggle playback queue"
            >
              {seriesContext.isSeries ? <Layers className="w-3.5 h-3.5" /> : <ListMusic className="w-3.5 h-3.5" />}
              <span className="hidden sm:inline">
                {seriesContext.isSeries ? `Episodes (${seriesContext.episodes.length})` : 'Up Next'}
              </span>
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
          {isResolving || isRefreshingLink ? (
            <div className="flex flex-col items-center justify-center gap-3 p-8 text-center">
              <Loader2 className="w-9 h-9 text-[#3b9eff] animate-spin" />
              <div className="space-y-1">
                <p className="text-sm font-semibold text-white">Finding playable video stream...</p>
                <p className="text-xs text-slate-400">Checking MP4, HLS (.m3u8), MKV, and mirror links safely</p>
              </div>
            </div>
          ) : useNativePlayer ? (
            <div className="relative w-full h-full flex flex-col items-center justify-center p-6 text-center space-y-4 bg-[#0b1220]">
              {safePosterUrl && (
                <img
                  src={safePosterUrl}
                  alt={media.title}
                  referrerPolicy="no-referrer"
                  className="w-52 h-32 object-cover rounded-xl border border-white/10 shadow-lg opacity-85"
                />
              )}
              <div className="space-y-1 max-w-md">
                <p className="text-sm font-semibold text-white flex items-center justify-center gap-2">
                  <Tv className="w-4 h-4 text-[#6db5ff]" />
                  <span>
                    {nativeStatus === 'launching'
                      ? 'Opening Native Android ExoPlayer...'
                      : nativeStatus === 'active'
                      ? 'Playing in Native Android ExoPlayer'
                      : nativeStatus === 'ended'
                      ? 'Episode playback finished'
                      : nativeStatus === 'error'
                      ? 'Native ExoPlayer could not open stream'
                      : 'Native Android ExoPlayer Ready'}
                  </span>
                </p>
                <p className="text-xs text-slate-400">
                  {nativeErrorMsg ||
                    'Hardware-accelerated Android video engine supports MP4, MKV, TS, AVI, FLV, and HLS with PiP.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => setNativeLaunchNonce((n) => n + 1)}
                  className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 fill-white" />
                  <span>{nativeStatus === 'active' ? 'Relaunch Native Player' : 'Play in Native Player'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleSwitchPlayerEngine('web')}
                  className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-slate-100 text-xs font-semibold transition cursor-pointer"
                >
                  Switch to Web Player
                </button>
                {externalIntentUrl && (
                  <a
                    href={externalIntentUrl}
                    className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-slate-100 text-xs font-semibold inline-flex items-center gap-1.5 transition"
                  >
                    <span>External App</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
              {(seriesContext.prevEpisode || seriesContext.nextEpisode) && (
                <div className="flex items-center gap-2 pt-1">
                  {seriesContext.prevEpisode && (
                    <button
                      type="button"
                      onClick={() => onSelectFromPlaylist(seriesContext.prevEpisode!)}
                      className="h-8 px-3 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <SkipBack className="w-3.5 h-3.5" />
                      <span>{seriesContext.prevEpisode.episodeLabel || 'Prev Episode'}</span>
                    </button>
                  )}
                  {seriesContext.nextEpisode && (
                    <button
                      type="button"
                      onClick={() => onSelectFromPlaylist(seriesContext.nextEpisode!)}
                      className="h-8 px-3 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <span>{seriesContext.nextEpisode.episodeLabel || 'Next Episode'}</span>
                      <SkipForward className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              )}
            </div>
          ) : isExternalPlayer ? (
            <div className="relative w-full h-full flex flex-col items-center justify-center p-6 text-center space-y-4 bg-[#0b1220]">
              {safePosterUrl && (
                <img
                  src={safePosterUrl}
                  alt={media.title}
                  referrerPolicy="no-referrer"
                  className="w-48 h-28 object-cover rounded-xl border border-white/10 shadow-lg opacity-85"
                />
              )}
              <div className="space-y-1 max-w-md">
                <p className="text-sm font-semibold text-white">External Online Player</p>
                <p className="text-xs text-slate-400">
                  This video uses an embedded player hosted externally ({media.artistOrCreator || 'external player'}).
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2.5">
                {safeExternalPlayerUrl && (
                  <a
                    href={safeExternalPlayerUrl}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition"
                  >
                    Open Player <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
                {onRefreshMedia && safeSourceUrl && (
                  <button
                    type="button"
                    onClick={handleManualRefreshLink}
                    className="h-9 px-4 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-slate-100 text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    Find Direct Stream
                  </button>
                )}
              </div>
            </div>
          ) : isPageCard ? (
            <div className="relative w-full h-full flex flex-col items-center justify-center p-6 text-center space-y-4 bg-[#0b1220]">
              {safePosterUrl && (
                <img
                  src={safePosterUrl}
                  alt={media.title}
                  referrerPolicy="no-referrer"
                  className="w-48 h-28 object-cover rounded-xl border border-white/10 shadow-lg opacity-75"
                />
              )}
              <div className="space-y-1 max-w-md">
                <p className="text-sm font-semibold text-white">Direct stream link not found yet</p>
                <p className="text-xs text-slate-400">
                  {playbackErrorMsg || 'This website protects or loads its video URL dynamically via JavaScript.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2.5">
                {onRefreshMedia && (
                  <button
                    type="button"
                    onClick={handleManualRefreshLink}
                    className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    Retry Find Link
                  </button>
                )}
                {safeSourceUrl && (
                  <a
                    href={safeSourceUrl}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="h-9 px-4 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-slate-100 text-xs font-semibold inline-flex items-center gap-1.5 transition"
                  >
                    Open Page <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
            </div>
          ) : !isVideo ? (
            <div className="w-full h-full flex flex-col items-center justify-center p-6 bg-gradient-to-b from-[#0f1829] to-[#070b14] text-center space-y-5">
              {safeThumbUrl ? (
                <div className={`w-32 h-32 sm:w-44 sm:h-44 rounded-2xl overflow-hidden shadow-2xl border border-white/10 ${isPlaying ? 'animate-pulse' : ''}`}>
                  <img src={safeThumbUrl} alt={media.title} referrerPolicy="no-referrer" className="w-full h-full object-cover" />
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
                  key={`${activeStreamUrl}-${retryNonce}`}
                  src={activeStreamUrl}
                  playsInline
                  onCanPlay={() => setPlaybackStatus('ready')}
                  onPlay={() => setIsPlaying(true)}
                  onPause={() => setIsPlaying(false)}
                  onTimeUpdate={handleTimeUpdate}
                  onEnded={() => setIsPlaying(false)}
                  onError={handleAudioElementError}
                />
              ) : (
                <p className="text-xs text-amber-300">Stream URL unavailable or blocked.</p>
              )}
              {playbackStatus === 'error' && playbackErrorMsg && (
                <p className="text-xs text-amber-300">{playbackErrorMsg}</p>
              )}
            </div>
          ) : activeStreamUrl ? (
            <>
              <video
                ref={videoRef}
                key={`${media.id}-${useShakaEngine ? 'shaka' : isHlsStream ? 'hls' : activeStreamUrl}-${retryNonce}`}
                src={isHlsStream || useShakaEngine ? undefined : activeStreamUrl}
                poster={safePosterUrl || undefined}
                playsInline
                preload="metadata"
                onClick={togglePlay}
                onLoadStart={() => setPlaybackStatus((prev) => (prev === 'retrying' ? 'retrying' : 'loading'))}
                onWaiting={() => setPlaybackStatus('loading')}
                onCanPlay={() => {
                  setPlaybackStatus('ready');
                  setPlaybackErrorMsg(null);
                }}
                onLoadedMetadata={handleLoadedMetadata}
                onPlay={() => {
                  setIsPlaying(true);
                  setHasStartedPlayback(true);
                  setPlaybackStatus('ready');
                  setPlaybackErrorMsg(null);
                }}
                onPause={() => setIsPlaying(false)}
                onTimeUpdate={handleTimeUpdate}
                onEnded={() => setIsPlaying(false)}
                onError={handleVideoElementError}
                style={{
                  transform:
                    rotationDeg !== 0
                      ? `rotate(${rotationDeg}deg) ${isRotatedSideways ? 'scale(0.62)' : ''}`
                      : undefined,
                }}
                className="w-full h-full max-h-[64vh] object-contain cursor-pointer transition-transform duration-300"
              />

              {/* Loading / Proxy-Recovery Indicator */}
              {(playbackStatus === 'loading' || playbackStatus === 'retrying') && (
                <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-black/45">
                  <div className="px-4 py-2.5 rounded-xl bg-[#090f1d]/90 border border-white/10 flex items-center gap-2.5 text-xs font-medium text-white">
                    <Loader2 className="w-4 h-4 text-[#3b9eff] animate-spin" />
                    <span>
                      {playbackStatus === 'retrying'
                        ? 'Reconnecting via proxy / mirror...'
                        : 'Loading video stream...'}
                    </span>
                  </div>
                </div>
              )}

              {/* Honest Error Recovery Overlay (never a silent dead black box) */}
              {playbackStatus === 'error' && (
                <div
                  className={`absolute inset-0 z-20 flex flex-col items-center justify-center p-6 text-center bg-[#070b14]/92 space-y-4 ${
                    showDrmPanel ? 'sm:pr-96' : showQueue ? 'sm:pr-80' : ''
                  }`}
                >
                  <div className="w-11 h-11 rounded-full bg-amber-500/15 border border-amber-400/30 flex items-center justify-center">
                    <AlertTriangle className="w-5 h-5 text-amber-300" />
                  </div>
                  <div className="space-y-1 max-w-md">
                    <p className="text-sm font-semibold text-white">
                      {isUnsupportedFormatError
                        ? 'Format not supported by Web browser'
                        : 'Unable to play this video stream'}
                    </p>
                    <p className="text-xs text-slate-400">
                      {isUnsupportedFormatError
                        ? 'This video uses a container or codec (such as MKV, AVI, TS, or HEVC) that web browsers cannot decode natively. Use Native ExoPlayer or an external Android video player.'
                        : playbackErrorMsg || 'The remote host blocked playback or returned an unsupported stream.'}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    {isNativeAndroid && !hasDrmLock && (
                      <button
                        type="button"
                        onClick={() => handleSwitchPlayerEngine('native')}
                        className="h-9 px-3.5 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                      >
                        <Tv className="w-3.5 h-3.5" />
                        Play in Native ExoPlayer
                      </button>
                    )}
                    {externalIntentUrl && (isAndroidEnv || isUnsupportedFormatError) && (
                      <a
                        href={externalIntentUrl}
                        className={`h-9 px-3.5 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 transition ${
                          !isNativeAndroid
                            ? 'bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white'
                            : 'bg-white/[0.08] hover:bg-white/[0.15] text-white'
                        }`}
                      >
                        <span>Open in External App (VLC / MX)</span>
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                    <button
                      type="button"
                      onClick={handleManualRetry}
                      className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Retry
                    </button>
                    {!useProxy && canUseMediaProxy() && (
                      <button
                        type="button"
                        onClick={() => {
                          setUseProxy(true);
                          setPlaybackStatus('retrying');
                          setPlaybackErrorMsg(null);
                        }}
                        className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-white text-xs font-semibold transition cursor-pointer"
                      >
                        Force Proxy
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => {
                        setShowQueue(false);
                        setShowDrmPanel(true);
                      }}
                      className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                    >
                      <KeyRound className="w-3.5 h-3.5 text-[#6db5ff]" />
                      Configure DRM
                    </button>
                    {onRefreshMedia && safeSourceUrl && (
                      <button
                        type="button"
                        onClick={handleManualRefreshLink}
                        className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-white text-xs font-semibold transition cursor-pointer"
                      >
                        Re-fetch Link
                      </button>
                    )}
                    {safeSourceUrl && (
                      <a
                        href={safeSourceUrl}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 transition"
                      >
                        Open Source <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                  </div>
                </div>
              )}

              {/* Subtle floating orientation quick-toggle once video starts playing */}
              {(isPlaying || hasStartedPlayback) && playbackStatus !== 'error' && (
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

              {/* Quiet transient feedback toast (Quality / Orientation / Proxy recovery) */}
              {orientationNotice && playbackStatus !== 'error' && (
                <div className="pointer-events-none absolute top-3 left-3 z-20 px-3 py-1.5 rounded-lg bg-black/75 backdrop-blur-md border border-white/10 text-xs font-medium text-white">
                  {orientationNotice}
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-amber-300 p-6">Stream URL unavailable or blocked.</p>
          )}
        </div>

        {/* Control Bar (only when using in-app Web player) */}
        {!isPageCard && !isExternalPlayer && !useNativePlayer && (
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
              {seriesContext.prevEpisode && (
                <button
                  type="button"
                  onClick={() => onSelectFromPlaylist(seriesContext.prevEpisode!)}
                  className="p-2 rounded-lg hover:bg-white/[0.08] text-slate-300 hover:text-white transition cursor-pointer"
                  title={seriesContext.prevEpisode.episodeLabel || 'Previous Episode'}
                  aria-label="Previous episode"
                >
                  <SkipBack className="w-4 h-4" />
                </button>
              )}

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

              {seriesContext.nextEpisode && (
                <button
                  type="button"
                  onClick={() => onSelectFromPlaylist(seriesContext.nextEpisode!)}
                  className="p-2 rounded-lg hover:bg-white/[0.08] text-slate-300 hover:text-white transition cursor-pointer"
                  title={seriesContext.nextEpisode.episodeLabel || 'Next Episode'}
                  aria-label="Next episode"
                >
                  <SkipForward className="w-4 h-4" />
                </button>
              )}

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
        )}

        {/* Arranged Series Episodes Quick-Switch Strip */}
        {seriesContext.isSeries && seriesContext.episodes.length >= 2 && (
          <div className="shrink-0 bg-[#080d19] px-3 sm:px-4 py-2 border-t border-white/[0.07] space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="font-semibold text-slate-300 truncate">
                {seriesContext.seriesTitle} · Episodes
              </span>
              <span className="text-slate-400 tabular-nums shrink-0">
                {seriesContext.currentIndex >= 0 ? seriesContext.currentIndex + 1 : 1} / {seriesContext.episodes.length}
              </span>
            </div>
            <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-0.5">
              {seriesContext.episodes.map((ep) => {
                const isCurrent = ep.id === media.id || ep.streamUrl === media.streamUrl;
                return (
                  <button
                    key={ep.id}
                    type="button"
                    onClick={() => onSelectFromPlaylist(ep)}
                    className={`h-7 px-2.5 rounded-md text-[11px] font-semibold whitespace-nowrap shrink-0 tabular-nums transition-colors cursor-pointer ${
                      isCurrent
                        ? 'bg-[#1d7bf5] text-white'
                        : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
                    }`}
                  >
                    {ep.episodeLabel || (ep.episodeNumber !== undefined ? `Ep ${ep.episodeNumber}` : ep.title)}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Clean Unboxed Metadata Footer */}
        <div className="shrink-0 bg-[#070b14] px-3 sm:px-4 py-2.5 border-t border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="text-slate-200 font-medium">{media.artistOrCreator || media.sourceName || 'Verified Stream'}</span>
            {media.views && <span>· {media.views}</span>}
            <span>· {(activeCandidate?.format || media.format).toUpperCase()}</span>
            {useNativePlayer && <span>· Native ExoPlayer</span>}
            {!useNativePlayer && useShakaEngine && <span>· Shaka EME</span>}
            {drmBadgeText && <span>· {drmBadgeText}</span>}
            {useProxy && <span>· Proxied</span>}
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

        {/* DRM License & Key Configuration Drawer (full modal height, clean sticky footer) */}
        {showDrmPanel && (
          <div className="absolute right-0 top-[53px] sm:top-[57px] bottom-0 w-full sm:w-96 bg-[#090f1d] border-l border-white/10 z-40 flex flex-col shadow-2xl">
            <div className="shrink-0 px-4 py-3 border-b border-white/[0.08] flex items-center justify-between">
              <h4 className="font-display font-bold text-sm text-white flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-[#6db5ff]" />
                <span>DRM &amp; License Settings</span>
              </h4>
              <button
                type="button"
                onClick={() => setShowDrmPanel(false)}
                aria-label="Close DRM drawer"
                className="w-7 h-7 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-300 hover:text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleApplyDrmSettings} className="flex-1 min-h-0 flex flex-col text-xs">
              <div className="flex-1 overflow-y-auto p-4 space-y-3.5">
                {/* Real EME Hardware/Browser Capability Status */}
                <div className="p-2.5 rounded-xl bg-[#11192a] border border-white/[0.08] space-y-1.5">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Device DRM Engines (EME)</span>
                  </div>
                  <div className="flex flex-wrap gap-2 text-[11px] tabular-nums">
                    <span className={drmCaps?.widevine ? 'text-emerald-300' : 'text-slate-500'}>
                      Widevine {drmCaps?.widevine ? (drmCaps.widevineHardware ? 'L1' : 'L3') : 'Off'}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className={drmCaps?.playready ? 'text-emerald-300' : 'text-slate-500'}>
                      PlayReady {drmCaps?.playready ? 'On' : 'Off'}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className={drmCaps?.clearkey ? 'text-emerald-300' : 'text-slate-500'}>
                      ClearKey {drmCaps?.clearkey ? 'On' : 'Off'}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className={drmCaps?.fairplay ? 'text-emerald-300' : 'text-slate-500'}>
                      FairPlay {drmCaps?.fairplay ? 'On' : 'Off'}
                    </span>
                  </div>
                </div>

                <div className="space-y-1">
                  <label htmlFor="drm-system-select" className="block text-[11px] font-semibold text-slate-300">
                    DRM Key System
                  </label>
                  <select
                    id="drm-system-select"
                    value={drmSystemInput}
                    onChange={(e) => setDrmSystemInput(e.target.value as DrmSystemType)}
                    className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white focus:outline-none focus:border-[#1d7bf5]"
                  >
                    <option value="auto">Auto (Widevine / PlayReady)</option>
                    <option value="widevine">Widevine (com.widevine.alpha)</option>
                    <option value="playready">PlayReady (com.microsoft.playready)</option>
                    <option value="clearkey">ClearKey (org.w3.clearkey)</option>
                    <option value="fairplay">FairPlay (com.apple.fps.1_0)</option>
                  </select>
                </div>

                {drmSystemInput === 'clearkey' ? (
                  <div className="space-y-1">
                    <label htmlFor="drm-clearkey-input" className="block text-[11px] font-semibold text-slate-300">
                      ClearKey Keys (keyId:key)
                    </label>
                    <textarea
                      id="drm-clearkey-input"
                      rows={3}
                      value={drmClearKeyInput}
                      onChange={(e) => setDrmClearKeyInput(e.target.value)}
                      placeholder={'eb676abbcb345e96bbcf616630f1a3da:100b6c20940f779a4589152b57d2dacb\n(or JSON {"kid":"key"})'}
                      className="w-full rounded-lg bg-[#070b14] border border-white/15 p-2.5 text-xs text-white placeholder:text-slate-500 font-mono focus:outline-none focus:border-[#1d7bf5]"
                    />
                  </div>
                ) : (
                  <>
                    <div className="space-y-1">
                      <label htmlFor="drm-license-url" className="block text-[11px] font-semibold text-slate-300">
                        License Server URL
                      </label>
                      <input
                        id="drm-license-url"
                        type="url"
                        value={drmLicenseInput}
                        onChange={(e) => setDrmLicenseInput(e.target.value)}
                        placeholder="https://license.example.com/widevine"
                        className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#1d7bf5]"
                      />
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="drm-cert-url" className="block text-[11px] font-semibold text-slate-300">
                        Server Certificate URL (optional)
                      </label>
                      <input
                        id="drm-cert-url"
                        type="url"
                        value={drmCertInput}
                        onChange={(e) => setDrmCertInput(e.target.value)}
                        placeholder="https://license.example.com/cert.bin"
                        className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#1d7bf5]"
                      />
                    </div>

                    <div className="grid grid-cols-2 gap-2">
                      <div className="space-y-1">
                        <label htmlFor="drm-hdr-name" className="block text-[11px] font-semibold text-slate-300">
                          Header Name (opt)
                        </label>
                        <input
                          id="drm-hdr-name"
                          type="text"
                          value={drmHeaderNameInput}
                          onChange={(e) => setDrmHeaderNameInput(e.target.value)}
                          placeholder="Authorization"
                          className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#1d7bf5]"
                        />
                      </div>
                      <div className="space-y-1">
                        <label htmlFor="drm-hdr-val" className="block text-[11px] font-semibold text-slate-300">
                          Header Value (opt)
                        </label>
                        <input
                          id="drm-hdr-val"
                          type="password"
                          value={drmHeaderValueInput}
                          onChange={(e) => setDrmHeaderValueInput(e.target.value)}
                          placeholder="Bearer ..."
                          className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#1d7bf5]"
                        />
                      </div>
                    </div>

                    <label className="flex items-center gap-2 pt-1 text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={drmProxyToggle}
                        onChange={(e) => setDrmProxyToggle(e.target.checked)}
                        className="rounded border-white/20 bg-[#070b14] accent-[#1d7bf5]"
                      />
                      <span>Route license challenge via secure server proxy</span>
                    </label>
                  </>
                )}

                {drmFormError && (
                  <p className="text-[11px] text-amber-300">{drmFormError}</p>
                )}
              </div>

              <div className="shrink-0 p-3.5 border-t border-white/[0.08] bg-[#070b14] flex items-center gap-2">
                <button
                  type="submit"
                  className="flex-1 h-9 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold transition cursor-pointer"
                >
                  Apply &amp; Play
                </button>
                <button
                  type="button"
                  onClick={handleClearDrmSettings}
                  className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-slate-200 text-xs font-medium transition cursor-pointer"
                >
                  Clear
                </button>
              </div>
            </form>
          </div>
        )}

        {/* Up Next / Series Episodes Drawer */}
        {showQueue && (
          <div className="absolute right-0 top-[53px] sm:top-[57px] bottom-0 w-full sm:w-80 bg-[#090f1d] border-l border-white/10 z-40 flex flex-col shadow-2xl">
            <div className="shrink-0 px-4 py-3 border-b border-white/[0.08] flex items-center justify-between">
              <h4 className="font-display font-bold text-sm text-white flex items-center gap-2 min-w-0">
                <span className="truncate">
                  {seriesContext.isSeries ? `${seriesContext.seriesTitle} · Episodes` : 'Up Next'}
                </span>
                <span className="text-xs text-slate-400 font-normal tabular-nums shrink-0">
                  {(seriesContext.isSeries ? seriesContext.episodes : playlist).length}
                </span>
              </h4>
              <button
                type="button"
                onClick={() => setShowQueue(false)}
                aria-label="Close queue drawer"
                className="w-7 h-7 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-300 hover:text-white flex items-center justify-center cursor-pointer shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-3 space-y-1.5">
              {(seriesContext.isSeries ? seriesContext.episodes : playlist).map((item) => {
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
                      <img src={thumb} alt={item.title} referrerPolicy="no-referrer" className="w-14 h-10 object-cover rounded-lg shrink-0" />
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
                      <p className="text-xs font-semibold text-white truncate">
                        {item.episodeLabel ? `${item.episodeLabel} · ${item.title}` : item.title}
                      </p>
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
    </div>
  );
};
