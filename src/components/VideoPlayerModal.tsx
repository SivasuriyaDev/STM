import React, { useState, useRef, useEffect, useMemo, useCallback } from 'react';
import Hls from 'hls.js';
import shaka from 'shaka-player';
import mpegts from 'mpegts.js';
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
  RefreshCw,
  Loader2,
  AlertTriangle,
  KeyRound,
  ShieldCheck,
  SkipBack,
  SkipForward,
  Tv,
  Layers,
  Lock,
  Unlock,
  Expand,
} from 'lucide-react';
import { DrmConfig, DrmSystemType, MediaItem, PlayerEnginePreference, VpnConfig, VpnLocation } from '../types/index.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import {
  buildDrmLicenseProxyUrl,
  buildMediaProbeUrl,
  buildMediaProxyUrl,
  buildMediaTranscodeUrl,
  canUseDrmLicenseProxy,
  canUseMediaProxy,
  canUseMediaTranscode,
  isNativeAndroidApp,
} from '../utils/apiClient.ts';
import {
  PlaybackEngineKind,
  collectPlayableFallbackCandidates,
  isExternalEmbedItem,
  isHlsStreamUrl,
  isMpegTsOrFlvStreamUrl,
  isUnplayablePageItem,
  selectFallbackRecoveryStep,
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
  PREFERRED_QUALITY_STORAGE_KEY,
  QualityTier,
  ResolvedQualityOption,
  VideoFitMode,
  buildQualityOptions,
  computeSeekTimeFromRatio,
  computeSkipTargetTime,
  getRotatedLandscapeStageStyle,
  isLandscapeViewport,
  isValidQualityTier,
  loadStoredAutoRotate,
  loadStoredVideoFit,
  resolveMuteToggleState,
  resolveStageTapShowControls,
  saveStoredAutoRotate,
  saveStoredVideoFit,
  selectInitialQualityOption,
  shouldHoldControlsOpen,
  shouldKeepPlayerControlsVisible,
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

type WebkitDocument = Document & {
  webkitFullscreenElement?: Element | null;
  webkitExitFullscreen?: () => Promise<void>;
};

type WebkitElement = HTMLElement & {
  webkitRequestFullscreen?: () => Promise<void>;
};

type WebkitVideoElement = HTMLVideoElement & {
  webkitEnterFullscreen?: () => void;
  webkitExitFullscreen?: () => void;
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
  const mpegtsRef = useRef<mpegts.Player | null>(null);
  const shakaRef = useRef<shaka.Player | null>(null);
  const shakaDestroyPromiseRef = useRef<Promise<void>>(Promise.resolve());
  const nativeSessionRef = useRef<NativePlayerSession | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const progressBarRef = useRef<HTMLDivElement>(null);
  const settingsMenuRef = useRef<HTMLDivElement>(null);
  const controlsTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const rotateFallbackTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const seekHintTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingSeekRef = useRef<{ time: number; resumePlay: boolean } | null>(null);
  const hlsMediaRecoveryCountRef = useRef(0);
  const hlsNetworkRecoveryCountRef = useRef(0);
  const hlsUseWorkerRef = useRef(true);
  const triedEnginesRef = useRef<Set<PlaybackEngineKind>>(new Set());
  const probedUrlRef = useRef<string | null>(null);
  const probeAbortRef = useRef<AbortController | null>(null);
  const autoEnteredFsRef = useRef(false);
  const lastTapRef = useRef<{ time: number; side: 'left' | 'center' | 'right' }>({ time: 0, side: 'center' });
  const isSeekingRef = useRef(false);
  const isControlBarHoveredRef = useRef(false);
  const revealedByPointerMoveAtRef = useRef(0);
  const controlsVisibleBeforePointerDownRef = useRef(true);
  const lastNonZeroVolumeRef = useRef(1);

  const [isPlaying, setIsPlaying] = useState(false);
  const [hasStartedPlayback, setHasStartedPlayback] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [volume, setVolume] = useState(1);
  const [isMuted, setIsMuted] = useState(false);
  const [playbackRate, setPlaybackRate] = useState(1);

  // Fullscreen, auto-rotate & clean screen-lock states
  const [isNativeFullscreen, setIsNativeFullscreen] = useState(false);
  const [isViewportFullscreen, setIsViewportFullscreen] = useState(false);
  const [isRotatedLandscape, setIsRotatedLandscape] = useState(false);
  const [isOrientationLockedNative, setIsOrientationLockedNative] = useState(false);
  const [autoRotateEnabled, setAutoRotateEnabled] = useState<boolean>(() => loadStoredAutoRotate());
  const [videoFit, setVideoFit] = useState<VideoFitMode>(() => loadStoredVideoFit());
  const [isControlsLocked, setIsControlsLocked] = useState(false);

  const [showControls, setShowControls] = useState(true);
  const [isSeeking, setIsSeeking] = useState(false);
  const [isControlBarHovered, setIsControlBarHovered] = useState(false);
  const [showQueue, setShowQueue] = useState(false);
  const [showSettingsMenu, setShowSettingsMenu] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [seekGestureHint, setSeekGestureHint] = useState<{ side: 'left' | 'right'; text: string } | null>(null);

  // Player engine preference (Auto launches Native Android ExoPlayer in APK; Web uses HTML5/HLS/Shaka)
  const [playerEngine, setPlayerEngine] = useState<PlayerEnginePreference>(() => loadStoredPlayerEngine());
  const [nativeStatus, setNativeStatus] = useState<'idle' | 'launching' | 'active' | 'ended' | 'error'>('idle');
  const [nativeErrorMsg, setNativeErrorMsg] = useState<string | null>(null);
  const [nativeLaunchNonce, setNativeLaunchNonce] = useState(0);

  // Automatic playback recovery state
  const [candidateIdx, setCandidateIdx] = useState(0);
  const [useProxy, setUseProxy] = useState(false);
  const [engineOverride, setEngineOverride] = useState<PlaybackEngineKind | null>(null);
  const [transcodeStartOffset, setTranscodeStartOffset] = useState(0);
  const [lastErrorCode, setLastErrorCode] = useState<number | undefined>(undefined);
  const [errorIsRemoteOrExpired, setErrorIsRemoteOrExpired] = useState(false);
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
  const seriesContext = useMemo(() => getSeriesPlaybackContext(media, playlist), [media, playlist]);

  const isFullscreen = isNativeFullscreen || isViewportFullscreen || isRotatedLandscape;

  const flashToast = useCallback((text: string) => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    setToastMsg(text);
    toastTimerRef.current = setTimeout(() => {
      toastTimerRef.current = null;
      setToastMsg((prev) => (prev === text ? null : prev));
    }, 2200);
  }, []);

  const scheduleHideControls = useCallback(
    (playingNow: boolean) => {
      if (controlsTimeoutRef.current) {
        clearTimeout(controlsTimeoutRef.current);
        controlsTimeoutRef.current = null;
      }
      const holdOpen = shouldHoldControlsOpen({
        isPlaying: playingNow,
        playbackStatus,
        showSettingsMenu,
        showQueue,
        showDrmPanel,
        isSeeking: isSeeking || isSeekingRef.current,
        isControlBarHovered: isControlBarHovered || isControlBarHoveredRef.current,
      });
      if (holdOpen) {
        setShowControls(true);
        return;
      }
      controlsTimeoutRef.current = setTimeout(() => {
        controlsTimeoutRef.current = null;
        if (isSeekingRef.current || isControlBarHoveredRef.current) return;
        setShowControls(false);
      }, 3200);
    },
    [playbackStatus, showSettingsMenu, showQueue, showDrmPanel, isSeeking, isControlBarHovered]
  );

  const revealControls = useCallback(() => {
    setShowControls(true);
    scheduleHideControls(isPlaying);
  }, [isPlaying, scheduleHideControls]);

  useEffect(() => {
    scheduleHideControls(isPlaying);
  }, [isPlaying, showSettingsMenu, showQueue, showDrmPanel, isSeeking, isControlBarHovered, playbackStatus, scheduleHideControls]);

  useEffect(() => {
    return () => {
      if (controlsTimeoutRef.current) clearTimeout(controlsTimeoutRef.current);
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
      if (seekHintTimerRef.current) clearTimeout(seekHintTimerRef.current);
    };
  }, []);

  // Reset state cleanly when media item changes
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
    setShowSettingsMenu(false);
    setIsControlsLocked(false);
    setShowControls(true);
    setToastMsg(null);
    setCandidateIdx(0);
    setUseProxy(false);
    setEngineOverride(null);
    setTranscodeStartOffset(0);
    setLastErrorCode(undefined);
    setErrorIsRemoteOrExpired(false);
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
    hlsNetworkRecoveryCountRef.current = 0;
    hlsUseWorkerRef.current = true;
    triedEnginesRef.current = new Set();
    probedUrlRef.current = null;
    probeAbortRef.current?.abort();
    probeAbortRef.current = null;
    pendingSeekRef.current = null;
  }, [media?.id, media?.streamUrl, media?.format, media?.playLinkAttached, media?.drm]); // eslint-disable-line react-hooks/exhaustive-deps

  // Probe EME DRM capabilities once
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
  const detectedIsHls = Boolean(activeCandidate && isHlsStreamUrl(activeCandidate.url, activeCandidate.format));
  const detectedIsDash = Boolean(activeCandidate && isDashStreamUrl(activeCandidate.url, activeCandidate.format));
  const detectedIsMpegTsOrFlv = Boolean(
    activeCandidate && isMpegTsOrFlvStreamUrl(activeCandidate.url, activeCandidate.format)
  );
  const autoShaka = Boolean(
    activeCandidate && shouldUseShakaEngine(activeCandidate.url, activeCandidate.format, localDrm)
  );
  const activeEngine: PlaybackEngineKind = engineOverride
    ? engineOverride
    : autoShaka
    ? 'dash'
    : detectedIsHls
    ? 'hls'
    : detectedIsMpegTsOrFlv
    ? 'mpegts'
    : 'html5';
  const isHlsStream = activeEngine === 'hls';
  const isMpegTsStream = activeEngine === 'mpegts';
  const isTranscodeStream = activeEngine === 'transcode';
  const useShakaEngine = activeEngine === 'dash';
  const isDashStream = detectedIsDash;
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

  const isUnsupportedFormatError =
    !errorIsRemoteOrExpired &&
    isBrowserUnsupportedMediaError(
      lastErrorCode,
      playbackErrorMsg,
      rawCandidateUrl,
      activeCandidate?.format || media?.format
    );

  const activeStreamUrl = useMemo(() => {
    if (!media || !rawCandidateUrl) return '';
    if (isTranscodeStream && canUseMediaTranscode()) {
      return buildMediaTranscodeUrl(rawCandidateUrl, media.sourceUrl || media.detailPageUrl, transcodeStartOffset);
    }
    if (useProxy && canUseMediaProxy() && !useShakaEngine) {
      return buildMediaProxyUrl(rawCandidateUrl, media.sourceUrl || media.detailPageUrl);
    }
    return rawCandidateUrl;
  }, [media, rawCandidateUrl, useProxy, useShakaEngine, isTranscodeStream, transcodeStartOffset]);

  const getActiveMediaEl = (): HTMLMediaElement | null =>
    media?.mediaType === 'audio' ? audioRef.current : videoRef.current;

  const unlockNativeOrientation = useCallback(() => {
    if (rotateFallbackTimerRef.current) {
      clearTimeout(rotateFallbackTimerRef.current);
      rotateFallbackTimerRef.current = null;
    }
    try {
      const ori = (typeof screen !== 'undefined' ? screen.orientation : undefined) as OrientationApi | undefined;
      ori?.unlock?.();
    } catch {
      // Ignore unsupported orientation API
    }
    setIsOrientationLockedNative(false);
  }, []);

  const enterNativeFullscreen = useCallback(async () => {
    const container = containerRef.current as WebkitElement | null;
    const videoEl = videoRef.current as WebkitVideoElement | null;
    if (container && typeof container.requestFullscreen === 'function') {
      try {
        await container.requestFullscreen();
        return true;
      } catch {
        // Fallback below
      }
    }
    if (container && typeof container.webkitRequestFullscreen === 'function') {
      try {
        await container.webkitRequestFullscreen();
        return true;
      } catch {
        // Fallback below
      }
    }
    if (videoEl && typeof videoEl.webkitEnterFullscreen === 'function') {
      try {
        videoEl.webkitEnterFullscreen();
        return true;
      } catch {
        // Viewport fullscreen already covers cleanly
      }
    }
    return false;
  }, []);

  const exitNativeFullscreen = useCallback(async () => {
    const doc = document as WebkitDocument;
    if (doc.fullscreenElement && typeof doc.exitFullscreen === 'function') {
      try {
        await doc.exitFullscreen();
      } catch {}
    } else if (doc.webkitFullscreenElement && typeof doc.webkitExitFullscreen === 'function') {
      try {
        await doc.webkitExitFullscreen();
      } catch {}
    }
  }, []);

  const tryLockLandscapeNative = useCallback(async (): Promise<boolean> => {
    const ori = (typeof screen !== 'undefined' ? screen.orientation : undefined) as OrientationApi | undefined;
    if (!ori || typeof ori.lock !== 'function') return false;
    try {
      await ori.lock('landscape');
      setIsOrientationLockedNative(true);
      return true;
    } catch {
      return false;
    }
  }, []);

  const activateRotatedLandscapeFallback = useCallback(async () => {
    unlockNativeOrientation();
    await exitNativeFullscreen();
    setIsViewportFullscreen(true);
    setIsRotatedLandscape(true);
  }, [unlockNativeOrientation, exitNativeFullscreen]);

  const handleToggleFullscreen = useCallback(async () => {
    revealControls();
    if (isFullscreen) {
      autoEnteredFsRef.current = false;
      setIsViewportFullscreen(false);
      setIsRotatedLandscape(false);
      setIsControlsLocked(false);
      unlockNativeOrientation();
      await exitNativeFullscreen();
      return;
    }

    autoEnteredFsRef.current = false;
    setIsViewportFullscreen(true);
    await enterNativeFullscreen();

    const currentlyPortrait =
      typeof window !== 'undefined' && !isLandscapeViewport(window.innerWidth, window.innerHeight);
    if (autoRotateEnabled && currentlyPortrait && typeof window !== 'undefined' && window.innerWidth <= 768) {
      const locked = await tryLockLandscapeNative();
      if (!locked) {
        await activateRotatedLandscapeFallback();
        flashToast('Landscape fullscreen');
      } else {
        if (rotateFallbackTimerRef.current) clearTimeout(rotateFallbackTimerRef.current);
        rotateFallbackTimerRef.current = setTimeout(() => {
          rotateFallbackTimerRef.current = null;
          if (typeof window !== 'undefined' && !isLandscapeViewport(window.innerWidth, window.innerHeight)) {
            void activateRotatedLandscapeFallback();
            flashToast('Landscape fullscreen');
          }
        }, 160);
      }
    }
  }, [
    isFullscreen,
    revealControls,
    unlockNativeOrientation,
    exitNativeFullscreen,
    enterNativeFullscreen,
    autoRotateEnabled,
    tryLockLandscapeNative,
    activateRotatedLandscapeFallback,
    flashToast,
  ]);

  const handleToggleRotate = useCallback(async () => {
    revealControls();
    if (isRotatedLandscape || isOrientationLockedNative) {
      setIsRotatedLandscape(false);
      setIsViewportFullscreen(false);
      unlockNativeOrientation();
      await exitNativeFullscreen();
      flashToast('Portrait view');
      return;
    }

    const currentlyLandscape =
      typeof window !== 'undefined' && isLandscapeViewport(window.innerWidth, window.innerHeight);

    if (currentlyLandscape && isFullscreen) {
      autoEnteredFsRef.current = false;
      setIsViewportFullscreen(false);
      setIsRotatedLandscape(false);
      unlockNativeOrientation();
      await exitNativeFullscreen();
      flashToast('Exited landscape');
      return;
    }

    autoEnteredFsRef.current = false;
    setIsViewportFullscreen(true);
    await enterNativeFullscreen();

    const locked = await tryLockLandscapeNative();
    if (!locked) {
      await activateRotatedLandscapeFallback();
      flashToast('Landscape mode');
      return;
    }

    if (rotateFallbackTimerRef.current) clearTimeout(rotateFallbackTimerRef.current);
    rotateFallbackTimerRef.current = setTimeout(() => {
      rotateFallbackTimerRef.current = null;
      if (typeof window !== 'undefined' && !isLandscapeViewport(window.innerWidth, window.innerHeight)) {
        void activateRotatedLandscapeFallback();
      }
    }, 160);
    flashToast('Landscape mode');
  }, [
    revealControls,
    isRotatedLandscape,
    isOrientationLockedNative,
    isFullscreen,
    unlockNativeOrientation,
    exitNativeFullscreen,
    enterNativeFullscreen,
    tryLockLandscapeNative,
    activateRotatedLandscapeFallback,
    flashToast,
  ]);

  // Real Device Auto-Rotate: rotating mobile/tablet into landscape automatically expands to fullscreen,
  // and rotating back to portrait restores normal view (without triggering non-gesture fullscreen warnings).
  useEffect(() => {
    if (!media || media.mediaType !== 'video' || isPageCard || isExternalPlayer || useNativePlayer) return;
    if (!autoRotateEnabled || typeof window === 'undefined') return;

    const handleDeviceOrientationChange = () => {
      const w = window.innerWidth;
      const h = window.innerHeight;
      const landscape = isLandscapeViewport(w, h);
      const isCompactDevice = Math.min(w, h) <= 680;
      if (!isCompactDevice) return;

      if (landscape) {
        setIsRotatedLandscape(false);
        if (!isNativeFullscreen && !isViewportFullscreen) {
          autoEnteredFsRef.current = true;
          setIsViewportFullscreen(true);
        }
      } else {
        if (autoEnteredFsRef.current) {
          autoEnteredFsRef.current = false;
          setIsViewportFullscreen(false);
          setIsControlsLocked(false);
          void exitNativeFullscreen();
        }
      }
    };

    const mql = window.matchMedia?.('(orientation: landscape)');
    window.addEventListener('orientationchange', handleDeviceOrientationChange);
    window.addEventListener('resize', handleDeviceOrientationChange);
    mql?.addEventListener?.('change', handleDeviceOrientationChange);
    screen.orientation?.addEventListener?.('change', handleDeviceOrientationChange);

    return () => {
      window.removeEventListener('orientationchange', handleDeviceOrientationChange);
      window.removeEventListener('resize', handleDeviceOrientationChange);
      mql?.removeEventListener?.('change', handleDeviceOrientationChange);
      screen.orientation?.removeEventListener?.('change', handleDeviceOrientationChange);
    };
  }, [
    media,
    isPageCard,
    isExternalPlayer,
    useNativePlayer,
    autoRotateEnabled,
    isNativeFullscreen,
    isViewportFullscreen,
    exitNativeFullscreen,
  ]);

  // Track browser fullscreenchange + unlock orientation on unmount
  useEffect(() => {
    const doc = document as WebkitDocument;
    const onFsChange = () => {
      const fs = Boolean(doc.fullscreenElement || doc.webkitFullscreenElement);
      setIsNativeFullscreen(fs);
      if (!fs && !isViewportFullscreen && !isRotatedLandscape) {
        unlockNativeOrientation();
      }
    };
    document.addEventListener('fullscreenchange', onFsChange);
    document.addEventListener('webkitfullscreenchange', onFsChange);
    return () => {
      document.removeEventListener('fullscreenchange', onFsChange);
      document.removeEventListener('webkitfullscreenchange', onFsChange);
      if (controlsTimeoutRef.current) clearTimeout(controlsTimeoutRef.current);
      unlockNativeOrientation();
    };
  }, [isViewportFullscreen, isRotatedLandscape, unlockNativeOrientation]);

  const triggerPlaybackRecovery = useCallback(
    (reason: string, errCode?: number) => {
      const el = videoRef.current;
      const resumePos =
        (el && Number.isFinite(el.currentTime) ? el.currentTime : 0) +
        (activeEngine === 'transcode' ? transcodeStartOffset : 0);

      const applyNextStep = (action: ReturnType<typeof selectFallbackRecoveryStep>) => {
        if (action.kind === 'proxy') {
          if (resumePos > 1) {
            pendingSeekRef.current = { time: resumePos, resumePlay: true };
          }
          setUseProxy(true);
          setPlaybackStatus('retrying');
          setPlaybackErrorMsg(null);
          setErrorIsRemoteOrExpired(false);
          flashToast('Retrying via secure media proxy...');
          return;
        }
        if (action.kind === 'engine') {
          if (action.engine === 'transcode') {
            pendingSeekRef.current = null;
            setTranscodeStartOffset(Math.max(0, Math.floor(resumePos)));
            setUseProxy(false);
            flashToast('Switching to Compatibility Mode...');
          } else {
            if (resumePos > 1) {
              pendingSeekRef.current = { time: resumePos, resumePlay: true };
            }
            if (typeof action.useProxy === 'boolean') {
              setUseProxy(action.useProxy);
            }
            flashToast(
              action.engine === 'hls'
                ? 'Trying HLS stream engine...'
                : action.engine === 'mpegts'
                ? 'Trying MPEG-TS / FLV engine...'
                : 'Switching playback engine...'
            );
          }
          triedEnginesRef.current.add(activeEngine);
          setEngineOverride(action.engine);
          setPlaybackStatus('retrying');
          setPlaybackErrorMsg(null);
          setErrorIsRemoteOrExpired(false);
          return;
        }
        if (action.kind === 'next-candidate') {
          setCandidateIdx((idx) => idx + 1);
          setUseProxy(false);
          setEngineOverride(null);
          setTranscodeStartOffset(0);
          setLastErrorCode(undefined);
          setErrorIsRemoteOrExpired(false);
          hlsMediaRecoveryCountRef.current = 0;
          hlsNetworkRecoveryCountRef.current = 0;
          hlsUseWorkerRef.current = true;
          triedEnginesRef.current = new Set();
          probedUrlRef.current = null;
          pendingSeekRef.current = null;
          setPlaybackStatus('retrying');
          setPlaybackErrorMsg(null);
          flashToast(`Switching stream (${candidateIdx + 2}/${playableCandidates.length})`);
          return;
        }
        setIsPlaying(false);
        setToastMsg(null);
        setLastErrorCode(errCode);
        setPlaybackStatus('error');
        setPlaybackErrorMsg(reason);
      };

      // Remember current engine as attempted for this URL
      triedEnginesRef.current.add(activeEngine);

      // Run a one-shot SSRF-safe magic-byte probe when format/decode fails so we pick the exact right engine
      // (or report expired/HTML links honestly instead of blaming browser support).
      const shouldProbe =
        Boolean(rawCandidateUrl) &&
        !hasDrmLock &&
        activeEngine !== 'transcode' &&
        canUseMediaProxy() &&
        probedUrlRef.current !== rawCandidateUrl &&
        (errCode === 4 || errCode === 3);

      if (shouldProbe && media) {
        probedUrlRef.current = rawCandidateUrl;
        setPlaybackStatus('retrying');
        setPlaybackErrorMsg(null);
        flashToast('Detecting stream format...');

        probeAbortRef.current?.abort();
        const ctrl = new AbortController();
        probeAbortRef.current = ctrl;

        fetch(buildMediaProbeUrl(rawCandidateUrl, media.sourceUrl || media.detailPageUrl), {
          signal: ctrl.signal,
        })
          .then((res) => res.json())
          .then((probe: {
            ok?: boolean;
            statusCode?: number;
            detectedFormat?: string;
            ffmpegAvailable?: boolean;
            error?: string;
          }) => {
            if (ctrl.signal.aborted) return;

            if (probe.detectedFormat === 'html') {
              if (candidateIdx + 1 < playableCandidates.length) {
                applyNextStep({ kind: 'next-candidate' });
                return;
              }
              setIsPlaying(false);
              setToastMsg(null);
              setErrorIsRemoteOrExpired(true);
              setLastErrorCode(undefined);
              setPlaybackStatus('error');
              setPlaybackErrorMsg(
                'This link returned a webpage instead of a video stream (expired or blocked). Try Re-fetch Link.'
              );
              return;
            }

            if (typeof probe.statusCode === 'number' && probe.statusCode >= 400 && probe.statusCode !== 401 && probe.statusCode !== 403) {
              if (candidateIdx + 1 < playableCandidates.length) {
                applyNextStep({ kind: 'next-candidate' });
                return;
              }
              setIsPlaying(false);
              setToastMsg(null);
              setErrorIsRemoteOrExpired(true);
              setLastErrorCode(undefined);
              setPlaybackStatus('error');
              setPlaybackErrorMsg(`Remote server returned HTTP ${probe.statusCode}. The link may be expired or removed.`);
              return;
            }

            if (probe.detectedFormat === 'hls' && !triedEnginesRef.current.has('hls')) {
              applyNextStep({ kind: 'engine', engine: 'hls', useProxy: true });
              return;
            }
            if (probe.detectedFormat === 'dash' && !triedEnginesRef.current.has('dash')) {
              applyNextStep({ kind: 'engine', engine: 'dash', useProxy: false });
              return;
            }
            if (
              (probe.detectedFormat === 'flv' || probe.detectedFormat === 'mpegts') &&
              !triedEnginesRef.current.has('mpegts') &&
              mpegts.isSupported()
            ) {
              applyNextStep({ kind: 'engine', engine: 'mpegts', useProxy: true });
              return;
            }
            if (
              probe.ffmpegAvailable &&
              canUseMediaTranscode() &&
              (probe.detectedFormat === 'mkv' ||
                probe.detectedFormat === 'avi' ||
                probe.detectedFormat === 'wmv' ||
                ((probe.detectedFormat === 'flv' || probe.detectedFormat === 'mpegts') && !mpegts.isSupported())) &&
              !triedEnginesRef.current.has('transcode')
            ) {
              applyNextStep({ kind: 'engine', engine: 'transcode', useProxy: false });
              return;
            }

            // Fallback to deterministic step planner
            applyNextStep(
              selectFallbackRecoveryStep({
                activeEngine,
                useProxy,
                hasDrm: hasDrmLock,
                isHlsOrDash: detectedIsHls || detectedIsDash,
                canUseProxy: canUseMediaProxy(),
                canUseTranscode: canUseMediaTranscode() && Boolean(probe.ffmpegAvailable),
                canUseHls: Hls.isSupported(),
                canUseMpegTs: mpegts.isSupported(),
                triedEngines: triedEnginesRef.current,
                candidateIdx,
                totalCandidates: playableCandidates.length,
                errCode,
              })
            );
          })
          .catch((err) => {
            if (ctrl.signal.aborted || err?.name === 'AbortError') return;
            applyNextStep(
              selectFallbackRecoveryStep({
                activeEngine,
                useProxy,
                hasDrm: hasDrmLock,
                isHlsOrDash: detectedIsHls || detectedIsDash,
                canUseProxy: canUseMediaProxy(),
                canUseTranscode: canUseMediaTranscode(),
                canUseHls: Hls.isSupported(),
                canUseMpegTs: mpegts.isSupported(),
                triedEngines: triedEnginesRef.current,
                candidateIdx,
                totalCandidates: playableCandidates.length,
                errCode,
              })
            );
          });
        return;
      }

      applyNextStep(
        selectFallbackRecoveryStep({
          activeEngine,
          useProxy,
          hasDrm: hasDrmLock,
          isHlsOrDash: detectedIsHls || detectedIsDash,
          canUseProxy: canUseMediaProxy(),
          canUseTranscode: canUseMediaTranscode(),
          canUseHls: Hls.isSupported(),
          canUseMpegTs: mpegts.isSupported(),
          triedEngines: triedEnginesRef.current,
          candidateIdx,
          totalCandidates: playableCandidates.length,
          errCode,
        })
      );
    },
    [
      activeEngine,
      transcodeStartOffset,
      useProxy,
      hasDrmLock,
      detectedIsHls,
      detectedIsDash,
      rawCandidateUrl,
      media,
      candidateIdx,
      playableCandidates.length,
      flashToast,
    ]
  );
  const triggerPlaybackRecoveryRef = useRef(triggerPlaybackRecovery);
  triggerPlaybackRecoveryRef.current = triggerPlaybackRecovery;

  const handleSelectQuality = (opt: ResolvedQualityOption) => {
    setPreferredQuality(opt.tier);
    try {
      localStorage.setItem(PREFERRED_QUALITY_STORAGE_KEY, opt.tier);
    } catch {}
    setShowSettingsMenu(false);

    if (!opt.available || !opt.streamUrl) {
      flashToast(`Preferred ${opt.shortLabel} saved`);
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
    flashToast(`Quality: ${opt.shortLabel}`);
  };

  // Sync playback rate
  useEffect(() => {
    const el = getActiveMediaEl();
    if (el) el.playbackRate = playbackRate;
  }, [playbackRate, media]);

  const handleSwitchPlayerEngine = useCallback((nextEngine: PlayerEnginePreference) => {
    saveStoredPlayerEngine(nextEngine);
    setPlayerEngine(nextEngine);
    setShowSettingsMenu(false);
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
      if (mpegtsRef.current) {
        try {
          mpegtsRef.current.pause();
          mpegtsRef.current.unload();
          mpegtsRef.current.detachMediaElement();
          mpegtsRef.current.destroy();
        } catch {}
        mpegtsRef.current = null;
      }
      if (shakaRef.current) {
        void shakaRef.current.destroy().catch(() => {});
        shakaRef.current = null;
      }
      setNativeErrorMsg(null);
      setNativeLaunchNonce((n) => n + 1);
    }
  }, []);

  // Native Android ExoPlayer launcher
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

  // Attach Shaka / HLS.js / MPEG-TS (FLV & TS) / Direct HTML5 / Compatibility Transcode stream
  useEffect(() => {
    if (hlsRef.current) {
      hlsRef.current.destroy();
      hlsRef.current = null;
    }
    if (mpegtsRef.current) {
      try {
        mpegtsRef.current.pause();
        mpegtsRef.current.unload();
        mpegtsRef.current.detachMediaElement();
        mpegtsRef.current.destroy();
      } catch {}
      mpegtsRef.current = null;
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
    hlsNetworkRecoveryCountRef.current = 0;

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
      const shakaRetryParams = { maxAttempts: 2, baseDelay: 400, backoffFactor: 1.5, timeout: 8000 };

      shakaPlayer.configure({
        drm: { ...drmCfg, retryParameters: shakaRetryParams },
        manifest: { retryParameters: shakaRetryParams },
        streaming: { bufferingGoal: 24, rebufferingGoal: 4, retryParameters: shakaRetryParams },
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
              request.headers = { ...request.headers, ...activeDrm.headers };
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
        if (code === 6001) return 'DRM key system (Widevine / PlayReady / ClearKey) is unavailable on this device.';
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
        if (customEvt?.detail?.severity === 1) return;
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
            try { el.currentTime = time; } catch {}
            if (resumePlay) {
              el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
            }
            return;
          }
          el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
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
          enableWorker: hlsUseWorkerRef.current,
          lowLatencyMode: false,
          emeEnabled: hasDrmLock,
          maxBufferLength: 30,
          backBufferLength: 60,
          maxBufferHole: 0.5,
          nudgeOffset: 0.2,
          nudgeMaxRetry: 5,
          manifestLoadingTimeOut: 12000,
          manifestLoadingMaxRetry: 2,
          levelLoadingMaxRetry: 2,
          fragLoadingTimeOut: 15000,
          fragLoadingMaxRetry: 3,
        });
        hlsRef.current = hls;

        hls.on(Hls.Events.MANIFEST_PARSED, () => {
          setPlaybackStatus('ready');
          if (pendingSeekRef.current) {
            const { time, resumePlay } = pendingSeekRef.current;
            pendingSeekRef.current = null;
            try { el.currentTime = time; } catch {}
            if (resumePlay) {
              el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
            }
            return;
          }
          el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
        });

        hls.on(Hls.Events.ERROR, (_event, data) => {
          if (!data?.fatal) return;

          if (data.type === Hls.ErrorTypes.NETWORK_ERROR && hlsNetworkRecoveryCountRef.current < 1) {
            hlsNetworkRecoveryCountRef.current += 1;
            hls.startLoad();
            return;
          }

          if (data.type === Hls.ErrorTypes.MEDIA_ERROR) {
            hlsMediaRecoveryCountRef.current += 1;
            if (hlsMediaRecoveryCountRef.current === 1) {
              hls.recoverMediaError();
              return;
            }
            if (hlsMediaRecoveryCountRef.current === 2) {
              hls.swapAudioCodec();
              hls.recoverMediaError();
              return;
            }
            if (hlsMediaRecoveryCountRef.current === 3 && hlsUseWorkerRef.current) {
              hlsUseWorkerRef.current = false;
              const cur = Number.isFinite(el.currentTime) ? el.currentTime : 0;
              if (cur > 1) pendingSeekRef.current = { time: cur, resumePlay: true };
              hls.destroy();
              if (hlsRef.current === hls) hlsRef.current = null;
              setRetryNonce((n) => n + 1);
              return;
            }
          }

          hls.destroy();
          if (hlsRef.current === hls) hlsRef.current = null;

          // Graceful fallback to native HLS (Safari/iOS/Android WebView) before error recovery
          if (el.canPlayType('application/vnd.apple.mpegurl')) {
            el.src = activeStreamUrl;
            el.load();
            el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => {
              triggerPlaybackRecoveryRef.current('HLS stream failed to decode in this browser.', 3);
            });
            return;
          }

          triggerPlaybackRecoveryRef.current(
            data.type === Hls.ErrorTypes.NETWORK_ERROR
              ? 'HLS manifest or video segments could not be reached.'
              : 'HLS stream failed to decode in this browser.',
            data.type === Hls.ErrorTypes.NETWORK_ERROR ? 2 : 3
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
        el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
        return;
      }

      triggerPlaybackRecoveryRef.current('HLS playback is not supported in this browser.', 4);
      return;
    }

    if (isMpegTsStream) {
      if (mpegts.isSupported()) {
        const cleanUrl = rawCandidateUrl.split(/[?#]/)[0].toLowerCase();
        const isFlv = (activeCandidate?.format || '').toLowerCase() === 'flv' || cleanUrl.endsWith('.flv');
        const player = mpegts.createPlayer(
          {
            type: isFlv ? 'flv' : 'mpegts',
            url: activeStreamUrl,
            cors: true,
          },
          {
            enableWorker: false,
            lazyLoad: false,
            enableStashBuffer: true,
            stashInitialSize: 128 * 1024,
          }
        );
        mpegtsRef.current = player;

        player.on(mpegts.Events.ERROR, (errType: string) => {
          try {
            player.pause();
            player.unload();
            player.detachMediaElement();
            player.destroy();
          } catch {}
          if (mpegtsRef.current === player) mpegtsRef.current = null;
          const isNet = String(errType || '').toLowerCase().includes('network');
          triggerPlaybackRecoveryRef.current(
            isNet ? 'Network error while loading FLV/MPEG-TS stream.' : 'Stream codec requires Compatibility Mode.',
            isNet ? 2 : 4
          );
        });

        player.attachMediaElement(el);
        player.load();
        const playRes = player.play();
        if (playRes && typeof (playRes as Promise<void>).then === 'function') {
          (playRes as Promise<void>)
            .then(() => {
              setPlaybackStatus('ready');
              setIsPlaying(true);
              setHasStartedPlayback(true);
            })
            .catch(() => setIsPlaying(false));
        }

        return () => {
          try {
            player.pause();
            player.unload();
            player.detachMediaElement();
            player.destroy();
          } catch {}
          if (mpegtsRef.current === player) mpegtsRef.current = null;
        };
      }

      triggerPlaybackRecoveryRef.current('FLV/MPEG-TS playback is not supported natively in this browser.', 4);
      return;
    }

    if (!pendingSeekRef.current) {
      el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
    }
  }, [useNativePlayer, activeStreamUrl, rawCandidateUrl, activeEngine, isHlsStream, isMpegTsStream, useShakaEngine, localDrmKey, hasDrmLock, useProxy, isPageCard, isExternalPlayer, media?.id, retryNonce]); // eslint-disable-line react-hooks/exhaustive-deps

  // Close settings menu on outside click
  useEffect(() => {
    if (!showSettingsMenu) return;
    const onOutside = (e: MouseEvent) => {
      if (settingsMenuRef.current && !settingsMenuRef.current.contains(e.target as Node)) {
        setShowSettingsMenu(false);
      }
    };
    document.addEventListener('mousedown', onOutside);
    return () => document.removeEventListener('mousedown', onOutside);
  }, [showSettingsMenu]);

  // Keyboard shortcuts
  const togglePlay = useCallback(() => {
    const el = media?.mediaType === 'audio' ? audioRef.current : videoRef.current;
    if (!el || isPageCard || isExternalPlayer) return;
    revealControls();
    if (el.paused) {
      el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
    } else {
      el.pause();
      setIsPlaying(false);
    }
  }, [media?.mediaType, isPageCard, isExternalPlayer, revealControls]);

  const skipTime = useCallback(
    (seconds: number) => {
      const el = media?.mediaType === 'audio' ? audioRef.current : videoRef.current;
      if (!el) return;
      revealControls();
      const target = computeSkipTargetTime(el.currentTime, seconds, el.duration, duration);
      el.currentTime = target;
      setCurrentTime(target);
      const hint = { side: (seconds < 0 ? 'left' : 'right') as 'left' | 'right', text: seconds < 0 ? '-10s' : '+10s' };
      if (seekHintTimerRef.current) clearTimeout(seekHintTimerRef.current);
      setSeekGestureHint(hint);
      seekHintTimerRef.current = setTimeout(() => {
        seekHintTimerRef.current = null;
        setSeekGestureHint((prev) => (prev === hint ? null : prev));
      }, 650);
    },
    [media?.mediaType, duration, revealControls]
  );

  const toggleMute = useCallback(() => {
    const el = media?.mediaType === 'audio' ? audioRef.current : videoRef.current;
    revealControls();
    const { nextMuted, nextVolume } = resolveMuteToggleState(isMuted, volume, lastNonZeroVolumeRef.current);
    if (nextVolume > 0) {
      lastNonZeroVolumeRef.current = nextVolume;
    }
    setIsMuted(nextMuted);
    setVolume(nextVolume);
    if (el) {
      el.volume = nextVolume;
      el.muted = nextMuted;
    }
  }, [media?.mediaType, isMuted, volume, revealControls]);

  const handleClose = useCallback(() => {
    probeAbortRef.current?.abort();
    probeAbortRef.current = null;
    if (nativeSessionRef.current) {
      void nativeSessionRef.current.cleanup();
      nativeSessionRef.current = null;
    }
    if (hlsRef.current) {
      hlsRef.current.destroy();
      hlsRef.current = null;
    }
    if (mpegtsRef.current) {
      try {
        mpegtsRef.current.pause();
        mpegtsRef.current.unload();
        mpegtsRef.current.detachMediaElement();
        mpegtsRef.current.destroy();
      } catch {}
      mpegtsRef.current = null;
    }
    if (shakaRef.current) {
      void shakaRef.current.destroy().catch(() => {});
      shakaRef.current = null;
    }
    void exitNativeFullscreen();
    unlockNativeOrientation();
    onClose();
  }, [exitNativeFullscreen, unlockNativeOrientation, onClose]);

  useEffect(() => {
    if (!media) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      if (e.key === ' ' || e.key === 'k' || e.key === 'K') {
        e.preventDefault();
        togglePlay();
      } else if (e.key === 'f' || e.key === 'F') {
        e.preventDefault();
        void handleToggleFullscreen();
      } else if (e.key === 'm' || e.key === 'M') {
        e.preventDefault();
        toggleMute();
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        skipTime(-10);
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        skipTime(10);
      } else if (e.key === 'Escape') {
        if (showSettingsMenu) setShowSettingsMenu(false);
        else if (showDrmPanel) setShowDrmPanel(false);
        else if (showQueue) setShowQueue(false);
        else if (isFullscreen) void handleToggleFullscreen();
        else handleClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [media, togglePlay, handleToggleFullscreen, toggleMute, skipTime, showSettingsMenu, showDrmPanel, showQueue, isFullscreen, handleClose]);

  if (!media) return null;

  const safeThumbUrl = getSafeMediaUrl(media.thumbnail);
  const safePosterUrl = getSafeMediaUrl(media.backdrop || media.thumbnail);
  const safeSourceUrl = getSafeMediaUrl(media.detailPageUrl || media.sourceUrl);
  const safeExternalPlayerUrl = getSafeMediaUrl(media.streamUrl);
  const isVideo = media.mediaType === 'video';
  const activeQualityBadge = activeQualityOption?.shortLabel || media.qualityLabel || media.resolution || 'Auto';
  const rotatedStageStyle = getRotatedLandscapeStageStyle(isRotatedLandscape);

  const handleManualRetry = () => {
    probeAbortRef.current?.abort();
    setCandidateIdx(0);
    setUseProxy(false);
    setEngineOverride(null);
    setTranscodeStartOffset(0);
    setLastErrorCode(undefined);
    setErrorIsRemoteOrExpired(false);
    hlsMediaRecoveryCountRef.current = 0;
    hlsNetworkRecoveryCountRef.current = 0;
    hlsUseWorkerRef.current = true;
    triedEnginesRef.current = new Set();
    probedUrlRef.current = null;
    setPlaybackErrorMsg(null);
    setPlaybackStatus('loading');
    setRetryNonce((n) => n + 1);
  };

  const handleManualRefreshLink = async () => {
    if (!onRefreshMedia || isRefreshingLink) return;
    setIsRefreshingLink(true);
    setPlaybackErrorMsg(null);
    setErrorIsRemoteOrExpired(false);
    try {
      const updated = await onRefreshMedia(media);
      if (!updated || isUnplayablePageItem(updated)) {
        setPlaybackStatus('error');
        setPlaybackErrorMsg('Could not find a direct video stream on that webpage.');
      } else {
        setCandidateIdx(0);
        setUseProxy(false);
        setEngineOverride(null);
        setTranscodeStartOffset(0);
        triedEnginesRef.current = new Set();
        probedUrlRef.current = null;
        setRetryNonce((n) => n + 1);
      }
    } finally {
      setIsRefreshingLink(false);
    }
  };

  const handleTimeUpdate = () => {
    const el = getActiveMediaEl();
    if (!el) return;
    const rawTime = Number.isFinite(el.currentTime) ? el.currentTime : 0;
    setCurrentTime(isTranscodeStream ? rawTime + transcodeStartOffset : rawTime);
    const nextDur = Number.isFinite(el.duration) && el.duration > 0 ? el.duration : media.duration || 0;
    setDuration(nextDur);
    if (!el.paused && el.readyState >= 2) {
      setIsPlaying(true);
      setHasStartedPlayback(true);
      setPlaybackStatus((prev) => (prev === 'loading' || prev === 'retrying' ? 'ready' : prev));
      setPlaybackErrorMsg(null);
    }
  };

  const handleLoadedMetadata = () => {
    const el = videoRef.current;
    if (!el) return;
    const nextDur = Number.isFinite(el.duration) && el.duration > 0 ? el.duration : media.duration || 0;
    setDuration(nextDur);
    el.playbackRate = playbackRate;
    el.volume = volume;
    el.muted = isMuted;

    if (pendingSeekRef.current) {
      const { time, resumePlay } = pendingSeekRef.current;
      pendingSeekRef.current = null;
      try {
        el.currentTime = Number.isFinite(el.duration) && el.duration > 0 ? Math.min(time, el.duration) : time;
        setCurrentTime(isTranscodeStream ? el.currentTime + transcodeStartOffset : el.currentTime);
      } catch {}
      if (resumePlay) {
        el.play().then(() => { setIsPlaying(true); setHasStartedPlayback(true); }).catch(() => setIsPlaying(false));
      }
    }
  };

  const handleVideoElementError = () => {
    if ((useShakaEngine && shakaRef.current) || (isHlsStream && hlsRef.current) || (isMpegTsStream && mpegtsRef.current)) {
      return;
    }
    const el = videoRef.current;
    const errCode = el?.error?.code;
    const msg =
      errCode === 4
        ? 'Video format or stream source is not supported by this browser.'
        : errCode === 3
        ? 'Video stream hit a decoding error in this browser.'
        : errCode === 2
        ? 'Network error while loading the video stream.'
        : 'Video could not be loaded from the remote server.';
    triggerPlaybackRecovery(msg, errCode);
  };

  const handleAudioElementError = () => {
    triggerPlaybackRecovery('Audio stream could not be loaded from the remote server.', 4);
  };

  const seekByPointerClientCoords = (clientX: number, clientY: number) => {
    const bar = progressBarRef.current;
    const el = getActiveMediaEl();
    if (!bar || !el) return;
    const rect = bar.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    // When container is rotated 90° clockwise, visual left-to-right maps to top-to-bottom in viewport coordinates
    const ratio = isRotatedLandscape
      ? (clientY - rect.top) / rect.height
      : (clientX - rect.left) / rect.width;
    const nextTime = computeSeekTimeFromRatio(ratio, el.duration, duration);
    if (nextTime !== null) {
      if (isTranscodeStream && (!Number.isFinite(el.duration) || nextTime > el.duration || Math.abs(nextTime - currentTime) > 15)) {
        setTranscodeStartOffset(Math.floor(nextTime));
        setCurrentTime(nextTime);
        setPlaybackStatus('loading');
        return;
      }
      el.currentTime = isTranscodeStream ? Math.max(0, nextTime - transcodeStartOffset) : nextTime;
      setCurrentTime(nextTime);
    }
  };

  const handleVolumeChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    revealControls();
    const vol = parseFloat(e.target.value);
    if (vol > 0) {
      lastNonZeroVolumeRef.current = vol;
    }
    setVolume(vol);
    setIsMuted(vol === 0);
    const el = getActiveMediaEl();
    if (el) {
      el.volume = vol;
      el.muted = vol === 0;
    }
  };

  const handleVideoStagePointerDown = () => {
    controlsVisibleBeforePointerDownRef.current = shouldKeepPlayerControlsVisible({
      showControls,
      isPlaying,
      playbackStatus,
      showSettingsMenu,
      showQueue,
      showDrmPanel,
      isSeeking: isSeeking || isSeekingRef.current,
      isControlBarHovered: isControlBarHovered || isControlBarHoveredRef.current,
    });
  };

  const handleVideoStageClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (isControlsLocked) {
      setShowControls(true);
      scheduleHideControls(true);
      return;
    }
    const rect = e.currentTarget.getBoundingClientRect();
    const clickRatio = isRotatedLandscape
      ? (e.clientY - rect.top) / Math.max(1, rect.height)
      : (e.clientX - rect.left) / Math.max(1, rect.width);
    const side: 'left' | 'center' | 'right' = clickRatio < 0.3 ? 'left' : clickRatio > 0.7 ? 'right' : 'center';
    const now = Date.now();

    if (now - lastTapRef.current.time < 280 && lastTapRef.current.side === side && side !== 'center') {
      skipTime(side === 'left' ? -10 : 10);
      lastTapRef.current = { time: 0, side: 'center' };
      return;
    }

    lastTapRef.current = { time: now, side };
    setShowSettingsMenu(false);

    const revealedByHoverJustNow = now - revealedByPointerMoveAtRef.current < 350;
    const nextShow = resolveStageTapShowControls({
      controlsVisibleBeforeTap: controlsVisibleBeforePointerDownRef.current,
      revealedByHoverJustNow,
    });

    setShowControls(nextShow);
    if (nextShow) {
      scheduleHideControls(isPlaying);
    } else if (controlsTimeoutRef.current) {
      clearTimeout(controlsTimeoutRef.current);
      controlsTimeoutRef.current = null;
    }
  };

  const handleCopyLink = () => {
    const target = rawCandidateUrl || safeExternalPlayerUrl;
    if (!target) return;
    navigator.clipboard
      ?.writeText(target)
      .then(() => {
        setCopiedLink(true);
        flashToast('Stream link copied');
        setTimeout(() => setCopiedLink(false), 2000);
      })
      .catch(() => setCopiedLink(false));
  };

  const formatSeconds = (sec: number) => {
    if (!Number.isFinite(sec) || sec < 0) return '0:00';
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = Math.floor(sec % 60);
    if (h > 0) return `${h}:${m < 10 ? '0' : ''}${m}:${s < 10 ? '0' : ''}${s}`;
    return `${m}:${s < 10 ? '0' : ''}${s}`;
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
    flashToast(nextDrm ? 'DRM settings applied' : 'DRM cleared');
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
    flashToast('DRM settings cleared');
  };

  const progressPercent = duration > 0 ? Math.min(100, Math.max(0, (currentTime / duration) * 100)) : 0;
  const controlsVisible = shouldKeepPlayerControlsVisible({
    showControls,
    isPlaying,
    playbackStatus,
    showSettingsMenu,
    showQueue,
    showDrmPanel,
    isSeeking,
    isControlBarHovered,
  });

  const handleControlBarEnter = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'mouse') return;
    isControlBarHoveredRef.current = true;
    setIsControlBarHovered(true);
    revealControls();
  };

  const handleControlBarLeave = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'mouse') return;
    isControlBarHoveredRef.current = false;
    setIsControlBarHovered(false);
  };

  return (
    <div
      className={`fixed inset-0 z-50 bg-[#050810]/95 backdrop-blur-xl flex items-center justify-center ${
        isFullscreen ? 'p-0' : 'p-0 sm:p-4 lg:p-6'
      }`}
      role="dialog"
      aria-modal="true"
      aria-label={`Playing ${media.title}`}
    >
      <div
        ref={containerRef}
        id="player-container"
        style={rotatedStageStyle}
        onPointerMove={(e) => {
          if (e.pointerType !== 'mouse') return;
          if (!controlsVisible) {
            revealedByPointerMoveAtRef.current = Date.now();
          }
          revealControls();
        }}
        className={`relative bg-[#090f1d] overflow-hidden flex flex-col transition-all duration-200 ${
          isRotatedLandscape
            ? 'rounded-none border-0 shadow-none'
            : isFullscreen
            ? 'w-screen h-[100dvh] rounded-none border-0 shadow-none'
            : 'w-full max-w-5xl sm:rounded-2xl border-0 sm:border border-white/10 shadow-2xl max-h-[100dvh] sm:max-h-[94dvh]'
        }`}
      >
        {/* Main Unified Cinema Stage */}
        <div
          className={`relative bg-black flex items-center justify-center overflow-hidden select-none ${
            isFullscreen
              ? 'flex-1 w-full h-full'
              : 'w-full aspect-video min-h-[230px] sm:min-h-[380px] max-h-[76dvh]'
          }`}
        >
          {isResolving || isRefreshingLink ? (
            <div className="flex flex-col items-center justify-center gap-3 p-8 text-center">
              <Loader2 className="w-9 h-9 text-[#3b9eff] animate-spin" />
              <div className="space-y-1">
                <p className="text-sm font-semibold text-white">Finding playable stream...</p>
                <p className="text-xs text-slate-400">Checking MP4, HLS, MKV, and mirror links</p>
              </div>
              <button
                type="button"
                onClick={handleClose}
                aria-label="Close player"
                className="absolute top-3 right-3 w-9 h-9 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          ) : useNativePlayer ? (
            <div className="relative w-full h-full flex flex-col items-center justify-center p-6 text-center space-y-4 bg-[#0b1220]">
              <button
                type="button"
                onClick={handleClose}
                aria-label="Close player"
                className="absolute top-3 right-3 w-9 h-9 rounded-full bg-white/[0.08] hover:bg-white/[0.18] text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
              {safePosterUrl && (
                <img
                  src={safePosterUrl}
                  alt={media.title}
                  referrerPolicy="no-referrer"
                  className="w-48 h-28 object-cover rounded-xl border border-white/10 shadow-lg opacity-85"
                />
              )}
              <div className="space-y-1 max-w-md">
                <p className="text-sm font-semibold text-white flex items-center justify-center gap-2">
                  <Tv className="w-4 h-4 text-[#6db5ff]" />
                  <span>
                    {nativeStatus === 'launching'
                      ? 'Opening Native Player...'
                      : nativeStatus === 'active'
                      ? 'Playing in Native ExoPlayer'
                      : nativeStatus === 'ended'
                      ? 'Episode finished'
                      : nativeStatus === 'error'
                      ? 'Native player error'
                      : 'Native Player Ready'}
                  </span>
                </p>
                <p className="text-xs text-slate-400">
                  {nativeErrorMsg || 'Hardware-accelerated player with auto-rotate & fullscreen controls.'}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  onClick={() => setNativeLaunchNonce((n) => n + 1)}
                  className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 fill-white" />
                  <span>Play in Native Player</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleSwitchPlayerEngine('web')}
                  className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-slate-100 text-xs font-semibold transition cursor-pointer"
                >
                  Use Web Player
                </button>
                {externalIntentUrl && (
                  <a
                    href={externalIntentUrl}
                    className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-slate-100 text-xs font-semibold inline-flex items-center gap-1.5 transition"
                  >
                    <span>VLC / MX</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
            </div>
          ) : isExternalPlayer ? (
            <div className="relative w-full h-full flex flex-col items-center justify-center p-6 text-center space-y-4 bg-[#0b1220]">
              <button
                type="button"
                onClick={handleClose}
                aria-label="Close player"
                className="absolute top-3 right-3 w-9 h-9 rounded-full bg-white/[0.08] hover:bg-white/[0.18] text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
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
                  Hosted externally ({media.artistOrCreator || 'external embed'}).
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
              <button
                type="button"
                onClick={handleClose}
                aria-label="Close player"
                className="absolute top-3 right-3 w-9 h-9 rounded-full bg-white/[0.08] hover:bg-white/[0.18] text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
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
                  {playbackErrorMsg || 'This page loads its video URL dynamically.'}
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
            <div className="relative w-full h-full flex flex-col items-center justify-center p-6 bg-gradient-to-b from-[#0f1829] to-[#070b14] text-center space-y-5">
              <button
                type="button"
                onClick={handleClose}
                aria-label="Close player"
                className="absolute top-3 right-3 w-9 h-9 rounded-full bg-white/[0.08] hover:bg-white/[0.18] text-white flex items-center justify-center cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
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
                  controls
                  playsInline
                  onCanPlay={() => setPlaybackStatus('ready')}
                  onPlay={() => setIsPlaying(true)}
                  onPause={() => setIsPlaying(false)}
                  onTimeUpdate={handleTimeUpdate}
                  onEnded={() => setIsPlaying(false)}
                  onError={handleAudioElementError}
                  className="w-full max-w-md"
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
                key={`${media.id}-${activeEngine}-${isTranscodeStream ? transcodeStartOffset : activeStreamUrl}-${retryNonce}`}
                src={isHlsStream || useShakaEngine || isMpegTsStream ? undefined : activeStreamUrl}
                poster={safePosterUrl || undefined}
                playsInline
                preload="metadata"
                onLoadStart={() => setPlaybackStatus((prev) => (prev === 'retrying' ? 'retrying' : 'loading'))}
                onWaiting={() => setPlaybackStatus('loading')}
                onCanPlay={() => {
                  setPlaybackStatus('ready');
                  setPlaybackErrorMsg(null);
                }}
                onCanPlayThrough={() => {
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
                onPlaying={() => {
                  setIsPlaying(true);
                  setHasStartedPlayback(true);
                  setPlaybackStatus('ready');
                  setPlaybackErrorMsg(null);
                }}
                onPause={() => setIsPlaying(false)}
                onVolumeChange={() => {
                  const el = videoRef.current;
                  if (!el) return;
                  if (el.volume > 0) lastNonZeroVolumeRef.current = el.volume;
                  setVolume(el.volume);
                  setIsMuted(el.muted);
                }}
                onTimeUpdate={handleTimeUpdate}
                onEnded={() => {
                  setIsPlaying(false);
                  if (seriesContext.nextEpisode) {
                    onSelectFromPlaylist(seriesContext.nextEpisode);
                  } else {
                    revealControls();
                  }
                }}
                onError={handleVideoElementError}
                className={`w-full h-full ${videoFit === 'cover' ? 'object-cover' : 'object-contain'}`}
              />

              {/* Single-tap toggle / double-tap seek layer */}
              {playbackStatus !== 'error' && (
                <div
                  data-testid="player-stage-surface"
                  onPointerDown={handleVideoStagePointerDown}
                  onClick={handleVideoStageClick}
                  className="absolute inset-0 z-10 cursor-pointer"
                />
              )}

              {/* Double-tap visual hint (-10s / +10s) */}
              {seekGestureHint && (
                <div
                  className={`pointer-events-none absolute top-1/2 -translate-y-1/2 z-20 px-4 py-2 rounded-full bg-black/75 border border-white/15 text-sm font-bold text-white tabular-nums ${
                    seekGestureHint.side === 'left' ? 'left-8' : 'right-8'
                  }`}
                >
                  {seekGestureHint.text}
                </div>
              )}

              {/* Non-blocking Loading / Rebuffering Indicator */}
              {(playbackStatus === 'loading' || playbackStatus === 'retrying') && (
                <div
                  className={`pointer-events-none absolute inset-x-0 z-[15] flex justify-center ${
                    hasStartedPlayback ? 'top-14' : 'inset-0 items-center bg-black/35'
                  }`}
                >
                  <div className="px-3.5 py-2 rounded-xl bg-[#090f1d]/90 border border-white/10 flex items-center gap-2 text-xs font-medium text-white shadow-lg">
                    <Loader2 className="w-3.5 h-3.5 text-[#3b9eff] animate-spin" />
                    <span>
                      {playbackStatus === 'retrying'
                        ? 'Reconnecting stream...'
                        : hasStartedPlayback
                        ? 'Buffering...'
                        : 'Loading video...'}
                    </span>
                  </div>
                </div>
              )}

              {/* Quiet Toast */}
              {toastMsg && playbackStatus !== 'error' && (
                <div className="pointer-events-none absolute top-14 left-1/2 -translate-x-1/2 z-30 px-3 py-1 rounded-full bg-black/75 border border-white/15 text-xs font-medium text-white whitespace-nowrap">
                  {toastMsg}
                </div>
              )}

              {/* Screen Lock Minimal Unlock Chip */}
              {isControlsLocked && playbackStatus !== 'error' && (
                <div
                  className={`absolute top-3 left-1/2 -translate-x-1/2 z-30 transition-opacity duration-200 ${
                    showControls ? 'opacity-100' : 'opacity-0 pointer-events-none'
                  }`}
                >
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      setIsControlsLocked(false);
                      revealControls();
                    }}
                    className="h-9 px-3.5 rounded-full bg-black/80 border border-white/20 text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Lock className="w-3.5 h-3.5 text-[#6db5ff]" />
                    <span>Screen Locked · Tap to Unlock</span>
                  </button>
                </div>
              )}

              {/* Clean Auto-Hiding Cinema Overlay Controls (Top + Center + Bottom) */}
              {!isControlsLocked && playbackStatus !== 'error' && (
                <div
                  data-testid="player-controls-overlay"
                  data-controls-visible={controlsVisible ? 'true' : 'false'}
                  className={`absolute inset-0 z-20 pointer-events-none flex flex-col justify-between transition-opacity duration-200 ${
                    controlsVisible ? 'opacity-100' : 'opacity-0'
                  }`}
                >
                  {/* Top Overlay Header */}
                  <div
                    onPointerEnter={handleControlBarEnter}
                    onPointerLeave={handleControlBarLeave}
                    onPointerDownCapture={revealControls}
                    className={`bg-gradient-to-b from-black/85 via-black/45 to-transparent px-3 sm:px-4 pt-3 pb-6 flex items-center justify-between gap-2 ${
                      controlsVisible ? 'pointer-events-auto' : 'pointer-events-none'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      {isFullscreen && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleToggleFullscreen();
                          }}
                          aria-label="Exit fullscreen"
                          className="w-9 h-9 rounded-full bg-black/45 hover:bg-black/75 text-white flex items-center justify-center shrink-0 cursor-pointer transition"
                        >
                          <Minimize2 className="w-4 h-4" />
                        </button>
                      )}
                      <div className="min-w-0">
                        <h3 className="font-display text-white font-bold text-sm sm:text-base truncate leading-tight">
                          {media.title}
                        </h3>
                        {(media.episodeLabel || media.siteCategory || media.category) && (
                          <p className="text-[11px] text-slate-300 truncate tabular-nums">
                            {[media.episodeLabel, media.siteCategory || media.category].filter(Boolean).join(' · ')}
                          </p>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {isFullscreen && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setIsControlsLocked(true);
                            setShowControls(true);
                          }}
                          title="Lock screen controls"
                          aria-label="Lock screen controls"
                          className="w-9 h-9 rounded-full bg-black/45 hover:bg-black/75 text-slate-200 hover:text-white flex items-center justify-center cursor-pointer transition"
                        >
                          <Unlock className="w-4 h-4" />
                        </button>
                      )}

                      {(seriesContext.isSeries || playlist.length > 1) && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setShowSettingsMenu(false);
                            setShowDrmPanel(false);
                            setShowQueue((prev) => !prev);
                          }}
                          title={seriesContext.isSeries ? 'Episodes' : 'Up Next'}
                          aria-label="Toggle episodes list"
                          className={`h-9 px-3 rounded-full text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer ${
                            showQueue ? 'bg-[#1d7bf5] text-white' : 'bg-black/45 hover:bg-black/75 text-white'
                          }`}
                        >
                          {seriesContext.isSeries ? <Layers className="w-3.5 h-3.5" /> : <ListMusic className="w-3.5 h-3.5" />}
                          <span className="hidden sm:inline">
                            {seriesContext.isSeries ? `Episodes (${seriesContext.episodes.length})` : 'Queue'}
                          </span>
                        </button>
                      )}

                      {/* Unified Settings Popover Trigger */}
                      <div className="relative" ref={settingsMenuRef}>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setShowQueue(false);
                            setShowSettingsMenu((prev) => !prev);
                          }}
                          aria-label="Player settings"
                          aria-expanded={showSettingsMenu}
                          className={`h-9 px-2.5 sm:px-3 rounded-full text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer ${
                            showSettingsMenu ? 'bg-[#1d7bf5] text-white' : 'bg-black/45 hover:bg-black/75 text-white'
                          }`}
                        >
                          <Settings className="w-4 h-4" />
                          {activeQualityBadge !== 'Auto' && (
                            <span className="hidden sm:inline tabular-nums">{activeQualityBadge}</span>
                          )}
                        </button>

                        {showSettingsMenu && (
                          <div
                            onClick={(e) => e.stopPropagation()}
                            className={`absolute right-0 top-11 w-72 overflow-y-auto rounded-2xl bg-[#0d1422]/95 backdrop-blur-xl border border-white/15 shadow-2xl p-3 space-y-3 z-50 text-xs ${
                              isRotatedLandscape ? 'max-h-[calc(100vw-4.5rem)]' : 'max-h-[72dvh]'
                            }`}
                          >
                            {/* Quality */}
                            {qualityOptions.length > 0 && (
                              <div className="space-y-1.5">
                                <p className="text-[11px] font-semibold text-slate-400">Quality</p>
                                <div className="grid grid-cols-3 gap-1.5">
                                  {qualityOptions.map((opt) => {
                                    const selected = activeQualityOption?.tier === opt.tier;
                                    return (
                                      <button
                                        key={opt.tier}
                                        type="button"
                                        onClick={() => handleSelectQuality(opt)}
                                        className={`h-8 px-2 rounded-lg text-[11px] font-semibold truncate transition cursor-pointer ${
                                          selected
                                            ? 'bg-[#1d7bf5] text-white'
                                            : opt.available
                                            ? 'bg-white/[0.08] hover:bg-white/[0.15] text-slate-200'
                                            : 'bg-white/[0.03] text-slate-500'
                                        }`}
                                      >
                                        {opt.shortLabel}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>
                            )}

                            {/* Playback Speed */}
                            <div className="space-y-1.5 border-t border-white/[0.08] pt-2.5">
                              <p className="text-[11px] font-semibold text-slate-400">Playback Speed</p>
                              <div className="grid grid-cols-6 gap-1">
                                {[0.5, 0.75, 1, 1.25, 1.5, 2].map((rate) => (
                                  <button
                                    key={rate}
                                    type="button"
                                    onClick={() => {
                                      setPlaybackRate(rate);
                                      flashToast(`Speed: ${rate}x`);
                                    }}
                                    className={`h-7 rounded-md text-[11px] font-semibold tabular-nums transition cursor-pointer ${
                                      playbackRate === rate
                                        ? 'bg-[#1d7bf5] text-white'
                                        : 'bg-white/[0.08] hover:bg-white/[0.15] text-slate-200'
                                    }`}
                                  >
                                    {rate}x
                                  </button>
                                ))}
                              </div>
                            </div>

                            {/* Screen & Rotation */}
                            <div className="space-y-1.5 border-t border-white/[0.08] pt-2.5">
                              <p className="text-[11px] font-semibold text-slate-400">Screen &amp; Rotation</p>
                              <div className="grid grid-cols-2 gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => {
                                    const next = !autoRotateEnabled;
                                    setAutoRotateEnabled(next);
                                    saveStoredAutoRotate(next);
                                    flashToast(`Auto-Rotate ${next ? 'On' : 'Off'}`);
                                  }}
                                  className={`h-8 px-2.5 rounded-lg text-[11px] font-semibold flex items-center justify-between cursor-pointer ${
                                    autoRotateEnabled
                                      ? 'bg-[#1d7bf5]/20 border border-[#1d7bf5]/60 text-white'
                                      : 'bg-white/[0.06] border border-white/10 text-slate-300'
                                  }`}
                                >
                                  <span>Auto-Rotate</span>
                                  <span>{autoRotateEnabled ? 'On' : 'Off'}</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    const next: VideoFitMode = videoFit === 'contain' ? 'cover' : 'contain';
                                    setVideoFit(next);
                                    saveStoredVideoFit(next);
                                    flashToast(next === 'cover' ? 'Fill Screen' : 'Fit Video');
                                  }}
                                  className="h-8 px-2.5 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] border border-white/10 text-[11px] font-semibold text-slate-200 flex items-center justify-between cursor-pointer"
                                >
                                  <span>Zoom</span>
                                  <span>{videoFit === 'cover' ? 'Fill' : 'Fit'}</span>
                                </button>
                              </div>
                            </div>

                            {/* Playback Engine (Auto / HLS / MPEG-TS / Compatibility Mode) */}
                            {!hasDrmLock && (
                              <div className="space-y-1.5 border-t border-white/[0.08] pt-2.5">
                                <p className="text-[11px] font-semibold text-slate-400">Video Engine</p>
                                <div className="grid grid-cols-3 gap-1">
                                  {(
                                    [
                                      { id: null, label: 'Auto' },
                                      { id: 'html5', label: 'HTML5' },
                                      { id: 'hls', label: 'HLS' },
                                      { id: 'mpegts', label: 'TS / FLV' },
                                      ...(canUseMediaTranscode() && !detectedIsHls && !detectedIsDash
                                        ? [{ id: 'transcode' as PlaybackEngineKind, label: 'Compat' }]
                                        : []),
                                    ] as Array<{ id: PlaybackEngineKind | null; label: string }>
                                  ).map((eng) => {
                                    const selected = eng.id === null ? engineOverride === null : engineOverride === eng.id;
                                    return (
                                      <button
                                        key={eng.label}
                                        type="button"
                                        onClick={() => {
                                          const el = videoRef.current;
                                          const cur =
                                            (el && Number.isFinite(el.currentTime) ? el.currentTime : 0) +
                                            (activeEngine === 'transcode' ? transcodeStartOffset : 0);
                                          setShowSettingsMenu(false);
                                          setPlaybackErrorMsg(null);
                                          setErrorIsRemoteOrExpired(false);
                                          setPlaybackStatus('loading');
                                          if (eng.id === 'transcode') {
                                            setTranscodeStartOffset(Math.max(0, Math.floor(cur)));
                                            setUseProxy(false);
                                            pendingSeekRef.current = null;
                                          } else {
                                            if (cur > 1) pendingSeekRef.current = { time: cur, resumePlay: true };
                                            setTranscodeStartOffset(0);
                                            if (eng.id === 'hls' || eng.id === 'mpegts') setUseProxy(canUseMediaProxy());
                                          }
                                          setEngineOverride(eng.id);
                                          flashToast(`Engine: ${eng.label}`);
                                        }}
                                        className={`h-7 px-1.5 rounded-md text-[11px] font-semibold truncate transition cursor-pointer ${
                                          selected
                                            ? 'bg-[#1d7bf5] text-white'
                                            : 'bg-white/[0.08] hover:bg-white/[0.15] text-slate-200'
                                        }`}
                                      >
                                        {eng.label}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>
                            )}

                            {/* Extra Tools */}
                            <div className="space-y-1 border-t border-white/[0.08] pt-2.5">
                              <button
                                type="button"
                                onClick={() => {
                                  setShowSettingsMenu(false);
                                  setShowDrmPanel(true);
                                }}
                                className="w-full h-8 px-2.5 rounded-lg hover:bg-white/[0.08] text-slate-200 flex items-center justify-between cursor-pointer"
                              >
                                <span className="inline-flex items-center gap-2">
                                  <KeyRound className="w-3.5 h-3.5 text-[#6db5ff]" />
                                  <span>DRM &amp; License</span>
                                </span>
                                <span className="text-[11px] text-slate-400">{drmBadgeText || 'Off'}</span>
                              </button>
                              <button
                                type="button"
                                onClick={handleCopyLink}
                                className="w-full h-8 px-2.5 rounded-lg hover:bg-white/[0.08] text-slate-200 flex items-center justify-between cursor-pointer"
                              >
                                <span className="inline-flex items-center gap-2">
                                  {copiedLink ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Share2 className="w-3.5 h-3.5 text-[#6db5ff]" />}
                                  <span>Copy Stream URL</span>
                                </span>
                              </button>
                              {isNativeAndroid && !hasDrmLock && (
                                <button
                                  type="button"
                                  onClick={() => handleSwitchPlayerEngine('native')}
                                  className="w-full h-8 px-2.5 rounded-lg hover:bg-white/[0.08] text-slate-200 flex items-center justify-between cursor-pointer"
                                >
                                  <span className="inline-flex items-center gap-2">
                                    <Tv className="w-3.5 h-3.5 text-[#6db5ff]" />
                                    <span>Open in Native ExoPlayer</span>
                                  </span>
                                </button>
                              )}
                            </div>
                          </div>
                        )}
                      </div>

                      {!isFullscreen && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleClose();
                          }}
                          aria-label="Close player"
                          className="w-9 h-9 rounded-full bg-black/45 hover:bg-black/75 text-white flex items-center justify-center cursor-pointer transition"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Center Clean Touch Playback Controls (remain accessible while buffering mid-playback) */}
                  {(hasStartedPlayback || (playbackStatus !== 'loading' && playbackStatus !== 'retrying')) && (
                    <div className="flex items-center justify-center pointer-events-none">
                      <div
                        onPointerEnter={handleControlBarEnter}
                        onPointerLeave={handleControlBarLeave}
                        onPointerDownCapture={revealControls}
                        className={`inline-flex items-center justify-center gap-4 sm:gap-7 ${
                          controlsVisible ? 'pointer-events-auto' : 'pointer-events-none'
                        }`}
                      >
                      {seriesContext.prevEpisode && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectFromPlaylist(seriesContext.prevEpisode!);
                          }}
                          aria-label="Previous episode"
                          title={seriesContext.prevEpisode.episodeLabel || 'Previous Episode'}
                          className="w-10 h-10 rounded-full bg-black/55 hover:bg-black/80 text-white flex items-center justify-center cursor-pointer transition"
                        >
                          <SkipBack className="w-4 h-4" />
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          skipTime(-10);
                        }}
                        aria-label="Rewind 10 seconds"
                        className="w-11 h-11 rounded-full bg-black/55 hover:bg-black/80 text-white flex items-center justify-center cursor-pointer transition"
                      >
                        <RotateCcw className="w-5 h-5" />
                      </button>

                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          togglePlay();
                        }}
                        aria-label={isPlaying ? 'Pause playback' : 'Start playback'}
                        className="w-14 h-14 sm:w-16 sm:h-16 rounded-full bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white flex items-center justify-center shadow-2xl cursor-pointer transition"
                      >
                        {isPlaying ? <Pause className="w-7 h-7 fill-white" /> : <Play className="w-7 h-7 fill-white ml-0.5" />}
                      </button>

                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          skipTime(10);
                        }}
                        aria-label="Forward 10 seconds"
                        className="w-11 h-11 rounded-full bg-black/55 hover:bg-black/80 text-white flex items-center justify-center cursor-pointer transition"
                      >
                        <RotateCw className="w-5 h-5" />
                      </button>

                      {seriesContext.nextEpisode && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectFromPlaylist(seriesContext.nextEpisode!);
                          }}
                          aria-label="Next episode"
                          title={seriesContext.nextEpisode.episodeLabel || 'Next Episode'}
                          className="w-10 h-10 rounded-full bg-black/55 hover:bg-black/80 text-white flex items-center justify-center cursor-pointer transition"
                        >
                          <SkipForward className="w-4 h-4" />
                        </button>
                      )}
                      </div>
                    </div>
                  )}

                  {/* Bottom Gradient Control Bar */}
                  <div
                    onPointerEnter={handleControlBarEnter}
                    onPointerLeave={handleControlBarLeave}
                    onPointerDownCapture={revealControls}
                    className={`bg-gradient-to-t from-black/90 via-black/60 to-transparent px-3 sm:px-4 pb-3 pt-8 space-y-2 ${
                      controlsVisible ? 'pointer-events-auto' : 'pointer-events-none'
                    }`}
                    onClick={(e) => e.stopPropagation()}
                  >
                    {/* Coordinate-safe custom seekbar (works smoothly in normal & 90° rotated landscape) */}
                    <div className="space-y-1">
                      <div
                        ref={progressBarRef}
                        role="slider"
                        tabIndex={0}
                        aria-label="Seek timeline"
                        aria-valuemin={0}
                        aria-valuemax={Math.round(duration || 100)}
                        aria-valuenow={Math.round(currentTime)}
                        onPointerDown={(e) => {
                          e.stopPropagation();
                          isSeekingRef.current = true;
                          setIsSeeking(true);
                          revealControls();
                          (e.currentTarget as HTMLElement).setPointerCapture?.(e.pointerId);
                          seekByPointerClientCoords(e.clientX, e.clientY);
                        }}
                        onPointerMove={(e) => {
                          if (!isSeekingRef.current) return;
                          seekByPointerClientCoords(e.clientX, e.clientY);
                        }}
                        onPointerUp={() => {
                          isSeekingRef.current = false;
                          setIsSeeking(false);
                          scheduleHideControls(isPlaying);
                        }}
                        onPointerCancel={() => {
                          isSeekingRef.current = false;
                          setIsSeeking(false);
                          scheduleHideControls(isPlaying);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'ArrowLeft') {
                            e.preventDefault();
                            e.stopPropagation();
                            skipTime(-5);
                          } else if (e.key === 'ArrowRight') {
                            e.preventDefault();
                            e.stopPropagation();
                            skipTime(5);
                          } else if (e.key === 'Home') {
                            e.preventDefault();
                            e.stopPropagation();
                            const el = getActiveMediaEl();
                            if (el) {
                              el.currentTime = 0;
                              setCurrentTime(0);
                            }
                          } else if (e.key === 'End' && duration > 0) {
                            e.preventDefault();
                            e.stopPropagation();
                            const el = getActiveMediaEl();
                            if (el) {
                              el.currentTime = duration;
                              setCurrentTime(duration);
                            }
                          }
                        }}
                        className="group/bar relative h-5 flex items-center cursor-pointer touch-none"
                      >
                        <div className="w-full h-1.5 group-hover/bar:h-2 rounded-full bg-white/25 overflow-hidden transition-all">
                          <div
                            className="h-full bg-[#1d7bf5] rounded-full"
                            style={{ width: `${progressPercent}%` }}
                          />
                        </div>
                        <div
                          className="absolute w-3.5 h-3.5 rounded-full bg-white shadow-md -translate-x-1/2 pointer-events-none"
                          style={{ left: `${progressPercent}%` }}
                        />
                      </div>

                      <div className="flex items-center justify-between gap-2 text-xs text-slate-200 tabular-nums">
                        {/* Left: Play + Time + Volume */}
                        <div className="flex items-center gap-2 sm:gap-3">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              togglePlay();
                            }}
                            aria-label={isPlaying ? 'Pause' : 'Play'}
                            className="inline-flex p-1.5 rounded-lg hover:bg-white/10 text-white cursor-pointer"
                          >
                            {isPlaying ? <Pause className="w-4 h-4 fill-white" /> : <Play className="w-4 h-4 fill-white" />}
                          </button>

                          <span className="text-[11px] sm:text-xs font-medium text-slate-100">
                            {formatSeconds(currentTime)} <span className="text-slate-400">/ {formatSeconds(duration)}</span>
                          </span>

                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={toggleMute}
                              aria-label={isMuted ? 'Unmute' : 'Mute'}
                              className="p-1.5 rounded-lg hover:bg-white/10 text-slate-200 hover:text-white cursor-pointer"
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
                              className="hidden md:block w-20 h-1 bg-white/25 rounded-lg appearance-none cursor-pointer accent-[#1d7bf5]"
                            />
                          </div>
                        </div>

                        {/* Right: Fit/Fill + Rotate + Fullscreen */}
                        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => {
                              const next: VideoFitMode = videoFit === 'contain' ? 'cover' : 'contain';
                              setVideoFit(next);
                              saveStoredVideoFit(next);
                              flashToast(next === 'cover' ? 'Fill Screen' : 'Fit Video');
                            }}
                            title={videoFit === 'cover' ? 'Fit video to frame' : 'Fill screen (crop bars)'}
                            aria-label={videoFit === 'cover' ? 'Fit video' : 'Fill screen'}
                            className="h-8 px-2.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition"
                          >
                            <Expand className="w-3.5 h-3.5" />
                            <span className="hidden sm:inline">{videoFit === 'cover' ? 'Fill' : 'Fit'}</span>
                          </button>

                          <button
                            type="button"
                            onClick={() => void handleToggleRotate()}
                            title={isRotatedLandscape || isOrientationLockedNative ? 'Switch back to Portrait' : 'Rotate to Landscape'}
                            aria-label="Rotate screen"
                            className={`h-8 px-2.5 rounded-lg text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition ${
                              isRotatedLandscape || isOrientationLockedNative
                                ? 'bg-[#1d7bf5] text-white'
                                : 'bg-white/10 hover:bg-white/20 text-white'
                            }`}
                          >
                            <RotateCw className="w-3.5 h-3.5" />
                            <span>{isRotatedLandscape || isOrientationLockedNative ? 'Portrait' : 'Rotate'}</span>
                          </button>

                          <button
                            type="button"
                            onClick={() => void handleToggleFullscreen()}
                            title={isFullscreen ? 'Exit Fullscreen (F)' : 'Fullscreen (F)'}
                            aria-label={isFullscreen ? 'Exit fullscreen' : 'Enter fullscreen'}
                            className={`h-8 px-2.5 sm:px-3 rounded-lg text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer transition ${
                              isFullscreen && !isRotatedLandscape && !isOrientationLockedNative
                                ? 'bg-[#1d7bf5] text-white'
                                : 'bg-white/15 hover:bg-[#1d7bf5] text-white'
                            }`}
                          >
                            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                            <span>{isFullscreen ? 'Exit' : 'Fullscreen'}</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* Honest Error Recovery Overlay */}
              {playbackStatus === 'error' && (
                <div className="absolute inset-0 z-[25] flex flex-col items-center justify-center p-4 sm:p-6 text-center bg-[#070b14]/94 space-y-3 sm:space-y-4">
                  <button
                    type="button"
                    onClick={handleClose}
                    aria-label="Close player"
                    className="absolute top-3 right-3 w-9 h-9 rounded-full bg-white/[0.08] hover:bg-white/[0.18] text-white flex items-center justify-center cursor-pointer"
                  >
                    <X className="w-4 h-4" />
                  </button>
                  <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-full bg-amber-500/15 border border-amber-400/30 flex items-center justify-center">
                    <AlertTriangle className="w-5 h-5 text-amber-300" />
                  </div>
                  <div className="space-y-1 max-w-md">
                    <p className="text-sm font-semibold text-white">
                      {errorIsRemoteOrExpired
                        ? 'Stream link unavailable or blocked'
                        : isUnsupportedFormatError
                        ? isTranscodeStream
                          ? 'Unable to play this video stream'
                          : 'Format not supported by Web browser'
                        : 'Unable to play this video stream'}
                    </p>
                    <p className="text-xs text-slate-400">
                      {errorIsRemoteOrExpired
                        ? playbackErrorMsg || 'The remote server blocked playback or returned a webpage instead of video.'
                        : isUnsupportedFormatError
                        ? isTranscodeStream
                          ? 'Compatibility Mode could not read this stream (the remote link may be broken or blocked). Try Re-fetch Link or VLC / MX Player.'
                          : 'This format could not be decoded natively. Try Compatibility Mode, Native ExoPlayer, or VLC / MX Player.'
                        : playbackErrorMsg || 'The remote host blocked playback or returned an unsupported stream.'}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    {!errorIsRemoteOrExpired &&
                      canUseMediaTranscode() &&
                      !hasDrmLock &&
                      !detectedIsHls &&
                      !detectedIsDash &&
                      activeEngine !== 'transcode' && (
                        <button
                          type="button"
                          onClick={() => {
                            const el = videoRef.current;
                            const cur = el && Number.isFinite(el.currentTime) ? el.currentTime : 0;
                            setTranscodeStartOffset(Math.max(0, Math.floor(cur)));
                            setEngineOverride('transcode');
                            setUseProxy(false);
                            setErrorIsRemoteOrExpired(false);
                            setPlaybackStatus('retrying');
                            setPlaybackErrorMsg(null);
                            flashToast('Starting Compatibility Mode...');
                          }}
                          className="h-9 px-3.5 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition cursor-pointer"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          Compatibility Mode
                        </button>
                      )}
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
                          !isNativeAndroid && errorIsRemoteOrExpired === false && !canUseMediaTranscode()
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
                    {!useProxy && canUseMediaProxy() && activeEngine !== 'transcode' && (
                      <button
                        type="button"
                        onClick={() => {
                          setUseProxy(true);
                          setPlaybackStatus('retrying');
                          setPlaybackErrorMsg(null);
                          setErrorIsRemoteOrExpired(false);
                        }}
                        className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-white text-xs font-semibold transition cursor-pointer"
                      >
                        Force Proxy
                      </button>
                    )}
                    {onRefreshMedia && safeSourceUrl && (
                      <button
                        type="button"
                        onClick={handleManualRefreshLink}
                        className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.15] text-white text-xs font-semibold transition cursor-pointer"
                      >
                        Re-fetch Link
                      </button>
                    )}
                  </div>
                </div>
              )}
            </>
          ) : (
            <p className="text-xs text-amber-300 p-6">Stream URL unavailable or blocked.</p>
          )}
        </div>

        {/* Below-Player Area (Hidden in Fullscreen for 100% pure cinema viewing) */}
        {!isFullscreen && (
          <>
            {seriesContext.isSeries && seriesContext.episodes.length >= 2 && (
              <div className="shrink-0 bg-[#080d19] px-3 sm:px-4 py-2.5 border-t border-white/[0.07] space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-200 truncate">
                    {seriesContext.seriesTitle} · Episodes
                  </span>
                  <span className="text-[11px] text-slate-400 tabular-nums shrink-0">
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
                        className={`h-8 px-3 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 tabular-nums transition-colors cursor-pointer ${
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

            <div className="shrink-0 bg-[#070b14] px-3 sm:px-4 py-2 border-t border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="text-slate-200 font-medium">{media.artistOrCreator || media.sourceName || 'Verified Stream'}</span>
                <span>· {(activeCandidate?.format || media.format).toUpperCase()}</span>
                {activeQualityOption && <span>· {activeQualityOption.shortLabel}</span>}
                {drmBadgeText && <span>· {drmBadgeText}</span>}
                {isTranscodeStream && <span className="text-[#6db5ff]">· Compatible Mode</span>}
                {isMpegTsStream && <span>· MPEG-TS/FLV</span>}
                {useProxy && !isTranscodeStream && <span>· Proxied</span>}
                {hasStartedPlayback && autoRotateEnabled && <span>· Auto-Rotate On</span>}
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
          </>
        )}

        {/* DRM License Drawer */}
        {showDrmPanel && (
          <div className="absolute right-0 top-0 bottom-0 w-full sm:w-96 bg-[#090f1d] border-l border-white/10 z-50 flex flex-col shadow-2xl">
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
                    <option value="widevine">Widevine</option>
                    <option value="playready">PlayReady</option>
                    <option value="clearkey">ClearKey</option>
                    <option value="fairplay">FairPlay</option>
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
                      placeholder="kid:key or JSON"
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
                      <input
                        type="text"
                        value={drmHeaderNameInput}
                        onChange={(e) => setDrmHeaderNameInput(e.target.value)}
                        placeholder="Header name"
                        aria-label="DRM Header Name"
                        className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#1d7bf5]"
                      />
                      <input
                        type="password"
                        value={drmHeaderValueInput}
                        onChange={(e) => setDrmHeaderValueInput(e.target.value)}
                        placeholder="Header value"
                        aria-label="DRM Header Value"
                        className="w-full h-9 rounded-lg bg-[#070b14] border border-white/15 px-2.5 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#1d7bf5]"
                      />
                    </div>

                    <label className="flex items-center gap-2 pt-1 text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={drmProxyToggle}
                        onChange={(e) => setDrmProxyToggle(e.target.checked)}
                        className="rounded border-white/20 bg-[#070b14] accent-[#1d7bf5]"
                      />
                      <span>Route license challenge via server proxy</span>
                    </label>
                  </>
                )}

                {drmFormError && <p className="text-[11px] text-amber-300">{drmFormError}</p>}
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

        {/* Episodes / Queue Slide-over Drawer */}
        {showQueue && (
          <div className="absolute right-0 top-0 bottom-0 w-full sm:w-80 bg-[#090f1d] border-l border-white/10 z-50 flex flex-col shadow-2xl">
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
