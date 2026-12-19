import React, { useEffect, useRef, useState } from 'react';
import { ExternalLink, Play } from 'lucide-react';
import { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from '../utils/safeUrl.ts';
import { buildImageProxyUrl, canUseImageProxy } from '../utils/apiClient.ts';

interface VideoPreviewSurfaceProps {
  item: MediaItem;
  isActive: boolean;
  isExternal: boolean;
  showDesktopPlayOverlay?: boolean;
}

/**
 * Renders a video poster image (with automatic proxy fallback on hotlink errors) and securely mounts
 * a muted, looped inline <video> preview ONLY while this card is actively hovered (desktop) or swiped into focus (mobile).
 */
export const VideoPreviewSurface: React.FC<VideoPreviewSurfaceProps> = ({
  item,
  isActive,
  isExternal,
  showDesktopPlayOverlay = true,
}) => {
  const [imgFailed, setImgFailed] = useState(false);
  const [useProxyThumb, setUseProxyThumb] = useState(false);
  const [videoReady, setVideoReady] = useState(false);
  const [videoFailed, setVideoFailed] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);

  const safeThumb = getSafeMediaUrl(item.thumbnail);
  const thumbReferer = item.sourceUrl || item.detailPageUrl;
  const activeThumbSrc = safeThumb
    ? useProxyThumb && canUseImageProxy()
      ? buildImageProxyUrl(safeThumb, thumbReferer)
      : safeThumb
    : '';
  const safePreviewUrl = getSafePreviewVideoUrl(item);
  const shouldPlayPreview = isActive && Boolean(safePreviewUrl) && !videoFailed;

  useEffect(() => {
    setImgFailed(false);
    setUseProxyThumb(false);
  }, [safeThumb, item.id]);

  useEffect(() => {
    if (!shouldPlayPreview) {
      setVideoReady(false);
      return;
    }
    const el = videoRef.current;
    if (el) {
      el.muted = true;
      const playPromise = el.play();
      if (playPromise && typeof playPromise.catch === 'function') {
        playPromise.catch(() => {
          // Silently keep poster if browser blocks autoplay
        });
      }
    }
  }, [shouldPlayPreview, safePreviewUrl]);

  useEffect(() => {
    setVideoFailed(false);
    setVideoReady(false);
  }, [safePreviewUrl]);

  const handleThumbError = () => {
    if (!useProxyThumb && safeThumb && canUseImageProxy()) {
      setUseProxyThumb(true);
    } else {
      setImgFailed(true);
    }
  };

  return (
    <div className="relative aspect-video w-full rounded-xl overflow-hidden bg-[#11192a] ring-1 ring-white/[0.06] group-hover:ring-white/30 transition-all duration-200">
      {activeThumbSrc && !imgFailed ? (
        <img
          src={activeThumbSrc}
          alt={item.title}
          referrerPolicy="no-referrer"
          loading="lazy"
          onError={handleThumbError}
          className={`w-full h-full object-cover transition-transform duration-300 ${
            shouldPlayPreview && videoReady ? 'scale-[1.03]' : 'group-hover:scale-[1.04]'
          }`}
        />
      ) : (
        <div className="w-full h-full bg-gradient-to-br from-[#16233b] via-[#101829] to-[#0a0f1c] flex flex-col items-center justify-center p-4 text-center">
          <div className="w-10 h-10 rounded-full bg-white/[0.08] flex items-center justify-center mb-2">
            {isExternal ? (
              <ExternalLink className="w-4 h-4 text-[#6db5ff]" />
            ) : (
              <Play className="w-4 h-4 text-white fill-white ml-0.5" />
            )}
          </div>
          <span className="text-xs font-medium text-slate-300 line-clamp-2 max-w-[90%]">
            {item.title}
          </span>
        </div>
      )}

      {/* Muted, looped inline video preview — mounted strictly when active */}
      {shouldPlayPreview && (
        <video
          ref={videoRef}
          src={safePreviewUrl}
          poster={activeThumbSrc && !imgFailed ? activeThumbSrc : undefined}
          muted
          playsInline
          loop
          autoPlay
          preload="metadata"
          disableRemotePlayback
          controlsList="nodownload noremoteplayback"
          onCanPlay={() => setVideoReady(true)}
          onError={() => {
            setVideoFailed(true);
            setVideoReady(false);
          }}
          className={`absolute inset-0 w-full h-full object-cover transition-opacity duration-300 pointer-events-none ${
            videoReady ? 'opacity-100' : 'opacity-0'
          }`}
        />
      )}

      {/* Subtle loading bar along bottom edge while preview clip buffers */}
      {shouldPlayPreview && !videoReady && (
        <div className="absolute bottom-0 inset-x-0 h-[2px] bg-white/15 overflow-hidden pointer-events-none">
          <div className="h-full w-1/2 bg-[#3b9eff] animate-pulse" />
        </div>
      )}

      {/* Subtle Bottom Contrast Scrim on Hover or Active Preview */}
      <div
        className={`absolute inset-0 bg-gradient-to-t from-black/75 via-transparent to-transparent transition-opacity duration-200 pointer-events-none ${
          shouldPlayPreview && videoReady ? 'opacity-70' : 'opacity-0 group-hover:opacity-100'
        }`}
      />

      {/* Quiet Live Preview Indicator (text-only dot, no pill clutter) */}
      {shouldPlayPreview && videoReady && (
        <div className="absolute bottom-2 left-2.5 z-10 flex items-center gap-1.5 text-[11px] font-medium text-white drop-shadow pointer-events-none">
          <span className="w-1.5 h-1.5 rounded-full bg-[#3b9eff] animate-pulse" aria-hidden="true" />
          Preview
        </div>
      )}

      {/* Center Play Affordance (hover on desktop when poster image is active and preview isn't already playing) */}
      {showDesktopPlayOverlay && Boolean(activeThumbSrc && !imgFailed) && !(shouldPlayPreview && videoReady) && (
        <div className="hidden sm:flex absolute inset-0 items-center justify-center opacity-0 group-hover:opacity-100 transition-opacity duration-200 pointer-events-none">
          <div className="w-11 h-11 rounded-full bg-white/95 text-[#070b14] flex items-center justify-center shadow-xl transform scale-90 group-hover:scale-100 transition-transform duration-200">
            {isExternal ? (
              <ExternalLink className="w-4 h-4" />
            ) : (
              <Play className="w-4 h-4 fill-[#070b14] ml-0.5" />
            )}
          </div>
        </div>
      )}
    </div>
  );
};
