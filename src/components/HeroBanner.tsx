import React, { useEffect, useState } from 'react';
import { Play, Plus, Check, Globe, Pause } from 'lucide-react';
import { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from '../utils/safeUrl.ts';
import { buildImageProxyUrl, canUseImageProxy } from '../utils/apiClient.ts';

interface HeroBannerProps {
  items: MediaItem[];
  onPlay: (item: MediaItem) => void;
  watchlistIds: Set<string>;
  onToggleWatchlist: (item: MediaItem) => void;
  onOpenSources: () => void;
}

export const HeroBanner: React.FC<HeroBannerProps> = ({
  items,
  onPlay,
  watchlistIds,
  onToggleWatchlist,
  onOpenSources,
}) => {
  const slides = items.slice(0, 5);
  const [activeIndex, setActiveIndex] = useState(0);
  const [previewEnabled, setPreviewEnabled] = useState(() => {
    if (typeof window !== 'undefined' && window.matchMedia) {
      return !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }
    return true;
  });
  const [previewReady, setPreviewReady] = useState(false);
  const [previewFailed, setPreviewFailed] = useState(false);
  const [backdropFailed, setBackdropFailed] = useState(false);
  const [useProxyBackdrop, setUseProxyBackdrop] = useState(false);

  useEffect(() => {
    setActiveIndex(0);
  }, [slides.length]);

  useEffect(() => {
    setPreviewReady(false);
    setPreviewFailed(false);
    setBackdropFailed(false);
    setUseProxyBackdrop(false);
  }, [activeIndex]);

  useEffect(() => {
    if (slides.length <= 1) return;
    const timer = setInterval(() => {
      setActiveIndex((prev) => (prev + 1) % slides.length);
    }, 8500);
    return () => clearInterval(timer);
  }, [slides.length]);

  if (slides.length === 0) return null;

  const media = slides[activeIndex] || slides[0];
  const rawBackdropSrc = getSafeMediaUrl(media.backdrop || media.thumbnail);
  const backdropReferer = media.sourceUrl || media.detailPageUrl;
  const backdropSrc = rawBackdropSrc
    ? useProxyBackdrop && canUseImageProxy()
      ? buildImageProxyUrl(rawBackdropSrc, backdropReferer)
      : rawBackdropSrc
    : '';
  const explicitPreviewUrl = media.previewVideoUrl ? getSafePreviewVideoUrl(media) : '';
  const showAmbientVideo = previewEnabled && Boolean(explicitPreviewUrl) && !previewFailed;
  const inWatchlist = watchlistIds.has(media.id);
  const isCatalog = media.sourceKind === 'catalog';
  const isExternal = media.playMode === 'external' || media.sourceKind === 'online-player';
  const safeStreamUrl = getSafeMediaUrl(media.streamUrl);

  const metaParts: string[] = [];
  if (media.siteCategory || media.category) metaParts.push(media.siteCategory || media.category);
  if (media.resolution) metaParts.push(media.resolution);
  if (media.durationFormatted && media.durationFormatted !== 'PREVIEW') metaParts.push(media.durationFormatted);
  if (media.sourceName) metaParts.push(media.sourceName);

  const handleBackdropError = () => {
    if (!useProxyBackdrop && rawBackdropSrc && canUseImageProxy()) {
      setUseProxyBackdrop(true);
    } else {
      setBackdropFailed(true);
    }
  };

  return (
    <section
      aria-label="Featured Video"
      className="relative w-full min-h-[380px] sm:min-h-[470px] lg:min-h-[540px] bg-[#070b14] flex flex-col justify-end overflow-hidden"
    >
      {/* Full-bleed Widescreen Backdrop */}
      {backdropSrc && !backdropFailed ? (
        <img
          key={backdropSrc}
          src={backdropSrc}
          alt={media.title}
          referrerPolicy="no-referrer"
          onError={handleBackdropError}
          className="absolute inset-0 w-full h-full object-cover object-center transition-opacity duration-700"
        />
      ) : (
        <div className="absolute inset-0 bg-gradient-to-br from-[#0f1c38] via-[#0a1224] to-[#070b14]" />
      )}

      {/* Optional muted ambient video preview when the featured item includes a safe preview clip */}
      {showAmbientVideo && (
        <video
          key={explicitPreviewUrl}
          src={explicitPreviewUrl}
          poster={backdropSrc || undefined}
          muted
          playsInline
          loop
          autoPlay
          preload="metadata"
          disableRemotePlayback
          controlsList="nodownload noremoteplayback"
          onCanPlay={() => setPreviewReady(true)}
          onError={() => {
            setPreviewFailed(true);
            setPreviewReady(false);
          }}
          className={`absolute inset-0 w-full h-full object-cover object-center transition-opacity duration-700 pointer-events-none ${
            previewReady ? 'opacity-100' : 'opacity-0'
          }`}
        />
      )}

      {/* Cinema Contrast Scrims (Prime Video / Hotstar style) */}
      <div className="absolute inset-0 bg-gradient-to-t from-[#070b14] via-[#070b14]/60 to-[#070b14]/25" />
      <div className="absolute inset-0 bg-gradient-to-r from-[#070b14] via-[#070b14]/75 to-transparent w-full md:w-[72%]" />

      {/* Content */}
      <div className="relative z-10 max-w-[1440px] mx-auto w-full px-4 sm:px-6 lg:px-10 pt-20 pb-8 sm:pb-12 flex flex-col md:flex-row md:items-end justify-between gap-6">
        <div className="max-w-2xl space-y-3 sm:space-y-4">
          {/* Clean Unboxed Metadata Line */}
          {metaParts.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 text-xs sm:text-sm font-medium text-slate-300">
              {metaParts.map((part, i) => (
                <React.Fragment key={`${part}-${i}`}>
                  {i > 0 && (
                    <span aria-hidden="true" className="text-slate-500">
                      ·
                    </span>
                  )}
                  <span className={i === 0 ? 'text-[#6db5ff]' : 'text-slate-200'}>
                    {part}
                  </span>
                </React.Fragment>
              ))}
            </div>
          )}

          {/* Balanced Display Title */}
          <h1 className="font-display text-3xl sm:text-4xl lg:text-5xl font-bold text-white tracking-tight leading-[1.1] [text-wrap:balance] line-clamp-2">
            {media.title}
          </h1>

          {/* Description */}
          {media.description && (
            <p className="text-sm sm:text-base text-slate-300 leading-relaxed line-clamp-2 max-w-xl">
              {media.description}
            </p>
          )}

          {/* Primary Actions */}
          <div className="flex flex-wrap items-center gap-3 pt-1">
            {isExternal && safeStreamUrl ? (
              <a
                href={safeStreamUrl}
                target="_blank"
                rel="noreferrer noopener"
                className="h-11 sm:h-12 px-6 sm:px-7 rounded-lg bg-white hover:bg-slate-200 text-[#070b14] text-sm font-bold inline-flex items-center gap-2.5 transition-colors whitespace-nowrap"
              >
                <Play className="w-4 h-4 fill-[#070b14]" />
                Watch Now
              </a>
            ) : (
              <button
                type="button"
                onClick={() => onPlay(media)}
                className="h-11 sm:h-12 px-6 sm:px-7 rounded-lg bg-white hover:bg-slate-200 text-[#070b14] text-sm font-bold inline-flex items-center gap-2.5 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Play className="w-4 h-4 fill-[#070b14]" />
                {isCatalog ? 'Find & Watch' : 'Watch Now'}
              </button>
            )}

            <button
              type="button"
              onClick={() => onToggleWatchlist(media)}
              className={`h-11 sm:h-12 px-5 rounded-lg text-sm font-semibold inline-flex items-center gap-2 transition-colors cursor-pointer whitespace-nowrap ${
                inWatchlist
                  ? 'bg-[#1d7bf5]/25 text-white border border-[#1d7bf5]/70'
                  : 'bg-white/10 hover:bg-white/15 text-white backdrop-blur-sm'
              }`}
            >
              {inWatchlist ? <Check className="w-4 h-4" /> : <Plus className="w-4 h-4" />}
              {inWatchlist ? 'In My List' : 'My List'}
            </button>

            {explicitPreviewUrl && !previewFailed && (
              <button
                type="button"
                onClick={() => setPreviewEnabled((prev) => !prev)}
                className="h-11 sm:h-12 px-4 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 text-sm font-medium inline-flex items-center gap-2 transition-colors cursor-pointer whitespace-nowrap"
              >
                {previewEnabled ? <Pause className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                {previewEnabled ? 'Pause Preview' : 'Preview'}
              </button>
            )}

            <button
              type="button"
              onClick={onOpenSources}
              className="hidden sm:inline-flex h-12 px-4 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 text-sm font-medium items-center gap-2 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Globe className="w-4 h-4" />
              Sources
            </button>
          </div>
        </div>

        {/* Minimal Carousel Slide Indicators */}
        {slides.length > 1 && (
          <div className="flex items-center gap-2 shrink-0" role="tablist" aria-label="Featured videos">
            {slides.map((s, idx) => (
              <button
                key={s.id}
                type="button"
                role="tab"
                aria-selected={idx === activeIndex}
                aria-label={`Show featured video ${idx + 1}: ${s.title}`}
                onClick={() => setActiveIndex(idx)}
                className={`h-1.5 rounded-full transition-all duration-300 cursor-pointer ${
                  idx === activeIndex ? 'w-7 bg-white' : 'w-2 bg-white/35 hover:bg-white/60'
                }`}
              />
            ))}
          </div>
        )}
      </div>
    </section>
  );
};
