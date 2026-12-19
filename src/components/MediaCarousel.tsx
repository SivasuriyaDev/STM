import React, { useEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight, Plus, Check } from 'lucide-react';
import { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from '../utils/safeUrl.ts';
import { getDrmBadgeLabel } from '../utils/drmSupport.ts';
import { VideoPreviewSurface } from './VideoPreviewSurface.tsx';

interface MediaCarouselProps {
  rowKey: string;
  title: string;
  subtitle?: string;
  items: MediaItem[];
  onPlay: (item: MediaItem) => void;
  watchlistIds: Set<string>;
  onToggleWatchlist: (item: MediaItem) => void;
  onViewAll?: () => void;
  activePreviewId: string | null;
  onActivatePreview: (id: string | null) => void;
}

const VideoPosterCard: React.FC<{
  previewKey: string;
  item: MediaItem;
  inWatchlist: boolean;
  isPreviewActive: boolean;
  onActivatePreview: (id: string | null) => void;
  onPlay: (item: MediaItem) => void;
  onToggleWatchlist: (item: MediaItem) => void;
}> = ({
  previewKey,
  item,
  inWatchlist,
  isPreviewActive,
  onActivatePreview,
  onPlay,
  onToggleWatchlist,
}) => {
  const hoverTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const safeStreamUrl = getSafeMediaUrl(item.streamUrl);
  const hasPreviewVideo = Boolean(getSafePreviewVideoUrl(item));
  const isCatalog = item.sourceKind === 'catalog';
  const isExternal = item.playMode === 'external' || item.sourceKind === 'online-player';

  const linkAttached = !isCatalog || Boolean(item.playLinkAttached);
  const typeLabel = isExternal
    ? 'Stream Link'
    : isCatalog
    ? (hasPreviewVideo ? 'Preview Title' : 'Video Title')
    : item.format.toUpperCase();
  const metaParts: string[] = [];
  if (item.episodeLabel) metaParts.push(item.episodeLabel);
  metaParts.push(typeLabel);
  const drmLabel = getDrmBadgeLabel(item.drm);
  if (drmLabel) metaParts.push(drmLabel);
  if (item.resolution && item.resolution !== 'HD') metaParts.push(item.resolution);
  if (item.durationFormatted && item.durationFormatted !== 'PREVIEW' && item.durationFormatted !== 'STREAM' && item.durationFormatted !== 'MP4') {
    metaParts.push(item.durationFormatted);
  }
  if (!isExternal && linkAttached) {
    metaParts.push(hasPreviewVideo ? 'Play & Preview' : 'Play Link Ready');
  } else if (isCatalog) {
    metaParts.push('Find Play Link');
  } else if (item.sourceName) {
    metaParts.push(item.sourceName);
  }

  useEffect(() => {
    return () => {
      if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current);
    };
  }, []);

  const handleMouseEnter = () => {
    if (!hasPreviewVideo) return;
    if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current);
    hoverTimerRef.current = setTimeout(() => {
      onActivatePreview(previewKey);
    }, 220);
  };

  const handleMouseLeave = () => {
    if (hoverTimerRef.current) {
      clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    if (isPreviewActive) {
      onActivatePreview(null);
    }
  };

  const posterVisual = (
    <VideoPreviewSurface
      item={item}
      isActive={isPreviewActive}
      isExternal={isExternal}
    />
  );

  const watchlistButton = (
    <button
      type="button"
      onClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
        onToggleWatchlist(item);
      }}
      aria-label={inWatchlist ? `Remove ${item.title} from My List` : `Add ${item.title} to My List`}
      className={`absolute top-2 right-2 z-10 w-8 h-8 rounded-full flex items-center justify-center backdrop-blur-md transition-opacity cursor-pointer sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100 ${
        inWatchlist
          ? 'bg-[#1d7bf5] text-white opacity-100'
          : 'bg-black/60 hover:bg-black/80 text-white'
      }`}
    >
      {inWatchlist ? <Check className="w-4 h-4" /> : <Plus className="w-4 h-4" />}
    </button>
  );

  const metaBlock = (
    <div className="pt-2.5 px-0.5 space-y-0.5 min-w-0">
      <h4 className="text-sm font-semibold text-slate-100 group-hover:text-white truncate transition-colors">
        {item.title}
      </h4>
      <p className="text-xs text-slate-400 truncate tabular-nums">
        {metaParts.join(' · ')}
      </p>
    </div>
  );

  return (
    <div
      data-preview-key={hasPreviewVideo ? previewKey : undefined}
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
      className="relative group w-[68vw] max-w-[260px] sm:w-[270px] lg:w-[288px] shrink-0 snap-start"
    >
      {isExternal && safeStreamUrl ? (
        <a
          href={safeStreamUrl}
          target="_blank"
          rel="noreferrer noopener"
          className="block text-left focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
        >
          {posterVisual}
          {metaBlock}
        </a>
      ) : (
        <button
          type="button"
          onClick={() => onPlay(item)}
          className="block w-full text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
        >
          {posterVisual}
          {metaBlock}
        </button>
      )}
      {watchlistButton}
    </div>
  );
};

export const MediaCarousel: React.FC<MediaCarouselProps> = ({
  rowKey,
  title,
  subtitle,
  items,
  onPlay,
  watchlistIds,
  onToggleWatchlist,
  onViewAll,
  activePreviewId,
  onActivatePreview,
}) => {
  const sectionRef = useRef<HTMLElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [sectionInView, setSectionInView] = useState(false);

  // Track whether this carousel row is near the vertical viewport center on touch/mobile
  useEffect(() => {
    const el = sectionRef.current;
    if (!el || typeof window === 'undefined' || !('IntersectionObserver' in window)) return;
    const isTouchOrNarrow = window.matchMedia('(hover: none), (max-width: 767px)').matches;
    if (!isTouchOrNarrow) return;

    const sectionObserver = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (!entry) return;
        setSectionInView(entry.isIntersecting && entry.intersectionRatio >= 0.45);
      },
      { threshold: [0, 0.45, 0.85], rootMargin: '-18% 0px -22% 0px' }
    );
    sectionObserver.observe(el);
    return () => sectionObserver.disconnect();
  }, []);

  // Swipe-to-preview: when this row is in vertical view on touch/mobile, activate the centered card's preview
  useEffect(() => {
    const rail = scrollRef.current;
    if (!sectionInView || !rail || typeof window === 'undefined' || !('IntersectionObserver' in window)) return;

    const cardEls = Array.from(rail.querySelectorAll<HTMLElement>('[data-preview-key]'));
    if (cardEls.length === 0) return;

    const cardObserver = new IntersectionObserver(
      (entries) => {
        let bestKey: string | null = null;
        let bestRatio = 0;
        for (const entry of entries) {
          if (entry.isIntersecting && entry.intersectionRatio > bestRatio) {
            bestRatio = entry.intersectionRatio;
            bestKey = (entry.target as HTMLElement).dataset.previewKey || null;
          }
        }
        if (bestKey && bestRatio >= 0.72) {
          onActivatePreview(bestKey);
        }
      },
      { root: rail, threshold: [0.5, 0.72, 0.9] }
    );

    cardEls.forEach((c) => cardObserver.observe(c));
    return () => cardObserver.disconnect();
  }, [sectionInView, items.length, onActivatePreview]);

  const scroll = (dir: 'left' | 'right') => {
    scrollRef.current?.scrollBy({ left: dir === 'left' ? -600 : 600, behavior: 'smooth' });
  };

  if (!items || items.length === 0) return null;

  return (
    <section ref={sectionRef} className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-2.5 sm:py-3.5 space-y-3">
      {/* Row Header */}
      <div className="flex items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-baseline gap-2.5 min-w-0">
            <h3 className="font-display text-base sm:text-lg lg:text-xl font-bold text-white tracking-tight truncate">
              {title}
            </h3>
            <span className="text-xs text-slate-400 tabular-nums shrink-0">
              {items.length}
            </span>
          </div>
          {subtitle && (
            <p className="text-xs text-slate-400 mt-0.5 truncate">{subtitle}</p>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {onViewAll && (
            <button
              type="button"
              onClick={onViewAll}
              className="text-xs sm:text-sm font-medium text-[#6db5ff] hover:text-white transition-colors cursor-pointer whitespace-nowrap"
            >
              See all
            </button>
          )}
          <div className="hidden sm:flex items-center gap-1">
            <button
              type="button"
              onClick={() => scroll('left')}
              aria-label={`Scroll ${title} left`}
              className="w-8 h-8 rounded-full bg-white/[0.06] hover:bg-white/[0.14] text-slate-300 hover:text-white flex items-center justify-center transition-colors cursor-pointer"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => scroll('right')}
              aria-label={`Scroll ${title} right`}
              className="w-8 h-8 rounded-full bg-white/[0.06] hover:bg-white/[0.14] text-slate-300 hover:text-white flex items-center justify-center transition-colors cursor-pointer"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Horizontal Video Poster Rail */}
      <div
        ref={scrollRef}
        className="flex items-start gap-3.5 sm:gap-4 overflow-x-auto no-scrollbar scroll-smooth pb-1 snap-x snap-mandatory"
      >
        {items.map((item) => {
          const previewKey = `${rowKey}::${item.id}`;
          return (
            <VideoPosterCard
              key={previewKey}
              previewKey={previewKey}
              item={item}
              inWatchlist={watchlistIds.has(item.id)}
              isPreviewActive={activePreviewId === previewKey}
              onActivatePreview={onActivatePreview}
              onPlay={onPlay}
              onToggleWatchlist={onToggleWatchlist}
            />
          );
        })}
      </div>
    </section>
  );
};
