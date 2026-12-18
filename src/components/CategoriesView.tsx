import React, { useEffect, useRef } from 'react';
import { ArrowLeft, Globe, Plus, Check } from 'lucide-react';
import { CategoryShelf, MediaItem, SourceShelfGroup } from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from '../utils/safeUrl.ts';
import { VideoPreviewSurface } from './VideoPreviewSurface.tsx';

interface CategoriesViewProps {
  sourceGroups: SourceShelfGroup[];
  shelves: CategoryShelf[];
  selectedKey: string | null;
  onSelectKey: (key: string | null) => void;
  onPlay: (item: MediaItem) => void;
  watchlistIds: Set<string>;
  onToggleWatchlist: (item: MediaItem) => void;
  onOpenSources: () => void;
  activePreviewId: string | null;
  onActivatePreview: (id: string | null) => void;
}

const TILE_GRADIENTS = [
  'from-[#0f2b52] via-[#0c1a36] to-[#070b14]',
  'from-[#1c234d] via-[#111834] to-[#070b14]',
  'from-[#0b3344] via-[#0a1e2b] to-[#070b14]',
  'from-[#241c47] via-[#13142c] to-[#070b14]',
  'from-[#10303f] via-[#0c1c28] to-[#070b14]',
  'from-[#1b2b4b] via-[#101829] to-[#070b14]',
];

const GridVideoCard: React.FC<{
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
  const isExternal = item.playMode === 'external' || item.sourceKind === 'online-player';
  const isCatalog = item.sourceKind === 'catalog';
  const typeLabel = isExternal ? 'Stream' : isCatalog ? (item.previewVideoUrl ? 'Clip' : 'Preview') : item.format.toUpperCase();
  const metaParts = [
    typeLabel,
    item.resolution && item.resolution !== 'HD' ? item.resolution : '',
    item.sourceName || '',
  ].filter(Boolean);

  useEffect(() => {
    return () => {
      if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current);
    };
  }, []);

  const handleMouseEnter = () => {
    if (!hasPreviewVideo) return;
    if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current);
    hoverTimerRef.current = setTimeout(() => onActivatePreview(previewKey), 220);
  };

  const handleMouseLeave = () => {
    if (hoverTimerRef.current) {
      clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    if (isPreviewActive) onActivatePreview(null);
  };

  const inner = (
    <>
      <VideoPreviewSurface item={item} isActive={isPreviewActive} isExternal={isExternal} />
      <div className="pt-2.5 px-0.5 space-y-0.5 min-w-0">
        <h3 className="text-sm font-semibold text-slate-100 group-hover:text-white truncate">
          {item.title}
        </h3>
        <p className="text-xs text-slate-400 truncate tabular-nums">
          {metaParts.join(' · ')}
        </p>
      </div>
    </>
  );

  return (
    <div
      className="relative group"
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
    >
      {isExternal && safeStreamUrl ? (
        <a
          href={safeStreamUrl}
          target="_blank"
          rel="noreferrer noopener"
          className="block text-left focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
        >
          {inner}
        </a>
      ) : (
        <button
          type="button"
          onClick={() => onPlay(item)}
          className="block w-full text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
        >
          {inner}
        </button>
      )}
      <button
        type="button"
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          onToggleWatchlist(item);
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
};

export const CategoriesView: React.FC<CategoriesViewProps> = ({
  sourceGroups,
  shelves,
  selectedKey,
  onSelectKey,
  onPlay,
  watchlistIds,
  onToggleWatchlist,
  onOpenSources,
  activePreviewId,
  onActivatePreview,
}) => {
  const activeShelf = selectedKey ? shelves.find((s) => s.key === selectedKey) || null : null;

  if (sourceGroups.length === 0) {
    return (
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-16 text-center space-y-4">
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
          No categories loaded yet
        </h1>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Save up to 3 websites to automatically discover and load every video category separately.
        </p>
        <button
          type="button"
          onClick={onOpenSources}
          className="h-11 px-6 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-sm font-semibold transition-colors cursor-pointer"
        >
          Add Websites
        </button>
      </div>
    );
  }

  if (activeShelf) {
    return (
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.07] pb-5">
          <div className="space-y-1.5 min-w-0">
            <button
              type="button"
              onClick={() => {
                onActivatePreview(null);
                onSelectKey(null);
              }}
              className="text-xs sm:text-sm font-medium text-[#6db5ff] hover:text-white inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <ArrowLeft className="w-4 h-4" />
              All Categories
            </button>
            <h1 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight truncate">
              {activeShelf.name}
            </h1>
            <p className="text-xs sm:text-sm text-slate-400 tabular-nums">
              {activeShelf.items.length} video{activeShelf.items.length === 1 ? '' : 's'}
              {activeShelf.sourceName ? ` · ${activeShelf.sourceName}` : ''}
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-4 gap-y-6">
          {activeShelf.items.map((item) => {
            const previewKey = `cat-grid::${activeShelf.key}::${item.id}`;
            return (
              <GridVideoCard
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
      </div>
    );
  }

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-10">
      <div className="space-y-1">
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
          Browse Categories
        </h1>
        <p className="text-sm text-slate-400 tabular-nums">
          {shelves.length} categor{shelves.length === 1 ? 'y' : 'ies'} kept separate across {sourceGroups.length} website{sourceGroups.length === 1 ? '' : 's'}
        </p>
      </div>

      {/* Strictly Separated Website Sections */}
      {sourceGroups.map((group, groupIdx) => (
        <section key={group.sourceId} className={`space-y-4 ${groupIdx > 0 ? 'pt-6 border-t border-white/[0.08]' : ''}`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-9 h-9 rounded-lg bg-[#1d7bf5]/15 text-[#6db5ff] flex items-center justify-center shrink-0">
                <Globe className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <h2 className="font-display text-xl sm:text-2xl font-bold text-white tracking-tight truncate">
                  {group.sourceName}
                </h2>
                <p className="text-xs text-slate-400 tabular-nums truncate">
                  {[
                    group.hostname || '',
                    `${group.categoryCount} categor${group.categoryCount === 1 ? 'y' : 'ies'}`,
                    `${group.videoCount} video${group.videoCount === 1 ? '' : 's'}`,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </p>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-3.5 sm:gap-5">
            {group.shelves.map((shelf, idx) => {
              const previewThumb = shelf.items.find((i) => getSafeMediaUrl(i.thumbnail))?.thumbnail;
              const safePreview = previewThumb ? getSafeMediaUrl(previewThumb) : '';
              const grad = TILE_GRADIENTS[(idx + groupIdx * 2) % TILE_GRADIENTS.length];

              return (
                <button
                  key={shelf.key}
                  type="button"
                  onClick={() => {
                    onActivatePreview(null);
                    onSelectKey(shelf.key);
                  }}
                  className="group relative aspect-[16/10] w-full rounded-xl overflow-hidden text-left ring-1 ring-white/[0.08] hover:ring-[#1d7bf5]/70 transition-all cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5]"
                >
                  {safePreview ? (
                    <img
                      src={safePreview}
                      alt={shelf.name}
                      referrerPolicy="no-referrer"
                      loading="lazy"
                      className="absolute inset-0 w-full h-full object-cover group-hover:scale-105 transition-transform duration-300"
                    />
                  ) : (
                    <div className={`absolute inset-0 bg-gradient-to-br ${grad}`} />
                  )}
                  <div className="absolute inset-0 bg-gradient-to-t from-[#070b14]/95 via-[#070b14]/55 to-[#070b14]/25" />
                  <div className="relative z-10 h-full p-4 flex flex-col justify-end">
                    <h3 className="font-display text-base sm:text-lg font-bold text-white leading-tight line-clamp-2">
                      {shelf.name}
                    </h3>
                    <p className="text-xs text-slate-300 mt-1 tabular-nums">
                      {shelf.items.length} video{shelf.items.length === 1 ? '' : 's'}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      ))}
    </div>
  );
};
