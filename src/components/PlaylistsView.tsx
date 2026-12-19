import React, { useEffect, useMemo, useRef } from 'react';
import { Trash2 } from 'lucide-react';
import { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from '../utils/safeUrl.ts';
import { VideoPreviewSurface } from './VideoPreviewSurface.tsx';

interface PlaylistsViewProps {
  watchlist: MediaItem[];
  searchQuery?: string;
  onPlay: (item: MediaItem) => void;
  onRemoveFromWatchlist: (id: string) => void;
  onClearWatchlist: () => void;
  onBrowseHome: () => void;
  activePreviewId?: string | null;
  onActivatePreview?: (id: string | null) => void;
}

const WatchlistCard: React.FC<{
  previewKey: string;
  item: MediaItem;
  isPreviewActive: boolean;
  onActivatePreview: (id: string | null) => void;
  onPlay: (item: MediaItem) => void;
  onRemove: (id: string) => void;
}> = ({ previewKey, item, isPreviewActive, onActivatePreview, onPlay, onRemove }) => {
  const hoverTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const safeStreamUrl = getSafeMediaUrl(item.streamUrl);
  const hasPreviewVideo = Boolean(getSafePreviewVideoUrl(item));
  const isExternal = item.playMode === 'external' || item.sourceKind === 'online-player';
  const isCatalog = item.sourceKind === 'catalog';
  const linkAttached = !isCatalog || Boolean(item.playLinkAttached);
  const typeLabel = isExternal
    ? 'Stream Link'
    : isCatalog
    ? (hasPreviewVideo ? 'Preview Title' : 'Video Title')
    : item.format.toUpperCase();
  const metaParts = [
    item.siteCategory || item.category,
    typeLabel,
    !isExternal ? (linkAttached ? (hasPreviewVideo ? 'Play & Preview' : 'Play Link Ready') : 'Find Play Link') : '',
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

  const content = (
    <>
      <VideoPreviewSurface item={item} isActive={isPreviewActive} isExternal={isExternal} />
      <div className="pt-2.5 px-0.5 space-y-0.5 min-w-0">
        <h3 className="text-sm font-semibold text-slate-100 group-hover:text-white truncate">{item.title}</h3>
        <p className="text-xs text-slate-400 truncate">{metaParts.join(' · ')}</p>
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
          aria-label={`Watch ${item.title}`}
          className="block text-left focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
        >
          {content}
        </a>
      ) : (
        <button
          type="button"
          onClick={() => onPlay(item)}
          aria-label={`Watch ${item.title}`}
          className="block w-full text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded-xl"
        >
          {content}
        </button>
      )}

      <button
        type="button"
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          onRemove(item.id);
        }}
        aria-label={`Remove ${item.title} from My List`}
        className="absolute top-2 right-2 z-10 w-8 h-8 rounded-full bg-black/65 hover:bg-red-600 text-white flex items-center justify-center transition-colors cursor-pointer sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100"
      >
        <Trash2 className="w-3.5 h-3.5" />
      </button>
    </div>
  );
};

export const PlaylistsView: React.FC<PlaylistsViewProps> = ({
  watchlist,
  searchQuery = '',
  onPlay,
  onRemoveFromWatchlist,
  onClearWatchlist,
  onBrowseHome,
  activePreviewId = null,
  onActivatePreview = () => {},
}) => {
  const filteredWatchlist = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return watchlist;
    return watchlist.filter((item) => {
      const catText = (item.siteCategories?.join(' ') || item.siteCategory || '').toLowerCase();
      return (
        item.title.toLowerCase().includes(q) ||
        catText.includes(q) ||
        (item.sourceName || '').toLowerCase().includes(q)
      );
    });
  }, [watchlist, searchQuery]);

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/[0.07] pb-5">
        <div className="space-y-1">
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
            My List
          </h1>
          <p className="text-sm text-slate-400 tabular-nums">
            {searchQuery.trim()
              ? `${filteredWatchlist.length} of ${watchlist.length} saved video${watchlist.length === 1 ? '' : 's'}`
              : `${watchlist.length} saved video${watchlist.length === 1 ? '' : 's'}`}
          </p>
        </div>

        {watchlist.length > 0 && (
          <button
            type="button"
            onClick={onClearWatchlist}
            className="h-9 px-3.5 rounded-lg bg-white/[0.06] hover:bg-red-500/20 text-slate-300 hover:text-red-300 text-xs font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear All
          </button>
        )}
      </div>

      {watchlist.length === 0 ? (
        <div className="py-16 text-center space-y-4">
          <h2 className="font-display text-xl font-semibold text-white">
            Your watchlist is empty
          </h2>
          <p className="text-sm text-slate-400 max-w-sm mx-auto">
            Tap the + button on any video to save it here for quick playback.
          </p>
          <button
            type="button"
            onClick={onBrowseHome}
            className="h-11 px-6 rounded-lg bg-white hover:bg-slate-200 text-[#070b14] text-sm font-semibold transition-colors cursor-pointer"
          >
            Browse Videos
          </button>
        </div>
      ) : filteredWatchlist.length === 0 ? (
        <div className="py-12 text-center space-y-2">
          <p className="text-sm text-slate-400">
            No saved videos in My List match "{searchQuery}".
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-4 gap-y-6">
          {filteredWatchlist.map((item) => {
            const previewKey = `watchlist::${item.id}`;
            return (
              <WatchlistCard
                key={previewKey}
                previewKey={previewKey}
                item={item}
                isPreviewActive={activePreviewId === previewKey}
                onActivatePreview={onActivatePreview}
                onPlay={onPlay}
                onRemove={onRemoveFromWatchlist}
              />
            );
          })}
        </div>
      )}
    </div>
  );
};
