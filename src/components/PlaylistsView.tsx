import React, { useState } from 'react';
import { Trash2, Play, ExternalLink } from 'lucide-react';
import { MediaItem } from '../types/index.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';

interface PlaylistsViewProps {
  watchlist: MediaItem[];
  onPlay: (item: MediaItem) => void;
  onRemoveFromWatchlist: (id: string) => void;
  onClearWatchlist: () => void;
  onBrowseHome: () => void;
}

const WatchlistCard: React.FC<{
  item: MediaItem;
  onPlay: (item: MediaItem) => void;
  onRemove: (id: string) => void;
}> = ({ item, onPlay, onRemove }) => {
  const [imgFailed, setImgFailed] = useState(false);
  const safeThumb = getSafeMediaUrl(item.thumbnail);
  const safeStreamUrl = getSafeMediaUrl(item.streamUrl);
  const isExternal = item.playMode === 'external' || item.sourceKind === 'online-player';
  const metaParts = [item.siteCategory || item.category, isExternal ? 'Stream' : item.format.toUpperCase(), item.sourceName || ''].filter(Boolean);

  return (
    <div className="group space-y-2.5">
      <div className="relative aspect-video w-full rounded-xl overflow-hidden bg-[#11192a] ring-1 ring-white/[0.06] group-hover:ring-white/30 transition-all">
        {isExternal && safeStreamUrl ? (
          <a
            href={safeStreamUrl}
            target="_blank"
            rel="noreferrer noopener"
            aria-label={`Watch ${item.title}`}
            className="block w-full h-full"
          >
            {safeThumb && !imgFailed ? (
              <img
                src={safeThumb}
                alt={item.title}
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="w-full h-full object-cover group-hover:scale-[1.04] transition-transform duration-300"
              />
            ) : (
              <div className="w-full h-full bg-gradient-to-br from-[#16233b] via-[#101829] to-[#0a0f1c] flex items-center justify-center">
                <ExternalLink className="w-6 h-6 text-[#6db5ff]" />
              </div>
            )}
          </a>
        ) : (
          <button
            type="button"
            onClick={() => onPlay(item)}
            aria-label={`Watch ${item.title}`}
            className="block w-full h-full cursor-pointer"
          >
            {safeThumb && !imgFailed ? (
              <img
                src={safeThumb}
                alt={item.title}
                referrerPolicy="no-referrer"
                onError={() => setImgFailed(true)}
                className="w-full h-full object-cover group-hover:scale-[1.04] transition-transform duration-300"
              />
            ) : (
              <div className="w-full h-full bg-gradient-to-br from-[#16233b] via-[#101829] to-[#0a0f1c] flex items-center justify-center">
                <Play className="w-6 h-6 text-white fill-white" />
              </div>
            )}
          </button>
        )}

        <button
          type="button"
          onClick={() => onRemove(item.id)}
          aria-label={`Remove ${item.title} from My List`}
          className="absolute top-2 right-2 w-8 h-8 rounded-full bg-black/65 hover:bg-red-600 text-white flex items-center justify-center transition-colors cursor-pointer sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100"
        >
          <Trash2 className="w-3.5 h-3.5" />
        </button>
      </div>

      <div className="px-0.5 space-y-0.5 min-w-0">
        <h3 className="text-sm font-semibold text-slate-100 truncate">{item.title}</h3>
        <p className="text-xs text-slate-400 truncate">{metaParts.join(' · ')}</p>
      </div>
    </div>
  );
};

export const PlaylistsView: React.FC<PlaylistsViewProps> = ({
  watchlist,
  onPlay,
  onRemoveFromWatchlist,
  onClearWatchlist,
  onBrowseHome,
}) => {
  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/[0.07] pb-5">
        <div className="space-y-1">
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
            My List
          </h1>
          <p className="text-sm text-slate-400 tabular-nums">
            {watchlist.length} saved video{watchlist.length === 1 ? '' : 's'}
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
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-4 gap-y-6">
          {watchlist.map((item) => (
            <WatchlistCard
              key={item.id}
              item={item}
              onPlay={onPlay}
              onRemove={onRemoveFromWatchlist}
            />
          ))}
        </div>
      )}
    </div>
  );
};
