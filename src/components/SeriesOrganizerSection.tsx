import React, { useState } from 'react';
import { Play, Plus, Check, Layers, ChevronRight } from 'lucide-react';
import { MediaItem } from '../types/index.ts';
import { SeriesGroup } from '../utils/episodeOrganizer.ts';
import { getSafeMediaUrl } from '../utils/safeUrl.ts';
import { VideoPreviewSurface } from './VideoPreviewSurface.tsx';

interface SeriesOrganizerSectionProps {
  title?: string;
  groups: SeriesGroup[];
  onPlay: (item: MediaItem) => void;
  watchlistIds: Set<string>;
  onToggleWatchlist: (item: MediaItem) => void;
  activePreviewId: string | null;
  onActivatePreview: (id: string | null) => void;
  compact?: boolean;
}

export const SeriesOrganizerSection: React.FC<SeriesOrganizerSectionProps> = ({
  title = 'Series & Episodes',
  groups,
  onPlay,
  watchlistIds,
  onToggleWatchlist,
  activePreviewId,
  onActivatePreview,
  compact = false,
}) => {
  const [expandedSeriesKeys, setExpandedSeriesKeys] = useState<Set<string>>(new Set());

  if (!groups || groups.length === 0) return null;

  const toggleExpanded = (key: string) => {
    setExpandedSeriesKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  return (
    <section
      aria-label={title}
      className={compact ? 'space-y-4' : 'max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-3 sm:py-4 space-y-4'}
    >
      <div className="flex items-baseline justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0">
          <Layers className="w-4 h-4 text-[#6db5ff] shrink-0" aria-hidden="true" />
          <h3 className="font-display text-base sm:text-lg lg:text-xl font-bold text-white tracking-tight truncate">
            {title}
          </h3>
          <span className="text-xs text-slate-400 tabular-nums shrink-0">{groups.length}</span>
        </div>
        <p className="text-xs text-slate-400 hidden sm:block">
          Arranged Episode 1, 2, 3 in order
        </p>
      </div>

      <div className="space-y-4">
        {groups.map((group) => {
          const groupUniqueKey = `${group.sourceId || 'default'}::${group.seriesKey}`;
          const isExpanded = expandedSeriesKeys.has(groupUniqueKey);
          const visibleEpisodes = isExpanded ? group.episodes : group.episodes.slice(0, 12);
          const firstEpisode = group.episodes[0];

          return (
            <div
              key={groupUniqueKey}
              className="rounded-xl bg-[#0b1220] border border-white/[0.08] p-3.5 sm:p-4 space-y-3"
            >
              {/* Series Header Row */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 space-y-0.5">
                  <h4 className="font-display text-sm sm:text-base font-bold text-white truncate">
                    {group.seriesTitle}
                  </h4>
                  <p className="text-xs text-slate-400 truncate tabular-nums">
                    {[
                      `${group.episodeCount} Episode${group.episodeCount === 1 ? '' : 's'}`,
                      `${group.playReadyCount} Play Ready`,
                      group.siteCategory || '',
                      group.sourceName || '',
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {firstEpisode && (
                    <button
                      type="button"
                      onClick={() => onPlay(firstEpisode)}
                      className="h-9 px-3.5 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <Play className="w-3.5 h-3.5 fill-white" />
                      <span>Play Ep {firstEpisode.episodeNumber ?? 1}</span>
                    </button>
                  )}
                  {group.episodes.length > 12 && (
                    <button
                      type="button"
                      onClick={() => toggleExpanded(groupUniqueKey)}
                      className="h-9 px-3 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 text-xs font-medium inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <span>{isExpanded ? 'Show fewer' : `All ${group.episodeCount}`}</span>
                      <ChevronRight className={`w-3.5 h-3.5 transition-transform ${isExpanded ? 'rotate-90' : ''}`} />
                    </button>
                  )}
                </div>
              </div>

              {/* Naturally Ordered Episode Strip (Episode 1, Episode 2, Episode 3...) */}
              <div className="flex items-start gap-3 overflow-x-auto no-scrollbar pb-1 snap-x snap-mandatory">
                {visibleEpisodes.map((ep) => {
                  const previewKey = `series::${groupUniqueKey}::${ep.id}`;
                  const safeUrl = getSafeMediaUrl(ep.streamUrl);
                  const isExternal = ep.playMode === 'external' || ep.sourceKind === 'online-player';
                  const isCatalog = ep.sourceKind === 'catalog';
                  const linkAttached = !isCatalog || Boolean(ep.playLinkAttached);
                  const inWatchlist = watchlistIds.has(ep.id);
                  const epTag = ep.episodeLabel || (ep.episodeNumber !== undefined ? `Episode ${ep.episodeNumber}` : ep.title);

                  const metaLine = [
                    epTag,
                    isExternal ? 'Stream Link' : isCatalog ? 'Video' : ep.format.toUpperCase(),
                    linkAttached ? 'Play Ready' : 'Find Link',
                  ]
                    .filter(Boolean)
                    .join(' · ');

                  const cardBody = (
                    <>
                      <VideoPreviewSurface
                        item={ep}
                        isActive={activePreviewId === previewKey}
                        isExternal={isExternal}
                      />
                      <div className="pt-2 px-0.5 space-y-0.5 min-w-0">
                        <p className="text-xs font-semibold text-white truncate tabular-nums">
                          {ep.episodeLabel || ep.title}
                        </p>
                        <p className="text-[11px] text-slate-400 truncate tabular-nums">
                          {metaLine}
                        </p>
                      </div>
                    </>
                  );

                  return (
                    <div
                      key={previewKey}
                      onMouseEnter={() => {
                        if (ep.previewVideoUrl) onActivatePreview(previewKey);
                      }}
                      onMouseLeave={() => {
                        if (activePreviewId === previewKey) onActivatePreview(null);
                      }}
                      className="relative group w-[178px] sm:w-[200px] shrink-0 snap-start"
                    >
                      {isExternal && safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="block text-left focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-2 rounded-xl"
                        >
                          {cardBody}
                        </a>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onPlay(ep)}
                          className="block w-full text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-2 rounded-xl"
                        >
                          {cardBody}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          onToggleWatchlist(ep);
                        }}
                        aria-label={inWatchlist ? `Remove ${ep.title} from My List` : `Add ${ep.title} to My List`}
                        className={`absolute top-2 right-2 z-10 w-7 h-7 rounded-full flex items-center justify-center backdrop-blur-md transition-opacity cursor-pointer sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100 ${
                          inWatchlist
                            ? 'bg-[#1d7bf5] text-white opacity-100'
                            : 'bg-black/60 hover:bg-black/80 text-white'
                        }`}
                      >
                        {inWatchlist ? <Check className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};
