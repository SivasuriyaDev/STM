import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeft, ChevronRight, Globe, Plus, Check, RotateCcw } from 'lucide-react';
import {
  CategoryShelf,
  MediaItem,
  OttCategoryHub,
  SavedWebsiteSource,
  SourceShelfGroup,
} from '../types/index.ts';
import { getSafeMediaUrl, getSafePreviewVideoUrl } from '../utils/safeUrl.ts';
import { buildImageProxyUrl, canUseImageProxy } from '../utils/apiClient.ts';
import { VideoPreviewSurface } from './VideoPreviewSurface.tsx';
import { SeriesOrganizerSection } from './SeriesOrganizerSection.tsx';
import { groupSeriesAndEpisodes } from '../utils/episodeOrganizer.ts';
import { groupShelvesBySource, MAX_SAVED_SOURCES } from '../utils/sourceManager.ts';
import { extractCategoryFacets, filterCategoryShelves } from '../utils/categoryTaxonomy.ts';

interface CategoriesViewProps {
  savedSources?: SavedWebsiteSource[];
  activeSourceFilter?: string;
  onChangeSourceFilter?: (id: string) => void;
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

const CategoryTileCard: React.FC<{
  shelf: CategoryShelf;
  grad: string;
  onSelect: () => void;
}> = ({ shelf, grad, onSelect }) => {
  const rawPreview = shelf.items.find((i) => getSafeMediaUrl(i.thumbnail))?.thumbnail || '';
  const safePreview = rawPreview ? getSafeMediaUrl(rawPreview) : '';
  const [imgFailed, setImgFailed] = useState(false);
  const [useProxyThumb, setUseProxyThumb] = useState(false);

  useEffect(() => {
    setImgFailed(false);
    setUseProxyThumb(false);
  }, [safePreview]);

  const activeSrc = safePreview
    ? useProxyThumb && canUseImageProxy()
      ? buildImageProxyUrl(safePreview)
      : safePreview
    : '';

  const handleError = () => {
    if (!useProxyThumb && safePreview && canUseImageProxy()) {
      setUseProxyThumb(true);
    } else {
      setImgFailed(true);
    }
  };

  return (
    <button
      type="button"
      onClick={onSelect}
      className="group relative aspect-[16/10] w-full rounded-xl overflow-hidden text-left ring-1 ring-white/[0.08] hover:ring-[#1d7bf5]/70 transition-all cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5]"
    >
      {activeSrc && !imgFailed ? (
        <img
          src={activeSrc}
          alt={shelf.name}
          referrerPolicy="no-referrer"
          loading="lazy"
          onError={handleError}
          className="absolute inset-0 w-full h-full object-cover group-hover:scale-105 transition-transform duration-300"
        />
      ) : (
        <div className={`absolute inset-0 bg-gradient-to-br ${grad}`} />
      )}
      <div className="absolute inset-0 bg-gradient-to-t from-[#070b14]/95 via-[#070b14]/55 to-[#070b14]/25" />
      <div className="relative z-10 h-full p-4 flex flex-col justify-end">
        {shelf.shelfKind === 'channel' && (
          <span className="text-[10px] font-semibold uppercase tracking-wider text-[#7ec2ff] mb-0.5">
            Channel Hub
          </span>
        )}
        <h3 className="font-display text-base sm:text-lg font-bold text-white leading-tight line-clamp-2">
          {shelf.name}
        </h3>
        <p className="text-xs text-slate-300 mt-1 tabular-nums truncate">
          {shelf.language ? (
            <>
              <span>{shelf.language}</span>
              {shelf.hubLabel && shelf.shelfKind !== 'hub' && (
                <span className="hidden sm:inline">{` · ${shelf.hubLabel}`}</span>
              )}
              <span>{` · ${shelf.items.length} video${shelf.items.length === 1 ? '' : 's'}`}</span>
            </>
          ) : (
            [
              shelf.hubLabel && shelf.shelfKind !== 'hub' ? shelf.hubLabel : '',
              `${shelf.items.length} video${shelf.items.length === 1 ? '' : 's'}`,
            ]
              .filter(Boolean)
              .join(' · ')
          )}
        </p>
      </div>
    </button>
  );
};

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
  const linkAttached = !isCatalog || Boolean(item.playLinkAttached);
  const typeLabel = isExternal
    ? 'Stream Link'
    : isCatalog
    ? (hasPreviewVideo ? 'Preview Title' : 'Video Title')
    : item.format.toUpperCase();
  const metaParts = [
    item.episodeLabel || '',
    typeLabel,
    item.resolution && item.resolution !== 'HD' ? item.resolution : '',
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
  savedSources = [],
  activeSourceFilter = 'all',
  onChangeSourceFilter,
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
  const [selectedHub, setSelectedHub] = useState<'all' | OttCategoryHub>('all');
  const [selectedLanguage, setSelectedLanguage] = useState<string>('all');
  const [selectedGenre, setSelectedGenre] = useState<string>('all');

  const facets = useMemo(() => extractCategoryFacets(shelves), [shelves]);

  useEffect(() => {
    if (selectedHub !== 'all' && !facets.hubs.some((h) => h.id === selectedHub)) {
      setSelectedHub('all');
    }
    if (selectedLanguage !== 'all' && !facets.languages.some((l) => l.name === selectedLanguage)) {
      setSelectedLanguage('all');
    }
    if (selectedGenre !== 'all' && !facets.genres.some((g) => g.name === selectedGenre)) {
      setSelectedGenre('all');
    }
  }, [facets, selectedHub, selectedLanguage, selectedGenre]);

  const hasActiveFacetFilter =
    selectedHub !== 'all' || selectedLanguage !== 'all' || selectedGenre !== 'all';

  const filteredShelves = useMemo(
    () =>
      hasActiveFacetFilter
        ? filterCategoryShelves(shelves, {
            hub: selectedHub,
            language: selectedLanguage,
            genre: selectedGenre,
          })
        : shelves,
    [shelves, hasActiveFacetFilter, selectedHub, selectedLanguage, selectedGenre]
  );

  const visibleSourceGroups = useMemo(
    () => (hasActiveFacetFilter ? groupShelvesBySource(savedSources, filteredShelves) : sourceGroups),
    [hasActiveFacetFilter, savedSources, filteredShelves, sourceGroups]
  );

  const resetFacetFilters = () => {
    setSelectedHub('all');
    setSelectedLanguage('all');
    setSelectedGenre('all');
  };

  const activeShelf = selectedKey ? shelves.find((s) => s.key === selectedKey) || null : null;

  if (sourceGroups.length === 0 && savedSources.length === 0) {
    return (
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-16 text-center space-y-4">
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
          No categories loaded yet
        </h1>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Save up to {MAX_SAVED_SOURCES} websites to automatically discover and load every video category and playlist separately.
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
    const activeGroup = sourceGroups.find((g) => g.sourceId === activeShelf.sourceId);
    const siblingShelves = activeGroup ? activeGroup.shelves : shelves;
    const { seriesGroups, standaloneItems } = groupSeriesAndEpisodes(activeShelf.items);

    return (
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-6">
        <div className="space-y-4 border-b border-white/[0.07] pb-5">
          <div className="space-y-1.5 min-w-0">
            <nav aria-label="Category breadcrumb" className="flex items-center gap-1.5 text-xs sm:text-sm text-slate-400 min-w-0">
              <button
                type="button"
                onClick={() => {
                  onActivatePreview(null);
                  onSelectKey(null);
                }}
                className="font-medium text-[#6db5ff] hover:text-white inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0"
              >
                <ArrowLeft className="w-4 h-4" />
                Categories
              </button>
              {activeShelf.sourceName && (
                <>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />
                  <span className="text-slate-300 truncate">{activeShelf.sourceName}</span>
                </>
              )}
              <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />
              <span className="text-white font-medium truncate">{activeShelf.name}</span>
            </nav>

            <h1 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight truncate">
              {activeShelf.name}
            </h1>
            <p className="text-xs sm:text-sm text-slate-400 tabular-nums">
              {[
                activeShelf.hubLabel || '',
                activeShelf.language || '',
                activeShelf.genres && activeShelf.genres.length > 0 ? activeShelf.genres.join(', ') : '',
                `${activeShelf.items.length} video${activeShelf.items.length === 1 ? '' : 's'}`,
                seriesGroups.length > 0 ? `${seriesGroups.length} series` : '',
                activeShelf.sourceName || '',
              ]
                .filter(Boolean)
                .join(' · ')}
            </p>
          </div>

          {/* 1-tap switcher across playlists/categories in this website */}
          {siblingShelves.length > 1 && (
            <div
              className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1"
              role="tablist"
              aria-label="Switch category or playlist"
            >
              {siblingShelves.map((shelf) => {
                const selected = shelf.key === activeShelf.key;
                return (
                  <button
                    key={shelf.key}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => {
                      onActivatePreview(null);
                      onSelectKey(shelf.key);
                    }}
                    className={`h-8 px-3.5 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                      selected
                        ? 'bg-[#1d7bf5] text-white'
                        : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
                    }`}
                  >
                    {shelf.name}
                    <span className="ml-1.5 opacity-70 tabular-nums">{shelf.items.length}</span>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {seriesGroups.length > 0 && (
          <SeriesOrganizerSection
            title="Arranged Series & Episodes"
            groups={seriesGroups}
            onPlay={onPlay}
            watchlistIds={watchlistIds}
            onToggleWatchlist={onToggleWatchlist}
            activePreviewId={activePreviewId}
            onActivatePreview={onActivatePreview}
            compact
          />
        )}

        {standaloneItems.length > 0 && (
          <div className="space-y-4">
            {seriesGroups.length > 0 && (
              <h2 className="font-display text-base sm:text-lg font-bold text-white">
                More Videos
              </h2>
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-x-4 gap-y-6">
              {standaloneItems.map((item) => {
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
        )}
      </div>
    );
  }

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 py-6 sm:py-8 space-y-8">
      <div className="space-y-4">
        <div className="space-y-1">
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
            Browse Categories
          </h1>
          <p className="text-sm text-slate-400 tabular-nums">
            {filteredShelves.length} categor{filteredShelves.length === 1 ? 'y' : 'ies'} organized by hub, channel &amp; language across {visibleSourceGroups.length} website{visibleSourceGroups.length === 1 ? '' : 's'}
          </p>
        </div>

        {/* Clean Website Filter Strip directly inside Categories view */}
        {savedSources.length > 1 && onChangeSourceFilter && (
          <div className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1" role="tablist" aria-label="Filter categories by website">
            <button
              type="button"
              role="tab"
              aria-selected={activeSourceFilter === 'all'}
              onClick={() => {
                onActivatePreview(null);
                onChangeSourceFilter('all');
              }}
              className={`h-9 px-4 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                activeSourceFilter === 'all'
                  ? 'bg-white text-[#070b14]'
                  : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
              }`}
            >
              All Websites
            </button>
            {savedSources.map((src) => (
              <button
                key={src.id}
                type="button"
                role="tab"
                aria-selected={activeSourceFilter === src.id}
                onClick={() => {
                  onActivatePreview(null);
                  onChangeSourceFilter(src.id);
                }}
                className={`h-9 px-4 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  activeSourceFilter === src.id
                    ? 'bg-[#1d7bf5] text-white'
                    : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
                }`}
              >
                {src.name}
              </button>
            ))}
          </div>
        )}

        {/* Hotstar-style Content Hub Tabs */}
        {facets.hubs.length > 1 && (
          <div
            className="flex items-center gap-2 overflow-x-auto no-scrollbar pb-1"
            role="tablist"
            aria-label="Filter by content hub"
          >
            <button
              type="button"
              role="tab"
              aria-selected={selectedHub === 'all'}
              onClick={() => {
                onActivatePreview(null);
                setSelectedHub('all');
              }}
              className={`h-9 px-3.5 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                selectedHub === 'all'
                  ? 'bg-[#1d7bf5] text-white'
                  : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
              }`}
            >
              All Hubs
              <span className="ml-1.5 opacity-75 tabular-nums">{shelves.length}</span>
            </button>
            {facets.hubs.map((hub) => {
              const active = selectedHub === hub.id;
              return (
                <button
                  key={hub.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => {
                    onActivatePreview(null);
                    setSelectedHub(hub.id);
                  }}
                  className={`h-9 px-3.5 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#1d7bf5] text-white'
                      : 'bg-[#11192a] text-slate-300 hover:bg-[#19243b] hover:text-white'
                  }`}
                >
                  {hub.label}
                  <span className="ml-1.5 opacity-75 tabular-nums">{hub.count}</span>
                </button>
              );
            })}
          </div>
        )}

        {/* Language & Genre Filters (shown only when detected from loaded websites) */}
        {(facets.languages.length > 0 || facets.genres.length > 0) && (
          <div className="flex flex-wrap items-center gap-2.5">
            {facets.languages.length > 0 && (
              <label className="inline-flex items-center gap-2 text-xs text-slate-400">
                <span className="shrink-0">Language</span>
                <select
                  aria-label="Filter categories by language"
                  value={selectedLanguage}
                  onChange={(e) => {
                    onActivatePreview(null);
                    setSelectedLanguage(e.target.value);
                  }}
                  className="h-9 px-3 rounded-lg bg-[#11192a] border border-white/10 focus:border-[#1d7bf5] text-xs sm:text-sm text-white focus:outline-none cursor-pointer"
                >
                  <option value="all">All Languages</option>
                  {facets.languages.map((lang) => (
                    <option key={lang.name} value={lang.name}>
                      {lang.name} ({lang.count})
                    </option>
                  ))}
                </select>
              </label>
            )}

            {facets.genres.length > 0 && (
              <label className="inline-flex items-center gap-2 text-xs text-slate-400">
                <span className="shrink-0">Genre</span>
                <select
                  aria-label="Filter categories by genre"
                  value={selectedGenre}
                  onChange={(e) => {
                    onActivatePreview(null);
                    setSelectedGenre(e.target.value);
                  }}
                  className="h-9 px-3 rounded-lg bg-[#11192a] border border-white/10 focus:border-[#1d7bf5] text-xs sm:text-sm text-white focus:outline-none cursor-pointer"
                >
                  <option value="all">All Genres</option>
                  {facets.genres.map((genre) => (
                    <option key={genre.name} value={genre.name}>
                      {genre.name} ({genre.count})
                    </option>
                  ))}
                </select>
              </label>
            )}

            {hasActiveFacetFilter && (
              <button
                type="button"
                onClick={resetFacetFilters}
                className="h-9 px-3 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                Reset Filters
              </button>
            )}
          </div>
        )}
      </div>

      {visibleSourceGroups.length === 0 ? (
        <div className="py-12 text-center space-y-3">
          <p className="text-sm text-slate-400">
            No matching categories or playlists found for the selected filters.
          </p>
          {hasActiveFacetFilter && (
            <button
              type="button"
              onClick={resetFacetFilters}
              className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-xs font-semibold text-white transition-colors cursor-pointer"
            >
              Show All Categories
            </button>
          )}
        </div>
      ) : (
        /* Strictly Separated Website Sections */
        visibleSourceGroups.map((group, groupIdx) => (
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
              {group.shelves.map((shelf, idx) => (
                <CategoryTileCard
                  key={shelf.key}
                  shelf={shelf}
                  grad={TILE_GRADIENTS[(idx + groupIdx * 2) % TILE_GRADIENTS.length]}
                  onSelect={() => {
                    onActivatePreview(null);
                    onSelectKey(shelf.key);
                  }}
                />
              ))}
            </div>
          </section>
        ))
      )}
    </div>
  );
};
