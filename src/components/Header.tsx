import React, { useState, useRef, useEffect } from 'react';
import { Search, X, Globe, Lock, Shield } from 'lucide-react';
import { MAX_SAVED_SOURCES } from '../utils/sourceManager.ts';

export type OttTab = 'home' | 'categories' | 'watchlist';

interface HeaderProps {
  currentTab: OttTab;
  setCurrentTab: (tab: OttTab) => void;
  searchQuery: string;
  setSearchQuery: (query: string) => void;
  sourceCount: number;
  isSyncing: boolean;
  watchlistCount: number;
  onOpenSources: () => void;
  appLockEnabled?: boolean;
  onLockNow?: () => void;
  vpnActive?: boolean;
  onOpenVpn?: () => void;
}

export const Header: React.FC<HeaderProps> = ({
  currentTab,
  setCurrentTab,
  searchQuery,
  setSearchQuery,
  sourceCount,
  isSyncing,
  watchlistCount,
  onOpenSources,
  appLockEnabled = false,
  onLockNow,
  vpnActive = false,
  onOpenVpn,
}) => {
  const [searchOpen, setSearchOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    if (searchOpen) {
      inputRef.current?.focus();
    }
  }, [searchOpen]);

  const navItems: Array<{ id: OttTab; label: string }> = [
    { id: 'home', label: 'Home' },
    { id: 'categories', label: 'Categories' },
    { id: 'watchlist', label: watchlistCount > 0 ? `My List (${watchlistCount})` : 'My List' },
  ];

  return (
    <header
      className={`sticky top-0 z-40 w-full transition-colors duration-200 ${
        scrolled
          ? 'bg-[#070b14]/95 backdrop-blur-md border-b border-white/[0.07]'
          : 'bg-gradient-to-b from-[#070b14]/95 via-[#070b14]/75 to-transparent border-b border-transparent'
      }`}
    >
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-10 h-14 sm:h-16 flex items-center justify-between gap-3 sm:gap-8">
        {/* Zone 1: Single-line Brand Wordmark (auto-hides on narrow mobile while searching) */}
        <button
          type="button"
          onClick={() => {
            setCurrentTab('home');
            setSearchQuery('');
            setSearchOpen(false);
          }}
          className={`font-display text-lg sm:text-xl font-bold tracking-tight text-white whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded ${
            searchOpen || searchQuery ? 'hidden sm:block' : ''
          }`}
        >
          Secure<span className="text-[#3b9eff]">Stream</span>
        </button>

        {/* Zone 2: Primary Desktop Navigation Links (Clean Typography, Active Underline) */}
        <nav
          aria-label="Primary Navigation"
          className="hidden md:flex items-center gap-7 text-sm font-medium"
        >
          {navItems.map((item) => {
            const active = currentTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setCurrentTab(item.id)}
                className={`relative py-2 whitespace-nowrap shrink-0 transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-4 rounded ${
                  active ? 'text-white font-semibold' : 'text-slate-300 hover:text-white'
                }`}
              >
                {item.label}
                {active && (
                  <span
                    aria-hidden="true"
                    className="absolute left-0 right-0 -bottom-[1px] h-[2px] bg-[#1d7bf5] rounded-full"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Search Toggle + Security Actions + Websites */}
        <div
          className={`flex items-center gap-2 sm:gap-3 ${
            searchOpen || searchQuery ? 'flex-1 sm:flex-none justify-end min-w-0' : 'shrink-0'
          }`}
        >
          {searchOpen || searchQuery ? (
            <div className="flex items-center bg-[#0f1623] border border-white/15 focus-within:border-[#1d7bf5] rounded-lg px-2.5 h-9 sm:h-10 flex-1 sm:flex-none sm:w-56 lg:w-64 min-w-0 transition-all">
              <Search className="w-4 h-4 text-slate-400 shrink-0 mr-2" />
              <input
                ref={inputRef}
                type="text"
                enterKeyHint="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Escape') {
                    setSearchQuery('');
                    setSearchOpen(false);
                  }
                }}
                placeholder="Search videos or playlists..."
                aria-label="Search videos"
                className="w-full bg-transparent text-xs sm:text-sm text-white placeholder:text-slate-400 focus:outline-none min-w-0"
              />
              <button
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setSearchOpen(false);
                }}
                aria-label="Close search"
                className="p-1 text-slate-400 hover:text-white cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              aria-label="Search videos"
              className="w-10 h-10 rounded-lg text-slate-300 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0 focus-visible:outline-2 focus-visible:outline-[#1d7bf5]"
            >
              <Search className="w-5 h-5" />
            </button>
          )}

          {onOpenVpn && !searchOpen && !searchQuery && (
            <button
              type="button"
              onClick={onOpenVpn}
              aria-label="VPN and privacy routing settings"
              title={vpnActive ? 'VPN & DoH Active' : 'VPN Settings'}
              className="relative w-10 h-10 rounded-lg text-slate-300 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0 focus-visible:outline-2 focus-visible:outline-[#1d7bf5]"
            >
              <Shield className={`w-[18px] h-[18px] ${vpnActive ? 'text-emerald-400' : ''}`} />
              {vpnActive && (
                <span
                  aria-hidden="true"
                  className="absolute top-2 right-2 w-2 h-2 rounded-full bg-emerald-400 ring-2 ring-[#070b14]"
                />
              )}
            </button>
          )}

          {appLockEnabled && onLockNow && !searchOpen && !searchQuery && (
            <button
              type="button"
              onClick={onLockNow}
              aria-label="Lock app now"
              title="Lock app"
              className="w-10 h-10 rounded-lg text-slate-300 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0 focus-visible:outline-2 focus-visible:outline-[#1d7bf5]"
            >
              <Lock className="w-[18px] h-[18px]" />
            </button>
          )}

          <button
            type="button"
            onClick={onOpenSources}
            className="h-9 sm:h-10 px-3.5 sm:px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs sm:text-sm font-semibold inline-flex items-center gap-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 tabular-nums focus-visible:outline-2 focus-visible:outline-white focus-visible:outline-offset-2"
          >
            <Globe className={`w-4 h-4 shrink-0 ${isSyncing ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">
              {isSyncing ? 'Syncing' : 'Websites'}
            </span>
            <span className="text-white/90">
              {sourceCount}/{MAX_SAVED_SOURCES}
            </span>
          </button>
        </div>
      </div>
    </header>
  );
};
