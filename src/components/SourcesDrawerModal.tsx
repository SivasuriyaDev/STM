import React, { useState } from 'react';
import { X, Plus, RefreshCw, Trash2, Globe, Loader2, Square, Server, Lock, Shield, AlertCircle, CheckCircle2 } from 'lucide-react';
import { SavedWebsiteSource } from '../types/index.ts';
import { MAX_SAVED_SOURCES, normalizeSourceUrl, canAddSource } from '../utils/sourceManager.ts';

export interface SyncProgressState {
  sourceId: string;
  sourceName: string;
  stage: string;
  loadedCategories: number;
  totalCategories: number;
  videosFound: number;
}

interface SourcesDrawerModalProps {
  isOpen: boolean;
  onClose: () => void;
  sources: SavedWebsiteSource[];
  syncProgress: SyncProgressState | null;
  onAddAndSyncSource: (url: string, hostname: string, customName?: string) => void;
  onSyncSource: (source: SavedWebsiteSource) => void;
  onSyncAll: () => void;
  onStopSync: () => void;
  onRemoveSource: (sourceId: string) => void;
  onOpenServerSettings: () => void;
  appLockEnabled?: boolean;
  onOpenAppLock?: () => void;
  vpnEnabled?: boolean;
  onOpenVpn?: () => void;
  hasSavedData?: boolean;
  onClearSavedData?: () => void;
}

export const SourcesDrawerModal: React.FC<SourcesDrawerModalProps> = ({
  isOpen,
  onClose,
  sources,
  syncProgress,
  onAddAndSyncSource,
  onSyncSource,
  onSyncAll,
  onStopSync,
  onRemoveSource,
  onOpenServerSettings,
  appLockEnabled = false,
  onOpenAppLock,
  vpnEnabled = false,
  onOpenVpn,
  hasSavedData = false,
  onClearSavedData,
}) => {
  const [urlInput, setUrlInput] = useState('');
  const [labelInput, setLabelInput] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearedNotice, setClearedNotice] = useState(false);

  if (!isOpen) return null;

  const isBusy = Boolean(syncProgress);
  const canAddMore = sources.length < MAX_SAVED_SOURCES;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const normalized = normalizeSourceUrl(urlInput);
    if (!normalized.valid) {
      setFormError(normalized.error);
      return;
    }
    const check = canAddSource(sources, normalized.url, normalized.hostname);
    if (!check.allowed) {
      setFormError(check.reason);
      return;
    }
    onAddAndSyncSource(normalized.url, normalized.hostname, labelInput);
    setUrlInput('');
    setLabelInput('');
  };

  const slots = Array.from({ length: MAX_SAVED_SOURCES }, (_, idx) => sources[idx] || null);

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/75 backdrop-blur-sm p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sources-modal-title"
    >
      <div className="absolute inset-0" onClick={onClose} aria-hidden="true" />

      <div className="relative w-full max-w-xl bg-[#0d1422] border border-white/10 rounded-t-3xl sm:rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Mobile grab handle */}
        <div className="sm:hidden pt-3 pb-1 flex justify-center">
          <div className="w-10 h-1 rounded-full bg-white/20" />
        </div>

        {/* Header */}
        <div className="px-5 sm:px-6 pt-4 sm:pt-5 pb-4 border-b border-white/[0.08] flex items-center justify-between gap-4">
          <div className="min-w-0">
            <h2 id="sources-modal-title" className="font-display text-lg sm:text-xl font-bold text-white">
              Saved Video Websites
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 mt-0.5 tabular-nums">
              Save up to {MAX_SAVED_SOURCES} websites — all categories load automatically
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close website manager"
            className="w-10 h-10 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="p-5 sm:p-6 space-y-5 overflow-y-auto flex-1">
          {/* Live Sync Progress */}
          {syncProgress && (
            <div className="p-4 rounded-xl bg-[#13223b] border border-[#1d7bf5]/35 space-y-2.5">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Loader2 className="w-4 h-4 text-[#3b9eff] animate-spin shrink-0" />
                  <span className="text-sm font-semibold text-white truncate">
                    Syncing {syncProgress.sourceName}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={onStopSync}
                  className="px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/15 text-xs font-medium text-white inline-flex items-center gap-1 cursor-pointer shrink-0"
                >
                  <Square className="w-3 h-3 fill-current" />
                  Stop
                </button>
              </div>
              <p className="text-xs text-slate-300 tabular-nums">
                {syncProgress.stage} · {syncProgress.videosFound} videos found
              </p>
              {syncProgress.totalCategories > 0 && (
                <div className="h-1.5 w-full rounded-full bg-white/10 overflow-hidden">
                  <div
                    className="h-full bg-[#1d7bf5] transition-all duration-300"
                    style={{
                      width: `${Math.min(
                        100,
                        Math.round((syncProgress.loadedCategories / syncProgress.totalCategories) * 100)
                      )}%`,
                    }}
                  />
                </div>
              )}
            </div>
          )}

          {/* Cleared Data Confirmation Banner */}
          {clearedNotice && (
            <div className="px-3.5 py-2.5 rounded-xl bg-emerald-500/10 border border-emerald-400/25 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <p className="text-xs text-emerald-200">
                Saved websites, videos, categories, and My List have been cleared.
              </p>
            </div>
          )}

          {/* 3 Website Slots */}
          <div className="space-y-3">
            {slots.map((source, idx) =>
              source ? (
                <div
                  key={source.id}
                  className="p-4 rounded-xl bg-[#111a2b] border border-white/[0.08] flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-3 min-w-0 flex-1">
                    <div className="w-10 h-10 rounded-lg bg-[#1d7bf5]/15 text-[#3b9eff] flex items-center justify-center shrink-0 font-display font-bold text-sm tabular-nums">
                      {idx + 1}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 min-w-0">
                        <h3 className="text-sm font-semibold text-white truncate">
                          {source.name}
                        </h3>
                        {source.status === 'ready' && (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        )}
                        {source.status === 'error' && (
                          <AlertCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        )}
                      </div>
                      <p className="text-xs text-slate-400 truncate mt-0.5 tabular-nums">
                        {source.hostname} · {source.categoryCount} {source.categoryCount === 1 ? 'category' : 'categories'} · {source.videoCount} {source.videoCount === 1 ? 'video' : 'videos'}
                      </p>
                      {source.status === 'error' && source.errorMessage && (
                        <p className="text-xs text-amber-300 mt-1 line-clamp-1">
                          {source.errorMessage}
                        </p>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => onSyncSource(source)}
                      disabled={isBusy}
                      aria-label={`Sync ${source.name}`}
                      className="w-9 h-9 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 flex items-center justify-center transition-colors cursor-pointer disabled:opacity-40"
                    >
                      <RefreshCw
                        className={`w-4 h-4 ${syncProgress?.sourceId === source.id ? 'animate-spin text-[#3b9eff]' : ''}`}
                      />
                    </button>
                    <button
                      type="button"
                      onClick={() => onRemoveSource(source.id)}
                      disabled={isBusy && syncProgress?.sourceId === source.id}
                      aria-label={`Remove ${source.name}`}
                      className="w-9 h-9 rounded-lg bg-white/[0.06] hover:bg-red-500/20 text-slate-300 hover:text-red-300 flex items-center justify-center transition-colors cursor-pointer disabled:opacity-40"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ) : (
                <div
                  key={`empty-slot-${idx}`}
                  className="px-4 py-3.5 rounded-xl border border-dashed border-white/[0.12] flex items-center gap-3 text-slate-500"
                >
                  <div className="w-10 h-10 rounded-lg bg-white/[0.03] flex items-center justify-center shrink-0 font-display font-semibold text-sm tabular-nums">
                    {idx + 1}
                  </div>
                  <span className="text-xs sm:text-sm">Empty website slot</span>
                </div>
              )
            )}
          </div>

          {/* Add New Website Form */}
          {canAddMore && (
            <form onSubmit={handleSubmit} className="pt-2 space-y-3 border-t border-white/[0.08]">
              <p className="text-xs font-semibold text-slate-300">
                Add website ({sources.length + 1} of {MAX_SAVED_SOURCES})
              </p>
              <div className="space-y-2.5">
                <input
                  type="url"
                  inputMode="url"
                  value={urlInput}
                  onChange={(e) => {
                    setUrlInput(e.target.value);
                    if (formError) setFormError(null);
                  }}
                  placeholder="https://example.com"
                  aria-label="Website URL"
                  className="w-full h-11 px-3.5 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-sm text-white placeholder:text-slate-500 focus:outline-none transition-colors"
                />
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="text"
                    value={labelInput}
                    onChange={(e) => setLabelInput(e.target.value)}
                    placeholder="Display name (optional)"
                    aria-label="Display name"
                    maxLength={32}
                    className="w-full sm:flex-1 h-11 shrink-0 px-3.5 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-sm text-white placeholder:text-slate-500 focus:outline-none transition-colors"
                  />
                  <button
                    type="submit"
                    disabled={isBusy}
                    className="h-11 px-5 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-4 h-4" />
                    Save &amp; Auto-Load
                  </button>
                </div>
              </div>
              {formError && (
                <p className="text-xs text-amber-300 flex items-center gap-1.5">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                  {formError}
                </p>
              )}
            </form>
          )}

          {/* Clear Saved Data Section */}
          {onClearSavedData && (hasSavedData || sources.length > 0) && (
            <div className="pt-3 border-t border-white/[0.08]">
              {confirmClear ? (
                <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-400/25 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <p className="text-xs text-red-100 leading-relaxed">
                    Remove all saved websites, loaded videos, categories, My List, and quality preference?
                  </p>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setConfirmClear(false)}
                      className="h-8 px-3 rounded-lg bg-white/10 hover:bg-white/15 text-xs font-medium text-white cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onClearSavedData();
                        setConfirmClear(false);
                        setClearedNotice(true);
                        setTimeout(() => setClearedNotice(false), 4000);
                      }}
                      className="h-8 px-3 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white cursor-pointer"
                    >
                      Clear All
                    </button>
                  </div>
                </div>
              ) : (
                <div className="flex items-center justify-between gap-3">
                  <p className="text-xs text-slate-400">
                    Remove all locally saved websites, videos, and My List.
                  </p>
                  <button
                    type="button"
                    onClick={() => {
                      setClearedNotice(false);
                      setConfirmClear(true);
                    }}
                    className="h-8 px-3 rounded-lg bg-white/[0.06] hover:bg-red-500/20 text-xs font-medium text-slate-300 hover:text-red-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Clear Saved Data
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="px-5 sm:px-6 py-4 border-t border-white/[0.08] bg-[#0a101c] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3.5 sm:gap-4">
            <button
              type="button"
              onClick={onOpenServerSettings}
              className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Server className="w-3.5 h-3.5" />
              Server URL
            </button>
            {onOpenVpn && (
              <button
                type="button"
                onClick={onOpenVpn}
                className={`text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                  vpnEnabled ? 'text-emerald-400 hover:text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Shield className="w-3.5 h-3.5" />
                {vpnEnabled ? 'VPN On' : 'VPN'}
              </button>
            )}
            {onOpenAppLock && (
              <button
                type="button"
                onClick={onOpenAppLock}
                className={`text-xs inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                  appLockEnabled ? 'text-[#6db5ff] hover:text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                <Lock className="w-3.5 h-3.5" />
                {appLockEnabled ? 'App Lock On' : 'App Lock'}
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {sources.length > 0 && (
              <button
                type="button"
                onClick={onSyncAll}
                disabled={isBusy}
                className="h-9 px-3.5 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-white text-xs font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-40 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Refresh All
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="h-9 px-4 rounded-lg bg-white text-[#070b14] hover:bg-slate-200 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
            >
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
