import React, { useState, useEffect } from 'react';
import { Server, X, CheckCircle2, AlertTriangle, RotateCcw } from 'lucide-react';
import { getApiBaseUrl, setApiBaseUrl, safeParseJsonResponse } from '../utils/apiClient.ts';

interface ServerSettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSaved: () => void;
}

export const ServerSettingsModal: React.FC<ServerSettingsModalProps> = ({
  isOpen,
  onClose,
  onSaved,
}) => {
  const [urlInput, setUrlInput] = useState('');
  const [status, setStatus] = useState<{ ok: boolean; message: string } | null>(null);
  const [isTesting, setIsTesting] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setUrlInput(getApiBaseUrl());
      setStatus(null);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const handleSave = async () => {
    const res = setApiBaseUrl(urlInput);
    if (!res.ok) {
      setStatus({ ok: false, message: res.error || 'Invalid URL' });
      return;
    }

    if (!res.normalized) {
      setStatus({ ok: true, message: 'Reset to default same-origin server.' });
      onSaved();
      return;
    }

    setIsTesting(true);
    setStatus(null);
    try {
      const check = await fetch(`${res.normalized}/api/security/stats`);
      await safeParseJsonResponse(check);
      if (check.ok) {
        setStatus({ ok: true, message: 'Connected to backend server successfully.' });
        onSaved();
      } else {
        setStatus({ ok: false, message: `Saved URL, but server responded with HTTP ${check.status}.` });
      }
    } catch (err) {
      setStatus({
        ok: false,
        message:
          err instanceof Error && err.message.includes('HTML')
            ? err.message
            : 'Saved URL, but could not reach the backend API. Verify HTTPS and CORS settings.',
      });
    } finally {
      setIsTesting(false);
    }
  };

  const handleReset = () => {
    setApiBaseUrl('');
    setUrlInput('');
    setStatus({ ok: true, message: 'Reset to default same-origin server.' });
    onSaved();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-3 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Backend Server Settings"
    >
      <div className="w-full max-w-lg bg-zinc-950 rounded-2xl border border-zinc-800 shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-3 p-4 sm:p-5 border-b border-zinc-800/80">
          <div className="flex items-center gap-3 min-w-0">
            <div className="p-2 rounded-xl bg-zinc-900 border border-zinc-700 text-red-400 shrink-0">
              <Server className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3 className="font-extrabold text-base text-white">Backend API Server (Optional)</h3>
              <p className="text-xs text-zinc-400">
                Android APK works built-in on-device when left blank
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close server settings"
            className="w-8 h-8 rounded-full bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-white flex items-center justify-center cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 sm:p-5 space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="backend-server-url" className="text-xs font-bold text-zinc-300 uppercase tracking-wider">
              Server Origin URL (HTTPS recommended)
            </label>
            <input
              id="backend-server-url"
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://your-backend.example.com"
              className="w-full bg-zinc-900 border border-zinc-800 rounded-xl px-3.5 py-2.5 text-xs text-white placeholder-zinc-500 font-mono focus:outline-none focus:border-red-500"
            />
            <p className="text-[11px] text-zinc-500 leading-relaxed">
              Leave blank to use the built-in server on web or built-in on-device scraping on Android. Only enter a URL if you want to route through your own hosted Express server.
            </p>
          </div>

          {status && (
            <div
              className={`p-3 rounded-xl border text-xs flex items-start gap-2 ${
                status.ok
                  ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
                  : 'bg-amber-950/60 border-amber-800 text-amber-200'
              }`}
            >
              {status.ok ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              )}
              <span>{status.message}</span>
            </div>
          )}
        </div>

        <div className="flex items-center justify-between gap-2 p-4 sm:px-5 border-t border-zinc-800/80 bg-zinc-950">
          <button
            onClick={handleReset}
            className="px-3 py-2 rounded-xl text-xs font-semibold text-zinc-400 hover:text-white flex items-center gap-1.5 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset
          </button>
          <div className="flex items-center gap-2">
            <button
              onClick={onClose}
              className="px-4 py-2 rounded-xl text-xs font-semibold text-zinc-400 hover:text-white cursor-pointer"
            >
              Close
            </button>
            <button
              onClick={handleSave}
              disabled={isTesting}
              className="px-4 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white font-bold text-xs cursor-pointer disabled:opacity-50"
            >
              {isTesting ? 'Checking...' : 'Save & Test'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
