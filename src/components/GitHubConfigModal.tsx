import React, { useState } from 'react';
import {
  Github,
  X,
  CheckCircle2,
  AlertTriangle,
  Code,
  ShieldCheck,
  Download,
  Loader2,
} from 'lucide-react';
import { ScraperConfig } from '../types/index.ts';
import { PRESET_GITHUB_CONFIGS } from '../services/scraperPresets.ts';
import { apiUrl } from '../utils/apiClient.ts';

interface GitHubConfigModalProps {
  isOpen: boolean;
  onClose: () => void;
  activeConfig?: ScraperConfig;
  onApplyConfig: (config: ScraperConfig) => void;
}

export const GitHubConfigModal: React.FC<GitHubConfigModalProps> = ({
  isOpen,
  onClose,
  activeConfig,
  onApplyConfig,
}) => {
  const [githubUrl, setGithubUrl] = useState('');
  const [jsonText, setJsonText] = useState(
    JSON.stringify(activeConfig || PRESET_GITHUB_CONFIGS[0], null, 2)
  );
  const [isLoading, setIsLoading] = useState(false);
  const [validationResult, setValidationResult] = useState<{
    isValid: boolean;
    error?: string;
    checksum?: string;
    sanitizedConfig?: ScraperConfig;
  } | null>(null);

  if (!isOpen) return null;

  const handleFetchFromGitHub = async () => {
    if (!githubUrl.trim()) return;
    setIsLoading(true);
    setValidationResult(null);

    try {
      const res = await fetch(apiUrl('/api/github-config/fetch'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ githubUrl: githubUrl.trim() }),
      });
      const data = await res.json();

      if (!res.ok || !data.success) {
        setValidationResult({
          isValid: false,
          error: data.error || 'Failed to download and validate configuration',
        });
      } else {
        setJsonText(JSON.stringify(data.config, null, 2));
        setValidationResult({
          isValid: true,
          checksum: data.checksum,
          sanitizedConfig: data.config,
        });
      }
    } catch (err: unknown) {
      setValidationResult({
        isValid: false,
        error: err instanceof Error ? err.message : 'Network failure',
      });
    } finally {
      setIsLoading(false);
    }
  };

  const handleValidateJson = async () => {
    try {
      const res = await fetch(apiUrl('/api/github-config/validate'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonString: jsonText }),
      });
      const data = await res.json();
      setValidationResult(data);
      if (data.isValid && data.sanitizedConfig) {
        onApplyConfig(data.sanitizedConfig);
      }
    } catch (err: unknown) {
      setValidationResult({
        isValid: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handleSelectPreset = (preset: typeof PRESET_GITHUB_CONFIGS[0]) => {
    setJsonText(JSON.stringify(preset, null, 2));
    setValidationResult(null);
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-3 sm:p-4 animate-in fade-in duration-200"
      role="dialog"
      aria-modal="true"
      aria-label="GitHub and JSON Scraper Configuration"
    >
      <div className="relative w-full max-w-2xl max-h-[90dvh] bg-zinc-950 rounded-2xl border border-zinc-800 shadow-2xl overflow-hidden flex flex-col">
        {/* Header (Fixed) */}
        <div className="shrink-0 flex items-start justify-between gap-3 p-4 sm:p-6 pb-4 border-b border-zinc-800/80">
          <div className="flex items-center gap-3 min-w-0">
            <div className="p-2 sm:p-2.5 rounded-xl bg-zinc-900 border border-zinc-700 text-white shrink-0">
              <Github className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3 className="font-extrabold text-base sm:text-lg text-white">GitHub & JSON Scraper Config</h3>
              <p className="text-xs text-zinc-400">
                Schema-validated parser configs with code execution prevention
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            aria-label="Close configuration modal"
            className="w-8 h-8 rounded-full bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-white flex items-center justify-center transition cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-5 min-h-0">
          {/* GitHub URL Import */}
          <div className="space-y-2">
            <label className="text-xs font-bold text-zinc-300 uppercase tracking-wider">
              Fetch from GitHub Repository
            </label>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="url"
                value={githubUrl}
                onChange={(e) => setGithubUrl(e.target.value)}
                placeholder="https://github.com/owner/repo/raw/main/scraper.json"
                className="flex-1 min-w-0 bg-zinc-900 border border-zinc-800 rounded-xl px-3.5 py-2.5 text-xs text-white placeholder-zinc-500 font-mono focus:outline-none focus:border-red-500"
              />
              <button
                onClick={handleFetchFromGitHub}
                disabled={isLoading || !githubUrl.trim()}
                className="w-full sm:w-auto px-4 py-2.5 rounded-xl bg-zinc-800 hover:bg-zinc-700 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition cursor-pointer disabled:opacity-50 shrink-0"
              >
                {isLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
                Fetch & Audit
              </button>
            </div>
          </div>

          {/* Presets */}
          <div className="space-y-1.5">
            <label className="text-xs font-bold text-zinc-400">Verified Config Presets:</label>
            <div className="flex flex-wrap gap-2">
              {PRESET_GITHUB_CONFIGS.map((preset, idx) => (
                <button
                  key={idx}
                  onClick={() => handleSelectPreset(preset)}
                  className="px-3 py-1.5 rounded-lg bg-zinc-900/90 hover:bg-zinc-800 border border-zinc-800 text-xs text-zinc-300 hover:text-white transition cursor-pointer"
                >
                  {preset.name}
                </button>
              ))}
            </div>
          </div>

          {/* JSON Schema Code Editor */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400">
              <span className="flex items-center gap-1 font-mono text-[11px]">
                <Code className="w-3.5 h-3.5 text-red-500 shrink-0" />
                JSON Schema Editor (Max 64KB, No Scripts)
              </span>
              {validationResult?.checksum && (
                <span className="font-mono text-[10px] text-zinc-500 break-all">
                  SHA-256: {validationResult.checksum.substring(0, 16)}...
                </span>
              )}
            </div>
            <textarea
              value={jsonText}
              onChange={(e) => setJsonText(e.target.value)}
              aria-label="Scraper JSON configuration editor"
              className="w-full h-44 sm:h-52 bg-black border border-zinc-800 rounded-xl p-3 text-xs text-emerald-400 font-mono focus:outline-none focus:border-emerald-500/70"
              spellCheck={false}
            />
          </div>

          {/* Validation Result Box */}
          {validationResult && (
            <div className={`p-3 rounded-xl border text-xs flex items-start gap-2.5 ${
              validationResult.isValid
                ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
                : 'bg-red-950/60 border-red-800 text-red-300'
            }`}>
              {validationResult.isValid ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              )}
              <div className="space-y-0.5 min-w-0">
                <p className="font-bold">
                  {validationResult.isValid ? 'Configuration Verified & Safe' : 'Configuration Rejected'}
                </p>
                <p className="text-[11px] opacity-90 break-words">
                  {validationResult.error || 'Schema valid. 0 code execution patterns detected.'}
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Footer Actions (Fixed) */}
        <div className="shrink-0 flex items-center justify-end gap-2 sm:gap-3 p-4 sm:px-6 border-t border-zinc-800/80 bg-zinc-950">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-xl text-xs font-semibold text-zinc-400 hover:text-white transition cursor-pointer"
          >
            Cancel
          </button>
          <button
            onClick={handleValidateJson}
            className="px-4 sm:px-5 py-2.5 rounded-xl bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-500 hover:to-rose-500 text-white font-bold text-xs flex items-center gap-1.5 shadow-lg shadow-red-600/30 transition cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Audit & Apply</span>
          </button>
        </div>
      </div>
    </div>
  );
};
