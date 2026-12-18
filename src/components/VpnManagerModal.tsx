import React from 'react';
import {
  Lock,
  ShieldCheck,
  Check,
  X,
  Radio,
} from 'lucide-react';
import { VpnConfig, VpnLocation } from '../types/index.ts';

interface VpnManagerModalProps {
  isOpen: boolean;
  onClose: () => void;
  vpnConfig: VpnConfig;
  onUpdateConfig: (newConfig: VpnConfig) => void;
  locations: VpnLocation[];
}

export const VpnManagerModal: React.FC<VpnManagerModalProps> = ({
  isOpen,
  onClose,
  vpnConfig,
  onUpdateConfig,
  locations,
}) => {
  if (!isOpen) return null;

  const handleToggle = () => {
    onUpdateConfig({
      ...vpnConfig,
      enabled: !vpnConfig.enabled,
    });
  };

  const handleSelectLocation = (id: string) => {
    onUpdateConfig({
      ...vpnConfig,
      currentLocationId: id,
    });
  };

  const handleUserAgentChange = (ua: string) => {
    onUpdateConfig({
      ...vpnConfig,
      stealthUserAgent: ua,
    });
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-3 sm:p-4 animate-in fade-in duration-200"
      role="dialog"
      aria-modal="true"
      aria-label="VPN and Encrypted Tunnel Settings"
    >
      <div className="relative w-full max-w-xl max-h-[90dvh] bg-zinc-950 rounded-2xl border border-zinc-800 shadow-2xl overflow-y-auto p-4 sm:p-6 space-y-5 sm:space-y-6">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-zinc-800/80 pb-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className={`p-2 sm:p-2.5 rounded-xl border shrink-0 ${
              vpnConfig.enabled
                ? 'bg-emerald-950/80 border-emerald-800 text-emerald-400'
                : 'bg-zinc-900 border-zinc-700 text-zinc-400'
            }`}>
              <Lock className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h3 className="font-extrabold text-base sm:text-lg text-white">VPN & Encrypted Tunnel</h3>
              <p className="text-xs text-zinc-400">
                Route scraper and streaming requests through privacy relays
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            aria-label="Close VPN settings"
            className="w-8 h-8 rounded-full bg-zinc-900 hover:bg-zinc-800 text-zinc-400 hover:text-white flex items-center justify-center transition cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Master Switch */}
        <div className="bg-zinc-900/90 rounded-2xl p-4 border border-zinc-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${vpnConfig.enabled ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-600'}`} />
              <p className="font-bold text-sm text-white">
                {vpnConfig.enabled ? 'Secure Tunnel Active' : 'Direct Connection'}
              </p>
            </div>
            <p className="text-xs text-zinc-400">
              {vpnConfig.enabled
                ? 'Encrypted AES-256 GCM pipe with DNS leak shield'
                : 'Traffic leaves server directly without proxy routing'}
            </p>
          </div>

          <button
            onClick={handleToggle}
            className={`w-full sm:w-auto px-4 py-2 rounded-xl font-bold text-xs transition cursor-pointer shrink-0 ${
              vpnConfig.enabled
                ? 'bg-emerald-500 hover:bg-emerald-400 text-black shadow-lg shadow-emerald-500/20'
                : 'bg-zinc-800 hover:bg-zinc-700 text-white'
            }`}
          >
            {vpnConfig.enabled ? 'Connected' : 'Enable VPN'}
          </button>
        </div>

        {/* Server Locations */}
        <div className="space-y-2">
          <label className="text-xs font-bold text-zinc-300 uppercase tracking-wider">
            Tunnel Server Node
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {locations.map((loc) => {
              const isSelected = vpnConfig.currentLocationId === loc.id;
              return (
                <button
                  key={loc.id}
                  onClick={() => handleSelectLocation(loc.id)}
                  className={`p-3 rounded-xl border text-left flex items-center justify-between gap-2 transition cursor-pointer ${
                    isSelected
                      ? 'bg-emerald-950/40 border-emerald-500/80 text-white shadow-md'
                      : 'bg-zinc-900/60 hover:bg-zinc-800/70 border-zinc-800 text-zinc-300'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="text-lg shrink-0">{loc.flag}</span>
                    <div className="min-w-0">
                      <p className="font-bold text-xs text-white truncate">{loc.city}</p>
                      <p className="text-[10px] text-zinc-400 truncate">{loc.country}</p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono text-[10px] text-emerald-400 font-semibold">
                      {loc.pingMs}ms
                    </span>
                    {isSelected && <Check className="w-4 h-4 text-emerald-400" />}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Stealth User-Agent Masking */}
        <div className="space-y-2">
          <label className="text-xs font-bold text-zinc-300 uppercase tracking-wider flex items-center gap-1.5">
            <Radio className="w-3.5 h-3.5 text-red-500 shrink-0" />
            Stealth User-Agent Identity
          </label>
          <select
            value={vpnConfig.stealthUserAgent}
            onChange={(e) => handleUserAgentChange(e.target.value)}
            aria-label="Stealth User-Agent Identity"
            className="w-full bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2.5 text-xs text-zinc-200 focus:outline-none focus:border-red-500 cursor-pointer font-mono"
          >
            <option value="SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)">
              SecureStream Hardened Stealth Agent
            </option>
            <option value="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36">
              Desktop Chrome 124 (Windows x64)
            </option>
            <option value="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15">
              macOS Sonoma Safari 17
            </option>
            <option value="Mozilla/5.0 (SMART-TV; Linux; Tizen 6.5) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/5.2 Chrome/85.0.4183.93 TV Safari/537.36">
              SmartTV OTT Tizen Browser
            </option>
          </select>
        </div>

        {/* Security Features List */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs pt-3 border-t border-zinc-800/80">
          <div className="flex items-center gap-2 text-zinc-300">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>DNS Leak Protection: <strong>Active</strong></span>
          </div>
          <div className="flex items-center gap-2 text-zinc-300">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Kill Switch: <strong>Enabled</strong></span>
          </div>
        </div>
      </div>
    </div>
  );
};
