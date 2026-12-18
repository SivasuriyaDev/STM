import React, { useState, useEffect } from 'react';
import {
  Shield,
  ShieldCheck,
  X,
  Globe,
  Server,
  Radio,
  Loader2,
  CheckCircle2,
  AlertCircle,
  Smartphone,
  Activity,
} from 'lucide-react';
import type { DohProvider, VpnConfig, VpnLocation } from '../types/index.ts';
import { DOH_PROVIDERS, normalizeDohProvider, validateProxyUrlInput } from '../security/dohResolver.ts';
import { STEALTH_USER_AGENTS } from '../utils/vpnConfig.ts';
import { testVpnRoutingConnection, VpnTestResult } from '../services/scraperApi.ts';
import { isNativeAndroidApp } from '../utils/apiClient.ts';

interface VpnManagerModalProps {
  isOpen: boolean;
  onClose: () => void;
  vpnConfig: VpnConfig;
  onUpdateConfig: (newConfig: VpnConfig) => void;
  onOpenServerSettings?: () => void;
  locations?: VpnLocation[];
}

const DOH_OPTIONS: DohProvider[] = ['cloudflare', 'google', 'quad9', 'system'];

export const VpnManagerModal: React.FC<VpnManagerModalProps> = ({
  isOpen,
  onClose,
  vpnConfig,
  onUpdateConfig,
  onOpenServerSettings,
}) => {
  const [enabled, setEnabled] = useState<boolean>(vpnConfig.enabled);
  const [dohProvider, setDohProvider] = useState<DohProvider>(
    normalizeDohProvider(vpnConfig.dohProvider ?? 'cloudflare')
  );
  const [proxyInput, setProxyInput] = useState<string>(vpnConfig.proxyUrl || '');
  const [userAgent, setUserAgent] = useState<string>(
    vpnConfig.stealthUserAgent || STEALTH_USER_AGENTS[0].value
  );
  const [proxyError, setProxyError] = useState<string | null>(null);

  const [testing, setTesting] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<VpnTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const nativeAndroid = isNativeAndroidApp();

  useEffect(() => {
    if (!isOpen) return;
    setEnabled(vpnConfig.enabled);
    setDohProvider(normalizeDohProvider(vpnConfig.dohProvider ?? 'cloudflare'));
    setProxyInput(vpnConfig.proxyUrl || '');
    setUserAgent(vpnConfig.stealthUserAgent || STEALTH_USER_AGENTS[0].value);
    setProxyError(null);
    setTestError(null);
    setTestResult(null);
  }, [isOpen, vpnConfig]);

  if (!isOpen) return null;

  const validateAndNormalizeProxy = (): { valid: boolean; normalized: string } => {
    if (!proxyInput.trim()) {
      setProxyError(null);
      return { valid: true, normalized: '' };
    }
    const check = validateProxyUrlInput(proxyInput);
    if (!check.valid) {
      setProxyError(check.error || 'Invalid proxy URL');
      return { valid: false, normalized: '' };
    }
    setProxyError(null);
    return { valid: true, normalized: check.normalized };
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    const proxyCheck = validateAndNormalizeProxy();
    if (!proxyCheck.valid) return;

    onUpdateConfig({
      ...vpnConfig,
      enabled,
      currentLocationId: dohProvider,
      dnsLeakProtection: enabled && dohProvider !== 'system',
      dohProvider,
      proxyUrl: proxyCheck.normalized,
      stealthUserAgent: userAgent,
    });
    onClose();
  };

  const handleRunTest = async () => {
    const proxyCheck = validateAndNormalizeProxy();
    if (!proxyCheck.valid) return;

    setTesting(true);
    setTestError(null);
    setTestResult(null);

    try {
      const effectiveDoh: DohProvider = enabled ? dohProvider : 'system';
      const effectiveProxy = enabled && proxyCheck.normalized ? proxyCheck.normalized : undefined;
      const result = await testVpnRoutingConnection({
        dohProvider: effectiveDoh,
        proxyUrl: effectiveProxy,
      });
      setTestResult(result);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Unable to test connection.');
    } finally {
      setTesting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/75 backdrop-blur-sm p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="vpn-modal-title"
    >
      <div className="absolute inset-0" onClick={onClose} aria-hidden="true" />

      <form
        onSubmit={handleSave}
        className="relative w-full max-w-xl bg-[#0d1422] border border-white/10 rounded-t-3xl sm:rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]"
      >
        {/* Mobile grab handle */}
        <div className="sm:hidden pt-3 pb-1 flex justify-center">
          <div className="w-10 h-1 rounded-full bg-white/20" />
        </div>

        {/* Header */}
        <div className="px-5 sm:px-6 pt-4 sm:pt-5 pb-4 border-b border-white/[0.08] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border ${
                enabled
                  ? 'bg-emerald-500/15 border-emerald-400/30 text-emerald-300'
                  : 'bg-white/[0.05] border-white/10 text-slate-400'
              }`}
            >
              {enabled ? <ShieldCheck className="w-5 h-5" /> : <Shield className="w-5 h-5" />}
            </div>
            <div className="min-w-0">
              <h2 id="vpn-modal-title" className="font-display text-lg sm:text-xl font-bold text-white">
                VPN &amp; Privacy Routing
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 truncate">
                Encrypted DNS-over-HTTPS, proxy tunnel &amp; Android VPN
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close VPN settings"
            className="w-10 h-10 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="p-5 sm:p-6 space-y-5 overflow-y-auto flex-1">
          {/* Master Switch */}
          <div className="p-4 rounded-xl bg-[#111a2b] border border-white/[0.08] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2">
                <span
                  className={`w-2.5 h-2.5 rounded-full shrink-0 ${
                    enabled ? 'bg-emerald-400' : 'bg-slate-500'
                  }`}
                />
                <p className="text-sm font-semibold text-white">
                  {enabled ? 'Protected Routing Active' : 'Direct Mode (No DoH / Proxy)'}
                </p>
              </div>
              <p className="text-xs text-slate-400">
                {enabled
                  ? `Using ${DOH_PROVIDERS[dohProvider].label}${proxyInput.trim() ? ' + Custom Proxy Tunnel' : ''}`
                  : 'Requests use standard system DNS without proxy routing'}
              </p>
            </div>

            <button
              type="button"
              role="switch"
              aria-checked={enabled}
              onClick={() => setEnabled((prev) => !prev)}
              className={`h-9 px-4 rounded-lg text-xs font-semibold transition-colors cursor-pointer shrink-0 whitespace-nowrap ${
                enabled
                  ? 'bg-emerald-500 hover:bg-emerald-400 text-[#070b14]'
                  : 'bg-white/[0.08] hover:bg-white/[0.14] text-white'
              }`}
            >
              {enabled ? 'Enabled' : 'Enable VPN'}
            </button>
          </div>

          {/* Encrypted DNS-over-HTTPS Selector */}
          <div className="space-y-2.5">
            <label className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
              <Globe className="w-3.5 h-3.5 text-[#3b9eff]" />
              Encrypted DNS Resolver (DoH)
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {DOH_OPTIONS.map((id) => {
                const meta = DOH_PROVIDERS[id];
                const selected = dohProvider === id;
                return (
                  <button
                    key={id}
                    type="button"
                    disabled={!enabled}
                    onClick={() => setDohProvider(id)}
                    className={`p-3 rounded-xl border text-left transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                      selected
                        ? 'bg-[#1d7bf5]/15 border-[#1d7bf5] text-white'
                        : 'bg-[#111a2b] hover:bg-[#162238] border-white/[0.08] text-slate-200'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs sm:text-sm font-semibold text-white">{meta.label}</span>
                      {selected && <CheckCircle2 className="w-4 h-4 text-[#3b9eff] shrink-0" />}
                    </div>
                    <p className="text-[11px] text-slate-400 mt-0.5 line-clamp-1">{meta.description}</p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Optional HTTP/HTTPS Proxy Tunnel */}
          <div className="space-y-2">
            <label
              htmlFor="vpn-proxy-input"
              className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"
            >
              <Server className="w-3.5 h-3.5 text-[#3b9eff]" />
              Custom HTTP/HTTPS Proxy (Optional)
            </label>
            <input
              id="vpn-proxy-input"
              type="url"
              inputMode="url"
              disabled={!enabled}
              value={proxyInput}
              onChange={(e) => {
                setProxyInput(e.target.value);
                if (proxyError) setProxyError(null);
              }}
              placeholder="http://your-proxy.example.com:8080"
              className="w-full h-11 px-3.5 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-sm text-white placeholder:text-slate-500 focus:outline-none disabled:opacity-45"
            />
            {proxyError ? (
              <p className="text-xs text-amber-300 flex items-center gap-1.5">
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                {proxyError}
              </p>
            ) : (
              <p className="text-xs text-slate-400 leading-relaxed">
                {nativeAndroid
                  ? 'Proxy URL tunneling works when connected to a backend Server URL. Leave empty for direct on-device DoH.'
                  : 'Routes Express backend scraping and category discovery through an HTTPS CONNECT tunnel.'}
              </p>
            )}
          </div>

          {/* Stealth User-Agent Identity */}
          <div className="space-y-2">
            <label
              htmlFor="vpn-ua-select"
              className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"
            >
              <Radio className="w-3.5 h-3.5 text-[#3b9eff]" />
              Browser Request Identity
            </label>
            <select
              id="vpn-ua-select"
              disabled={!enabled}
              value={userAgent}
              onChange={(e) => setUserAgent(e.target.value)}
              className="w-full h-11 px-3.5 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-xs sm:text-sm text-slate-200 focus:outline-none cursor-pointer disabled:opacity-45"
            >
              {STEALTH_USER_AGENTS.map((ua) => (
                <option key={ua.value} value={ua.value}>
                  {ua.label}
                </option>
              ))}
            </select>
          </div>

          {/* Honest Live Connection & Exit IP Check */}
          <div className="p-4 rounded-xl bg-[#111a2b] border border-white/[0.08] space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div>
                <p className="text-xs font-semibold text-white">Live Connection &amp; Exit IP Check</p>
                <p className="text-[11px] text-slate-400">
                  Measures real DNS-over-HTTPS latency and checks current public exit IP.
                </p>
              </div>
              <button
                type="button"
                onClick={handleRunTest}
                disabled={testing}
                className="h-9 px-3.5 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Activity className="w-3.5 h-3.5" />}
                {testing ? 'Testing...' : 'Test Connection'}
              </button>
            </div>

            {testError && (
              <div className="px-3 py-2 rounded-lg bg-amber-500/10 border border-amber-400/25 flex items-center gap-2 text-xs text-amber-200">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{testError}</span>
              </div>
            )}

            {testResult && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
                <div className="p-2.5 rounded-lg bg-[#070b14] border border-white/[0.06]">
                  <p className="text-[11px] text-slate-400">Exit IP</p>
                  <p className="text-xs font-mono font-semibold text-white truncate mt-0.5">
                    {testResult.exitIp || 'Unavailable'}
                  </p>
                </div>
                <div className="p-2.5 rounded-lg bg-[#070b14] border border-white/[0.06]">
                  <p className="text-[11px] text-slate-400">DoH Latency</p>
                  <p className="text-xs font-mono font-semibold text-emerald-300 mt-0.5">
                    {testResult.dohLatencyMs !== null ? `${testResult.dohLatencyMs} ms` : 'System DNS'}
                  </p>
                </div>
                <div className="p-2.5 rounded-lg bg-[#070b14] border border-white/[0.06]">
                  <p className="text-[11px] text-slate-400">Route Time</p>
                  <p className="text-xs font-mono font-semibold text-white mt-0.5">
                    {testResult.routeLatencyMs} ms{testResult.proxyActive ? ' (Proxy)' : ''}
                  </p>
                </div>
              </div>
            )}
          </div>

          {/* Honest Android System VPN Guidance */}
          <div className="p-3.5 rounded-xl bg-[#0a1220] border border-[#1d7bf5]/25 flex items-start gap-3">
            <Smartphone className="w-4 h-4 text-[#6db5ff] shrink-0 mt-0.5" />
            <div className="space-y-1.5 text-xs text-slate-300 leading-relaxed min-w-0">
              <p>
                <strong className="text-white">Full Device VPN on Android:</strong> Turning on WireGuard,
                1.1.1.1 WARP, or ProtonVPN on your phone tunnels all website loads and video playback
                automatically inside this app.
              </p>
              {onOpenServerSettings && (
                <button
                  type="button"
                  onClick={onOpenServerSettings}
                  className="text-xs font-semibold text-[#6db5ff] hover:text-white underline underline-offset-2 cursor-pointer"
                >
                  Configure custom backend Server URL →
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-5 sm:px-6 py-4 border-t border-white/[0.08] bg-[#0a101c] flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="h-9 px-4 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-white text-xs font-semibold transition-colors cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            className="h-9 px-4 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-xs font-semibold transition-colors cursor-pointer"
          >
            Save VPN Settings
          </button>
        </div>
      </form>
    </div>
  );
};
