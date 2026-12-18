import React, { useState } from 'react';
import { X, Lock, ShieldCheck, KeyRound, Trash2, AlertCircle, CheckCircle2 } from 'lucide-react';
import {
  AUTO_LOCK_OPTIONS,
  AppLockConfig,
  MAX_FREE_ATTEMPTS,
  PinLength,
  clearFailedAttempts,
  createAppLockConfig,
  getRemainingLockoutSeconds,
  isValidPinFormat,
  recordFailedAttempt,
  verifyPinAgainstConfig,
} from '../utils/appLock.ts';

interface AppLockSettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  config: AppLockConfig | null;
  onSaveConfig: (next: AppLockConfig | null) => void;
  onLockNow: () => void;
}

type ModalMode = 'overview' | 'setup' | 'change-verify' | 'disable-verify';

export const AppLockSettingsModal: React.FC<AppLockSettingsModalProps> = ({
  isOpen,
  onClose,
  config,
  onSaveConfig,
  onLockNow,
}) => {
  const [mode, setMode] = useState<ModalMode>('overview');
  const [pinLength, setPinLength] = useState<PinLength>(config?.pinLength || 4);
  const [currentPin, setCurrentPin] = useState('');
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!isOpen) return null;

  const isEnabled = Boolean(config?.enabled);

  const resetForm = (nextMode: ModalMode = 'overview') => {
    setMode(nextMode);
    setCurrentPin('');
    setNewPin('');
    setConfirmPin('');
    setError(null);
    setNotice(null);
  };

  const handleClose = () => {
    resetForm('overview');
    onClose();
  };

  const handleEnableOrSavePin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!isValidPinFormat(newPin, pinLength)) {
      setError(`Enter a ${pinLength}-digit numeric PIN.`);
      return;
    }
    if (newPin !== confirmPin) {
      setError('Both PIN entries do not match.');
      return;
    }
    setBusy(true);
    try {
      const next = await createAppLockConfig(newPin, {
        autoLockMinutes: config?.autoLockMinutes ?? 5,
        lockOnBackground: config?.lockOnBackground ?? true,
      });
      onSaveConfig(next);
      resetForm('overview');
      setNotice(isEnabled ? 'PIN updated successfully.' : 'App Lock is now enabled.');
    } catch {
      setError('Could not save PIN on this device.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyCurrent = async (e: React.FormEvent, intent: 'change' | 'disable') => {
    e.preventDefault();
    if (!config) return;
    setError(null);
    const waitNow = getRemainingLockoutSeconds(config);
    if (waitNow > 0) {
      setError(`Too many attempts. Try again in ${waitNow}s.`);
      return;
    }
    if (!isValidPinFormat(currentPin, config.pinLength)) {
      setError(`Enter your current ${config.pinLength}-digit PIN.`);
      return;
    }
    setBusy(true);
    try {
      const ok = await verifyPinAgainstConfig(currentPin, config);
      if (!ok) {
        const next = recordFailedAttempt(config);
        onSaveConfig(next);
        setCurrentPin('');
        const waitAfter = getRemainingLockoutSeconds(next);
        if (waitAfter > 0) {
          setError(`Too many attempts. Try again in ${waitAfter}s.`);
        } else {
          const left = Math.max(1, MAX_FREE_ATTEMPTS - next.failedAttempts);
          setError(`Current PIN is incorrect (${left} attempt${left === 1 ? '' : 's'} left).`);
        }
        return;
      }
      if (intent === 'disable') {
        onSaveConfig(null);
        resetForm('overview');
        setNotice('App Lock turned off.');
      } else {
        onSaveConfig(clearFailedAttempts(config));
        setCurrentPin('');
        setNewPin('');
        setConfirmPin('');
        setPinLength(config.pinLength);
        setMode('setup');
      }
    } catch {
      setError('Could not verify current PIN.');
    } finally {
      setBusy(false);
    }
  };

  const handleAutoLockChange = (minutes: number) => {
    if (!config) return;
    onSaveConfig({ ...config, autoLockMinutes: minutes, updatedAt: new Date().toISOString() });
  };

  const handleBackgroundToggle = () => {
    if (!config) return;
    onSaveConfig({
      ...config,
      lockOnBackground: !config.lockOnBackground,
      updatedAt: new Date().toISOString(),
    });
  };

  const digitsOnly = (val: string, maxLen: number) => val.replace(/\D/g, '').slice(0, maxLen);

  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/75 backdrop-blur-sm p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-lock-settings-title"
    >
      <div className="absolute inset-0" onClick={handleClose} aria-hidden="true" />

      <div className="relative w-full max-w-md bg-[#0d1422] border border-white/10 rounded-t-3xl sm:rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Mobile grab handle */}
        <div className="sm:hidden pt-3 pb-1 flex justify-center">
          <div className="w-10 h-1 rounded-full bg-white/20" />
        </div>

        {/* Header */}
        <div className="px-5 sm:px-6 pt-4 sm:pt-5 pb-4 border-b border-white/[0.08] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-9 h-9 rounded-lg bg-[#1d7bf5]/15 text-[#3b9eff] flex items-center justify-center shrink-0">
              <Lock className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h2 id="app-lock-settings-title" className="font-display text-lg font-bold text-white">
                App Lock
              </h2>
              <p className="text-xs text-slate-400">
                {isEnabled ? `Active · ${config?.pinLength}-digit PIN` : 'Protect your saved videos with a PIN'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close App Lock settings"
            className="w-9 h-9 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.06] flex items-center justify-center transition-colors cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 sm:p-6 space-y-5 overflow-y-auto">
          {notice && (
            <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-400/25 flex items-center gap-2.5 text-xs text-emerald-200">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{notice}</span>
            </div>
          )}

          {error && (
            <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-400/25 flex items-center gap-2.5 text-xs text-red-200">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {mode === 'overview' && !isEnabled && (
            <div className="space-y-4">
              <p className="text-sm text-slate-300 leading-relaxed">
                Require a 4- or 6-digit PIN whenever you open SecureStream, switch back from another app, or after inactivity.
              </p>
              <button
                type="button"
                onClick={() => resetForm('setup')}
                className="w-full h-11 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-white text-sm font-semibold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" />
                Set Up PIN Lock
              </button>
            </div>
          )}

          {mode === 'overview' && isEnabled && config && (
            <div className="space-y-5">
              {/* Auto-lock timer */}
              <div className="space-y-2">
                <label className="block text-xs font-semibold text-slate-300">
                  Auto-lock after inactivity
                </label>
                <div className="grid grid-cols-5 gap-1.5">
                  {AUTO_LOCK_OPTIONS.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => handleAutoLockChange(opt.value)}
                      className={`h-9 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                        config.autoLockMinutes === opt.value
                          ? 'bg-[#1d7bf5] text-white'
                          : 'bg-[#111a2b] text-slate-300 hover:bg-[#19243b] hover:text-white'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Lock on background toggle */}
              <div className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-[#111a2b] border border-white/[0.06]">
                <div>
                  <p className="text-sm font-medium text-white">Lock when switching apps</p>
                  <p className="text-xs text-slate-400">Ask for PIN when returning to this app</p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={config.lockOnBackground}
                  onClick={handleBackgroundToggle}
                  className={`relative w-11 h-6 rounded-full transition-colors cursor-pointer shrink-0 ${
                    config.lockOnBackground ? 'bg-[#1d7bf5]' : 'bg-white/15'
                  }`}
                >
                  <span
                    className={`block w-4 h-4 rounded-full bg-white transition-transform duration-150 ${
                      config.lockOnBackground ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              {/* Actions */}
              <div className="space-y-2.5 pt-1">
                <button
                  type="button"
                  onClick={() => {
                    handleClose();
                    onLockNow();
                  }}
                  className="w-full h-11 rounded-lg bg-white hover:bg-slate-200 text-[#070b14] text-sm font-bold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  <Lock className="w-4 h-4" />
                  Lock Now
                </button>

                <div className="grid grid-cols-2 gap-2.5">
                  <button
                    type="button"
                    onClick={() => resetForm('change-verify')}
                    className="h-10 rounded-lg bg-white/[0.07] hover:bg-white/[0.12] text-slate-200 text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    Change PIN
                  </button>
                  <button
                    type="button"
                    onClick={() => resetForm('disable-verify')}
                    className="h-10 rounded-lg bg-white/[0.07] hover:bg-red-500/20 text-slate-200 hover:text-red-200 text-xs font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    Turn Off
                  </button>
                </div>
              </div>
            </div>
          )}

          {mode === 'setup' && (
            <form onSubmit={handleEnableOrSavePin} className="space-y-4">
              <div className="flex items-center gap-2">
                {([4, 6] as PinLength[]).map((len) => (
                  <button
                    key={len}
                    type="button"
                    onClick={() => {
                      setPinLength(len);
                      setNewPin('');
                      setConfirmPin('');
                      setError(null);
                    }}
                    className={`flex-1 h-9 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                      pinLength === len
                        ? 'bg-[#1d7bf5] text-white'
                        : 'bg-[#111a2b] text-slate-300 hover:bg-[#19243b]'
                    }`}
                  >
                    {len}-Digit PIN
                  </button>
                ))}
              </div>

              <div className="space-y-3">
                <div className="space-y-1.5">
                  <label htmlFor="new-pin-input" className="block text-xs font-medium text-slate-300">
                    New {pinLength}-digit PIN
                  </label>
                  <input
                    id="new-pin-input"
                    type="password"
                    inputMode="numeric"
                    autoComplete="new-password"
                    maxLength={pinLength}
                    value={newPin}
                    onChange={(e) => setNewPin(digitsOnly(e.target.value, pinLength))}
                    placeholder={'•'.repeat(pinLength)}
                    className="w-full h-11 px-4 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-base tracking-[0.5em] text-center text-white placeholder:text-slate-600 focus:outline-none tabular-nums"
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="confirm-pin-input" className="block text-xs font-medium text-slate-300">
                    Confirm PIN
                  </label>
                  <input
                    id="confirm-pin-input"
                    type="password"
                    inputMode="numeric"
                    autoComplete="new-password"
                    maxLength={pinLength}
                    value={confirmPin}
                    onChange={(e) => setConfirmPin(digitsOnly(e.target.value, pinLength))}
                    placeholder={'•'.repeat(pinLength)}
                    className="w-full h-11 px-4 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-base tracking-[0.5em] text-center text-white placeholder:text-slate-600 focus:outline-none tabular-nums"
                  />
                </div>
              </div>

              <div className="flex gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={() => resetForm('overview')}
                  className="flex-1 h-11 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-sm font-semibold text-white transition-colors cursor-pointer"
                >
                  Back
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex-1 h-11 rounded-lg bg-[#1d7bf5] hover:bg-[#3b8ef7] text-sm font-semibold text-white transition-colors cursor-pointer disabled:opacity-50"
                >
                  {busy ? 'Saving...' : isEnabled ? 'Update PIN' : 'Enable Lock'}
                </button>
              </div>
            </form>
          )}

          {(mode === 'change-verify' || mode === 'disable-verify') && config && (
            <form
              onSubmit={(e) => void handleVerifyCurrent(e, mode === 'change-verify' ? 'change' : 'disable')}
              className="space-y-4"
            >
              <p className="text-sm text-slate-300">
                Enter your current {config.pinLength}-digit PIN to{' '}
                {mode === 'change-verify' ? 'set a new PIN' : 'turn off App Lock'}.
              </p>

              <input
                type="password"
                inputMode="numeric"
                autoComplete="current-password"
                maxLength={config.pinLength}
                value={currentPin}
                onChange={(e) => setCurrentPin(digitsOnly(e.target.value, config.pinLength))}
                placeholder={'•'.repeat(config.pinLength)}
                aria-label="Current PIN"
                className="w-full h-11 px-4 rounded-lg bg-[#070b14] border border-white/15 focus:border-[#1d7bf5] text-base tracking-[0.5em] text-center text-white placeholder:text-slate-600 focus:outline-none tabular-nums"
              />

              <div className="flex gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={() => resetForm('overview')}
                  className="flex-1 h-11 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-sm font-semibold text-white transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className={`flex-1 h-11 rounded-lg text-sm font-semibold text-white transition-colors cursor-pointer disabled:opacity-50 ${
                    mode === 'disable-verify'
                      ? 'bg-red-600 hover:bg-red-500'
                      : 'bg-[#1d7bf5] hover:bg-[#3b8ef7]'
                  }`}
                >
                  {busy ? 'Checking...' : mode === 'disable-verify' ? 'Turn Off' : 'Continue'}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
