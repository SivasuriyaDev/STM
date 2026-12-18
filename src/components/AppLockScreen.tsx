import React, { useCallback, useEffect, useState } from 'react';
import { Delete, Lock, AlertTriangle } from 'lucide-react';
import {
  AppLockConfig,
  MAX_FREE_ATTEMPTS,
  getRemainingLockoutSeconds,
  recordFailedAttempt,
  clearFailedAttempts,
  verifyPinAgainstConfig,
} from '../utils/appLock.ts';

interface AppLockScreenProps {
  config: AppLockConfig;
  onUnlock: (updatedConfig: AppLockConfig) => void;
  onUpdateConfig: (updatedConfig: AppLockConfig) => void;
  onForgotPinReset: () => void;
}

const KEYPAD_ROWS = [
  ['1', '2', '3'],
  ['4', '5', '6'],
  ['7', '8', '9'],
];

export const AppLockScreen: React.FC<AppLockScreenProps> = ({
  config,
  onUnlock,
  onUpdateConfig,
  onForgotPinReset,
}) => {
  const [entry, setEntry] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [shake, setShake] = useState(false);
  const [lockoutSeconds, setLockoutSeconds] = useState(() => getRemainingLockoutSeconds(config));
  const [confirmReset, setConfirmReset] = useState(false);

  const isLockedOut = lockoutSeconds > 0;
  const maxLen = config.pinLength;

  // Countdown tick during brute-force cooldown
  useEffect(() => {
    const syncCountdown = () => setLockoutSeconds(getRemainingLockoutSeconds(config));
    syncCountdown();
    if (!config.lockoutUntil || config.lockoutUntil <= Date.now()) return;
    const timer = setInterval(syncCountdown, 500);
    return () => clearInterval(timer);
  }, [config]);

  const triggerShake = useCallback((message: string) => {
    setErrorMsg(message);
    setShake(true);
    setTimeout(() => setShake(false), 360);
  }, []);

  const submitPin = useCallback(
    async (candidate: string) => {
      if (verifying || getRemainingLockoutSeconds(config) > 0) return;
      setVerifying(true);
      try {
        const ok = await verifyPinAgainstConfig(candidate, config);
        if (ok) {
          const clean = clearFailedAttempts(config);
          onUnlock(clean);
          setEntry('');
          setErrorMsg(null);
        } else {
          const next = recordFailedAttempt(config);
          onUpdateConfig(next);
          setEntry('');
          const waitSecs = getRemainingLockoutSeconds(next);
          if (waitSecs > 0) {
            setLockoutSeconds(waitSecs);
            triggerShake(`Too many attempts. Try again in ${waitSecs}s.`);
          } else {
            const left = Math.max(1, MAX_FREE_ATTEMPTS - next.failedAttempts);
            triggerShake(`Wrong PIN · ${left} attempt${left === 1 ? '' : 's'} left`);
          }
        }
      } catch {
        setEntry('');
        triggerShake('Could not verify PIN. Please try again.');
      } finally {
        setVerifying(false);
      }
    },
    [config, verifying, onUnlock, onUpdateConfig, triggerShake]
  );

  const appendDigit = useCallback(
    (digit: string) => {
      if (verifying || isLockedOut || confirmReset) return;
      if (!/^\d$/.test(digit)) return;
      setErrorMsg(null);
      setEntry((prev) => {
        if (prev.length >= maxLen) return prev;
        const next = prev + digit;
        if (next.length === maxLen) {
          // Defer slightly so the final dot visibly fills before verifying
          setTimeout(() => {
            void submitPin(next);
          }, 90);
        }
        return next;
      });
    },
    [verifying, isLockedOut, confirmReset, maxLen, submitPin]
  );

  const handleBackspace = useCallback(() => {
    if (verifying || isLockedOut || confirmReset) return;
    setErrorMsg(null);
    setEntry((prev) => prev.slice(0, -1));
  }, [verifying, isLockedOut, confirmReset]);

  const handleClear = useCallback(() => {
    if (verifying || isLockedOut || confirmReset) return;
    setErrorMsg(null);
    setEntry('');
  }, [verifying, isLockedOut, confirmReset]);

  // Physical keyboard support for desktop users
  useEffect(() => {
    if (confirmReset) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (/^\d$/.test(e.key)) {
        e.preventDefault();
        appendDigit(e.key);
      } else if (e.key === 'Backspace') {
        e.preventDefault();
        handleBackspace();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        handleClear();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [confirmReset, appendDigit, handleBackspace, handleClear]);

  return (
    <div
      className="fixed inset-0 z-[100] bg-[#070b14] text-slate-100 flex flex-col items-center justify-center px-6 py-8 overflow-y-auto select-none"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-lock-title"
    >
      {/* Subtle cinema ambient top glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-0 left-1/2 -translate-x-1/2 w-[560px] h-[360px] rounded-full bg-[#1d7bf5]/12 blur-3xl"
      />

      <div className="relative z-10 w-full max-w-xs flex flex-col items-center gap-6 sm:gap-7">
        {/* Brand & Lock Icon */}
        <div className="flex flex-col items-center text-center gap-3">
          <div className="w-12 h-12 rounded-2xl bg-[#111b2e] border border-white/10 flex items-center justify-center text-[#3b9eff] shadow-lg">
            <Lock className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <p className="font-display text-sm font-bold tracking-tight text-slate-300">
              Secure<span className="text-[#3b9eff]">Stream</span>
            </p>
            <h1 id="app-lock-title" className="font-display text-2xl sm:text-3xl font-bold text-white tracking-tight">
              {confirmReset ? 'Reset App Data?' : 'Enter PIN'}
            </h1>
            <p className="text-xs sm:text-sm text-slate-400">
              {confirmReset
                ? 'This removes your saved websites, videos, My List, and PIN lock.'
                : `Enter your ${maxLen}-digit PIN to unlock`}
            </p>
          </div>
        </div>

        {confirmReset ? (
          <div className="w-full space-y-4 pt-2">
            <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-400/25 flex items-start gap-3 text-left">
              <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
              <p className="text-xs text-amber-100 leading-relaxed">
                Forgotten PINs cannot be recovered because your PIN is never stored directly on this device. Resetting lets you start fresh.
              </p>
            </div>
            <div className="flex gap-2.5">
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="flex-1 h-11 rounded-lg bg-white/[0.08] hover:bg-white/[0.14] text-sm font-semibold text-white transition-colors cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={onForgotPinReset}
                className="flex-1 h-11 rounded-lg bg-red-600 hover:bg-red-500 text-sm font-semibold text-white transition-colors cursor-pointer"
              >
                Reset &amp; Unlock
              </button>
            </div>
          </div>
        ) : (
          <>
            {/* PIN Dots Indicator */}
            <div
              className={`flex items-center justify-center gap-4 py-1 ${shake ? 'animate-pin-shake' : ''}`}
              aria-live="polite"
              aria-label={`${entry.length} of ${maxLen} digits entered`}
            >
              {Array.from({ length: maxLen }, (_, idx) => {
                const filled = idx < entry.length;
                return (
                  <span
                    key={idx}
                    className={`w-3.5 h-3.5 rounded-full transition-all duration-150 ${
                      shake
                        ? 'bg-red-400 border-2 border-red-400 scale-110'
                        : filled
                        ? 'bg-white border-2 border-white scale-110'
                        : 'bg-transparent border-2 border-white/30'
                    }`}
                  />
                );
              })}
            </div>

            {/* Error or Lockout Status */}
            <div className="h-5 flex items-center justify-center text-center">
              {isLockedOut ? (
                <p className="text-xs font-medium text-amber-300 tabular-nums">
                  Locked · Try again in {lockoutSeconds}s
                </p>
              ) : errorMsg ? (
                <p className="text-xs font-medium text-red-300">{errorMsg}</p>
              ) : verifying ? (
                <p className="text-xs text-slate-400">Checking PIN...</p>
              ) : null}
            </div>

            {/* Tactile 3x4 Numeric Keypad */}
            <div className="grid grid-cols-3 gap-3.5 sm:gap-4 place-items-center" aria-label="PIN Keypad">
              {KEYPAD_ROWS.flat().map((digit) => (
                <button
                  key={digit}
                  type="button"
                  disabled={isLockedOut || verifying}
                  onClick={() => appendDigit(digit)}
                  className="w-[68px] h-[68px] sm:w-[74px] sm:h-[74px] rounded-full bg-[#11192a] hover:bg-[#1a253d] active:bg-[#1d7bf5] active:scale-95 ring-1 ring-white/[0.08] text-white font-display text-2xl font-semibold flex items-center justify-center transition-all cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-2"
                >
                  {digit}
                </button>
              ))}

              <button
                type="button"
                disabled={isLockedOut || verifying || entry.length === 0}
                onClick={handleClear}
                className="w-[68px] h-[68px] sm:w-[74px] sm:h-[74px] rounded-full text-slate-400 hover:text-white hover:bg-white/[0.05] text-xs font-medium flex items-center justify-center transition-colors cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed"
              >
                Clear
              </button>

              <button
                type="button"
                disabled={isLockedOut || verifying}
                onClick={() => appendDigit('0')}
                className="w-[68px] h-[68px] sm:w-[74px] sm:h-[74px] rounded-full bg-[#11192a] hover:bg-[#1a253d] active:bg-[#1d7bf5] active:scale-95 ring-1 ring-white/[0.08] text-white font-display text-2xl font-semibold flex items-center justify-center transition-all cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-[#1d7bf5] focus-visible:outline-offset-2"
              >
                0
              </button>

              <button
                type="button"
                disabled={isLockedOut || verifying || entry.length === 0}
                onClick={handleBackspace}
                aria-label="Delete last digit"
                className="w-[68px] h-[68px] sm:w-[74px] sm:h-[74px] rounded-full text-slate-300 hover:text-white hover:bg-white/[0.05] flex items-center justify-center transition-colors cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed"
              >
                <Delete className="w-5 h-5" />
              </button>
            </div>

            {/* Honest Reset Recovery Option */}
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="pt-2 text-xs text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
            >
              Forgot PIN? Reset app data
            </button>
          </>
        )}
      </div>
    </div>
  );
};
