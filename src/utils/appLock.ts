export type PinLength = 4 | 6;

export interface AppLockConfig {
  enabled: boolean;
  pinLength: PinLength;
  saltHex: string;
  hashHex: string;
  iterations: number;
  autoLockMinutes: number;
  lockOnBackground: boolean;
  failedAttempts: number;
  lockoutUntil: number | null;
  updatedAt: string;
}

export const APP_LOCK_STORAGE_KEY = 'securestream_app_lock_v1';
export const PBKDF2_ITERATIONS = 120_000;
export const MAX_FREE_ATTEMPTS = 5;
export const AUTO_LOCK_OPTIONS = [
  { value: 0, label: 'Never' },
  { value: 1, label: '1 min' },
  { value: 5, label: '5 min' },
  { value: 15, label: '15 min' },
  { value: 30, label: '30 min' },
] as const;

const HEX_RE = /^[0-9a-f]+$/i;

function getSubtleCrypto(): SubtleCrypto {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error('Secure Web Crypto API is not available in this environment.');
  }
  return c.subtle;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array {
  if (!hex || hex.length % 2 !== 0 || !HEX_RE.test(hex)) {
    throw new Error('Invalid hex string.');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function generateSaltHex(byteLength = 16): string {
  const buf = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function isValidPinFormat(pin: string, expectedLength?: PinLength): boolean {
  if (typeof pin !== 'string') return false;
  if (expectedLength) {
    return new RegExp(`^\\d{${expectedLength}}$`).test(pin);
  }
  return /^\d{4}$|^\d{6}$/.test(pin);
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const la = a.toLowerCase();
  const lb = b.toLowerCase();
  if (la.length === 0 || la.length !== lb.length) return false;
  let diff = 0;
  for (let i = 0; i < la.length; i++) {
    diff |= la.charCodeAt(i) ^ lb.charCodeAt(i);
  }
  return diff === 0;
}

export async function derivePinHashHex(
  pin: string,
  saltHex: string,
  iterations = PBKDF2_ITERATIONS
): Promise<string> {
  const subtle = getSubtleCrypto();
  const encoder = new TextEncoder();
  const keyMaterial = await subtle.importKey(
    'raw',
    encoder.encode(pin),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const saltBytes = hexToBytes(saltHex);
  const saltBuffer = new ArrayBuffer(saltBytes.byteLength);
  new Uint8Array(saltBuffer).set(saltBytes);
  const derived = await subtle.deriveBits(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: saltBuffer,
      iterations,
    },
    keyMaterial,
    256
  );
  return bytesToHex(new Uint8Array(derived));
}

export async function createAppLockConfig(
  pin: string,
  options?: { autoLockMinutes?: number; lockOnBackground?: boolean }
): Promise<AppLockConfig> {
  if (!isValidPinFormat(pin)) {
    throw new Error('PIN must be exactly 4 or 6 digits.');
  }
  const saltHex = generateSaltHex(16);
  const hashHex = await derivePinHashHex(pin, saltHex, PBKDF2_ITERATIONS);
  const pinLength: PinLength = pin.length === 6 ? 6 : 4;
  const autoLockMinutes = clampAutoLockMinutes(options?.autoLockMinutes ?? 5);

  return {
    enabled: true,
    pinLength,
    saltHex,
    hashHex,
    iterations: PBKDF2_ITERATIONS,
    autoLockMinutes,
    lockOnBackground: options?.lockOnBackground ?? true,
    failedAttempts: 0,
    lockoutUntil: null,
    updatedAt: new Date().toISOString(),
  };
}

export function clampAutoLockMinutes(value: number): number {
  const allowed = new Set<number>(AUTO_LOCK_OPTIONS.map((o) => o.value));
  if (allowed.has(value)) return value;
  return 5;
}

export async function verifyPinAgainstConfig(
  pin: string,
  config: AppLockConfig
): Promise<boolean> {
  if (!config || !config.enabled) return false;
  if (!isValidPinFormat(pin, config.pinLength)) return false;
  if (!config.saltHex || !config.hashHex || !HEX_RE.test(config.saltHex) || !HEX_RE.test(config.hashHex)) {
    return false;
  }
  const safeIterations = Math.max(10_000, Math.min(config.iterations || PBKDF2_ITERATIONS, 500_000));
  const candidateHash = await derivePinHashHex(pin, config.saltHex, safeIterations);
  return timingSafeEqualHex(candidateHash, config.hashHex);
}

export function getRemainingLockoutSeconds(config: AppLockConfig, nowMs = Date.now()): number {
  if (!config.lockoutUntil || config.lockoutUntil <= nowMs) return 0;
  return Math.ceil((config.lockoutUntil - nowMs) / 1000);
}

export function recordFailedAttempt(config: AppLockConfig, nowMs = Date.now()): AppLockConfig {
  const failedAttempts = (config.failedAttempts || 0) + 1;
  let lockoutUntil: number | null = config.lockoutUntil;

  if (failedAttempts >= MAX_FREE_ATTEMPTS) {
    const tier = failedAttempts - MAX_FREE_ATTEMPTS; // 0 => 30s, 1 => 60s, 2 => 120s, 3+ => 300s
    const cooldownMs = Math.min(300_000, 30_000 * Math.pow(2, tier));
    lockoutUntil = nowMs + cooldownMs;
  }

  return {
    ...config,
    failedAttempts,
    lockoutUntil,
  };
}

export function clearFailedAttempts(config: AppLockConfig): AppLockConfig {
  if (config.failedAttempts === 0 && !config.lockoutUntil) return config;
  return {
    ...config,
    failedAttempts: 0,
    lockoutUntil: null,
  };
}

export function sanitizeStoredAppLockConfig(raw: unknown): AppLockConfig | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  if (obj.enabled !== true) return null;
  if (obj.pinLength !== 4 && obj.pinLength !== 6) return null;
  if (typeof obj.saltHex !== 'string' || !HEX_RE.test(obj.saltHex) || obj.saltHex.length < 16) return null;
  if (typeof obj.hashHex !== 'string' || !HEX_RE.test(obj.hashHex) || obj.hashHex.length !== 64) return null;

  const iterations =
    typeof obj.iterations === 'number' && Number.isFinite(obj.iterations)
      ? Math.max(10_000, Math.min(Math.round(obj.iterations), 500_000))
      : PBKDF2_ITERATIONS;
  const autoLockMinutes =
    typeof obj.autoLockMinutes === 'number' ? clampAutoLockMinutes(obj.autoLockMinutes) : 5;
  const lockOnBackground = typeof obj.lockOnBackground === 'boolean' ? obj.lockOnBackground : true;
  const failedAttempts =
    typeof obj.failedAttempts === 'number' && Number.isFinite(obj.failedAttempts) && obj.failedAttempts >= 0
      ? Math.floor(obj.failedAttempts)
      : 0;
  const lockoutUntil =
    typeof obj.lockoutUntil === 'number' && Number.isFinite(obj.lockoutUntil) && obj.lockoutUntil > 0
      ? obj.lockoutUntil
      : null;

  return {
    enabled: true,
    pinLength: obj.pinLength,
    saltHex: obj.saltHex.toLowerCase(),
    hashHex: obj.hashHex.toLowerCase(),
    iterations,
    autoLockMinutes,
    lockOnBackground,
    failedAttempts,
    lockoutUntil,
    updatedAt: typeof obj.updatedAt === 'string' ? obj.updatedAt : new Date().toISOString(),
  };
}
