import crypto from 'crypto';
import { MediaCategory, ScraperConfig } from '../types/index.ts';
import { securityLogger } from './securityLogger.ts';

export interface ConfigValidationResult {
  isValid: boolean;
  sanitizedConfig?: ScraperConfig;
  error?: string;
  violations?: string[];
  checksum?: string;
}

const MAX_CONFIG_SIZE = 64 * 1024; // 64 KB limit

const ALLOWED_CATEGORIES = new Set<MediaCategory>([
  'Movies & Features',
  'TV & Web Series',
  'Anime & Animation',
  'Music & Audio',
  'Action & Sci-Fi',
  'Trailers & Teasers',
  'Documentaries & Tech',
  'Live & Sports',
  'Shorts & Clips',
]);

// Forbidden keywords/code injection patterns in configs
const DANGEROUS_PATTERNS = [
  /__proto__/i,
  /constructor/i,
  /prototype/i,
  /\bfunction\s*\(/i,
  /=>/i,
  /\beval\s*\(/i,
  /\bexec\s*\(/i,
  /\bchild_process\b/i,
  /\bfs\b/i,
  /\bprocess\b/i,
  /\brequire\s*\(/i,
  /\bimport\s*\(/i,
  /<script[\s\S]*?>/i,
  /javascript:/i,
  /vbscript:/i,
  /data:text\/html/i,
  /\bonerror\s*=/i,
  /\bonload\s*=/i,
  /\bonclick\s*=/i,
];

/**
 * Validates a GitHub repository or raw content URL.
 */
export function validateGitHubUrl(rawUrl: string): { isValid: boolean; normalizedRawUrl?: string; error?: string } {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { isValid: false, error: 'GitHub URL is required' };
  }

  const trimmed = rawUrl.trim();
  if (trimmed.length > 1024 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { isValid: false, error: 'Invalid or overly long GitHub URL' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { isValid: false, error: 'Invalid URL syntax' };
  }

  if (parsed.protocol !== 'https:') {
    return { isValid: false, error: 'GitHub URLs must use HTTPS protocol' };
  }

  if (parsed.username || parsed.password) {
    return { isValid: false, error: 'Embedded credentials in GitHub URLs are prohibited' };
  }

  // Decode pathname before checking path traversal (%2e%2e / .. / backslashes)
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return { isValid: false, error: 'Malformed percent-encoding in GitHub URL path' };
  }

  if (
    parsed.pathname.includes('..') ||
    decodedPath.includes('..') ||
    decodedPath.includes('\\') ||
    decodedPath.includes('\0')
  ) {
    return { isValid: false, error: 'Path traversal (..) is strictly prohibited' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const validSegment = /^[a-zA-Z0-9._-]+$/;

  // Pattern 1: raw.githubusercontent.com/:owner/:repo/:branch/:path
  if (hostname === 'raw.githubusercontent.com') {
    const parts = decodedPath.split('/').filter(Boolean);
    if (parts.length < 4 || !validSegment.test(parts[0]) || !validSegment.test(parts[1])) {
      return {
        isValid: false,
        error: 'Incomplete raw.githubusercontent.com path. Expected /:owner/:repo/:branch/:filePath',
      };
    }
    return { isValid: true, normalizedRawUrl: parsed.toString() };
  }

  // Pattern 2: github.com/:owner/:repo/raw/:branch/:path or blob
  if (hostname === 'github.com') {
    const parts = decodedPath.split('/').filter(Boolean);
    if (
      parts.length >= 5 &&
      (parts[2] === 'raw' || parts[2] === 'blob') &&
      validSegment.test(parts[0]) &&
      validSegment.test(parts[1]) &&
      parts[3].length > 0
    ) {
      const owner = parts[0];
      const repo = parts[1];
      const branch = encodeURIComponent(parts[3]);
      const filePath = parts.slice(4).map((s) => encodeURIComponent(s)).join('/');
      return {
        isValid: true,
        normalizedRawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`,
      };
    }
    return {
      isValid: false,
      error: 'GitHub URL must point to a specific file (e.g., https://github.com/:owner/:repo/raw/:branch/config.json)',
    };
  }

  return {
    isValid: false,
    error: `Forbidden host '${hostname}'. Only github.com and raw.githubusercontent.com are allowed.`,
  };
}

/**
 * Validates JSON configuration against strict schema, UTF-8 byte size limits, and security constraints.
 */
export function validateScraperConfig(jsonString: string): ConfigValidationResult {
  if (typeof jsonString !== 'string') {
    return { isValid: false, error: 'Configuration must be a JSON string' };
  }

  const byteLength = Buffer.byteLength(jsonString, 'utf8');
  if (byteLength > MAX_CONFIG_SIZE) {
    securityLogger.logEvent({
      type: 'MALICIOUS_CONFIG_REJECTED',
      severity: 'HIGH',
      targetUrl: 'scraper-config.json',
      details: `Config size ${byteLength} bytes exceeded max allowed ${MAX_CONFIG_SIZE} bytes`,
      actionTaken: 'BLOCKED',
    });
    return { isValid: false, error: `Config exceeds maximum allowed size of 64KB (got ${byteLength} bytes)` };
  }

  for (const pattern of DANGEROUS_PATTERNS) {
    if (pattern.test(jsonString)) {
      securityLogger.logEvent({
        type: 'MALICIOUS_CONFIG_REJECTED',
        severity: 'CRITICAL',
        targetUrl: 'scraper-config.json',
        details: `Config contains dangerous pattern: ${pattern.toString()}`,
        actionTaken: 'BLOCKED',
      });
      return {
        isValid: false,
        error: `Security violation: Configuration contains potentially malicious or executable syntax matching ${pattern.toString()}`,
        violations: [`Pattern violation: ${pattern.toString()}`],
      };
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonString);
  } catch (err: unknown) {
    return {
      isValid: false,
      error: `Malformed JSON configuration: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { isValid: false, error: 'Configuration root must be a JSON object' };
  }

  const obj = parsed as Record<string, unknown>;
  const allowedRootKeys = new Set([
    'name',
    'version',
    'description',
    'allowedDomains',
    'selectors',
    'extractors',
    'categoryRules',
    'rateLimit',
    'timeoutMs',
  ]);

  const unexpectedKeys = Object.keys(obj).filter((k) => !allowedRootKeys.has(k));
  if (unexpectedKeys.length > 0) {
    return {
      isValid: false,
      error: `Configuration contains unexpected properties: ${unexpectedKeys.join(', ')}`,
      violations: unexpectedKeys.map((k) => `Unknown property: ${k}`),
    };
  }

  if (typeof obj.name !== 'string' || obj.name.trim().length === 0 || obj.name.length > 80) {
    return { isValid: false, error: "Config 'name' must be a string between 1 and 80 characters" };
  }

  if (obj.version !== undefined && (typeof obj.version !== 'string' || obj.version.length > 32)) {
    return { isValid: false, error: "Config 'version' must be a string <= 32 characters" };
  }

  if (obj.description !== undefined && (typeof obj.description !== 'string' || obj.description.length > 500)) {
    return { isValid: false, error: "Config 'description' must be a string <= 500 characters" };
  }

  if (!obj.selectors || typeof obj.selectors !== 'object' || Array.isArray(obj.selectors)) {
    return { isValid: false, error: "Config 'selectors' must be an object" };
  }

  const selectors = obj.selectors as Record<string, unknown>;
  const allowedSelectorKeys = new Set([
    'videoSelector',
    'audioSelector',
    'titleSelector',
    'descriptionSelector',
    'thumbnailSelector',
    'durationSelector',
  ]);

  for (const [k, v] of Object.entries(selectors)) {
    if (!allowedSelectorKeys.has(k)) {
      return { isValid: false, error: `Disallowed selector key: ${k}` };
    }
    if (v !== undefined && (typeof v !== 'string' || v.length > 256)) {
      return { isValid: false, error: `Selector '${k}' must be a string <= 256 characters` };
    }
    if (typeof v === 'string' && /<\/?script|javascript:|vbscript:|data:|[\x00-\x1f]/i.test(v)) {
      return { isValid: false, error: `Suspicious characters in selector '${k}'` };
    }
  }

  // Validate extractors if supplied
  const allowedExtractorKeys = new Set(['srcAttribute', 'posterAttribute']);
  let safeSrcAttr = 'src';
  let safePosterAttr = 'poster';
  if (obj.extractors !== undefined) {
    if (!obj.extractors || typeof obj.extractors !== 'object' || Array.isArray(obj.extractors)) {
      return { isValid: false, error: "Config 'extractors' must be an object" };
    }
    const ext = obj.extractors as Record<string, unknown>;
    for (const [k, v] of Object.entries(ext)) {
      if (!allowedExtractorKeys.has(k)) {
        return { isValid: false, error: `Disallowed extractor key: ${k}` };
      }
      if (v !== undefined && (typeof v !== 'string' || !/^[a-zA-Z][a-zA-Z0-9-]{0,31}$/.test(v))) {
        return { isValid: false, error: `Extractor attribute '${k}' must be a valid HTML attribute name` };
      }
    }
    if (typeof ext.srcAttribute === 'string') safeSrcAttr = ext.srcAttribute;
    if (typeof ext.posterAttribute === 'string') safePosterAttr = ext.posterAttribute;
  }

  // Validate allowedDomains if supplied
  let safeAllowedDomains: string[] | undefined;
  if (obj.allowedDomains !== undefined) {
    if (!Array.isArray(obj.allowedDomains) || obj.allowedDomains.length > 50) {
      return { isValid: false, error: "Config 'allowedDomains' must be an array of up to 50 hostnames" };
    }
    safeAllowedDomains = [];
    for (const d of obj.allowedDomains) {
      if (typeof d !== 'string' || !/^[a-zA-Z0-9.-]{1,253}$/.test(d)) {
        return { isValid: false, error: `Invalid domain entry in allowedDomains` };
      }
      safeAllowedDomains.push(d.toLowerCase());
    }
  }

  // Validate categoryRules if supplied
  let safeCategoryRules: ScraperConfig['categoryRules'];
  if (obj.categoryRules !== undefined) {
    if (!Array.isArray(obj.categoryRules) || obj.categoryRules.length > 50) {
      return { isValid: false, error: "Config 'categoryRules' must be an array of up to 50 rules" };
    }
    safeCategoryRules = [];
    for (const rule of obj.categoryRules) {
      if (
        !rule ||
        typeof rule !== 'object' ||
        typeof (rule as Record<string, unknown>).keyword !== 'string' ||
        !ALLOWED_CATEGORIES.has((rule as Record<string, unknown>).category as MediaCategory)
      ) {
        return { isValid: false, error: 'Each categoryRule must have a string keyword and valid category' };
      }
      const kw = String((rule as Record<string, unknown>).keyword).trim().slice(0, 64);
      if (kw) {
        safeCategoryRules.push({
          keyword: kw,
          category: (rule as Record<string, unknown>).category as MediaCategory,
        });
      }
    }
  }

  const checksum = crypto.createHash('sha256').update(jsonString, 'utf8').digest('hex');

  const sanitized: ScraperConfig = {
    name: String(obj.name).trim(),
    version: typeof obj.version === 'string' ? obj.version.trim() : '1.0.0',
    description: typeof obj.description === 'string' ? obj.description.trim() : '',
    allowedDomains: safeAllowedDomains,
    selectors: {
      videoSelector: typeof selectors.videoSelector === 'string' ? selectors.videoSelector : undefined,
      audioSelector: typeof selectors.audioSelector === 'string' ? selectors.audioSelector : undefined,
      titleSelector: typeof selectors.titleSelector === 'string' ? selectors.titleSelector : undefined,
      descriptionSelector: typeof selectors.descriptionSelector === 'string' ? selectors.descriptionSelector : undefined,
      thumbnailSelector: typeof selectors.thumbnailSelector === 'string' ? selectors.thumbnailSelector : undefined,
      durationSelector: typeof selectors.durationSelector === 'string' ? selectors.durationSelector : undefined,
    },
    extractors: {
      srcAttribute: safeSrcAttr,
      posterAttribute: safePosterAttr,
    },
    categoryRules: safeCategoryRules,
    rateLimit: typeof obj.rateLimit === 'number' && Number.isFinite(obj.rateLimit) && obj.rateLimit >= 1 && obj.rateLimit <= 60 ? obj.rateLimit : 30,
    timeoutMs: typeof obj.timeoutMs === 'number' && Number.isFinite(obj.timeoutMs) && obj.timeoutMs >= 1000 && obj.timeoutMs <= 10000 ? obj.timeoutMs : 6000,
    checksum,
  };

  return {
    isValid: true,
    sanitizedConfig: sanitized,
    checksum,
  };
}
