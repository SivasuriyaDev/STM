// server.ts
import express from "express";
import path from "path";
import { fileURLToPath } from "url";

// src/security/ssrfValidator.ts
import dns from "dns";
import net from "net";

// src/security/dohResolver.ts
var DOH_PROVIDERS = {
  system: {
    id: "system",
    label: "System DNS",
    endpoint: "",
    description: "Use device or server default DNS resolver"
  },
  cloudflare: {
    id: "cloudflare",
    label: "Cloudflare 1.1.1.1",
    endpoint: "https://cloudflare-dns.com/dns-query",
    description: "Encrypted DNS-over-HTTPS via 1.1.1.1"
  },
  google: {
    id: "google",
    label: "Google 8.8.8.8",
    endpoint: "https://dns.google/resolve",
    description: "Encrypted DNS-over-HTTPS via dns.google"
  },
  quad9: {
    id: "quad9",
    label: "Quad9 9.9.9.9",
    endpoint: "https://dns.quad9.net:5053/dns-query",
    description: "Security-filtered DNS-over-HTTPS via Quad9"
  }
};
function normalizeDohProvider(raw) {
  if (raw === "cloudflare" || raw === "google" || raw === "quad9" || raw === "system") {
    return raw;
  }
  return "system";
}
function validateProxyUrlInput(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true, normalized: "" };
  if (trimmed.length > 512) {
    return { valid: false, normalized: "", error: "Proxy URL is too long (max 512 characters)." };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return { valid: false, normalized: "", error: "Proxy URL must start with http:// or https://" };
    }
    if (!parsed.hostname) {
      return { valid: false, normalized: "", error: "Proxy URL must include a valid host." };
    }
    return { valid: true, normalized: parsed.origin };
  } catch {
    return { valid: false, normalized: "", error: "Enter a valid HTTP/HTTPS proxy URL (e.g. http://proxy.example.com:8080)." };
  }
}
function parseDohJsonAnswers(payload) {
  if (!payload || typeof payload !== "object") return [];
  const obj = payload;
  if (typeof obj.Status === "number" && obj.Status !== 0) return [];
  if (!Array.isArray(obj.Answer)) return [];
  const ips = [];
  for (const ans of obj.Answer) {
    if (!ans || typeof ans !== "object") continue;
    const rec = ans;
    if ((rec.type === 1 || rec.type === 28) && typeof rec.data === "string") {
      const ip = rec.data.trim();
      if (ip && !ips.includes(ip)) {
        ips.push(ip);
      }
    }
  }
  return ips;
}
var defaultFetchTransport = async (url, headers, timeoutMs) => {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "GET",
      headers,
      signal: controller.signal
    });
    const body = await res.text();
    return { status: res.status, body };
  } finally {
    clearTimeout(timer);
  }
};
async function resolveViaDoH(hostname, provider, httpGet = defaultFetchTransport, timeoutMs = 3500) {
  const meta = DOH_PROVIDERS[provider] || DOH_PROVIDERS.cloudflare;
  if (!meta.endpoint) {
    return { ips: [], latencyMs: 0, provider: "system", endpoint: "" };
  }
  const start = Date.now();
  const queryUrl = `${meta.endpoint}?name=${encodeURIComponent(hostname)}&type=A`;
  const res = await httpGet(
    queryUrl,
    { Accept: "application/dns-json" },
    timeoutMs
  );
  if (res.status < 200 || res.status >= 400) {
    throw new Error(`DNS-over-HTTPS provider returned HTTP ${res.status}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(res.body);
  } catch {
    throw new Error("DNS-over-HTTPS provider returned invalid JSON");
  }
  const ips = parseDohJsonAnswers(parsed);
  return {
    ips,
    latencyMs: Math.max(1, Date.now() - start),
    provider,
    endpoint: meta.endpoint
  };
}

// src/security/ssrfValidator.ts
function normalizeHostname(host) {
  return host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}
function parseFlexiblePart(part) {
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const val = parseInt(part, 16);
    return Number.isFinite(val) ? val : null;
  }
  if (/^0[0-7]+$/.test(part)) {
    const val = parseInt(part, 8);
    return Number.isFinite(val) ? val : null;
  }
  if (/^\d+$/.test(part)) {
    const val = parseInt(part, 10);
    return Number.isFinite(val) ? val : null;
  }
  return null;
}
function normalizeIpAddress(host) {
  const cleanHost = normalizeHostname(host);
  if (net.isIPv4(cleanHost) || net.isIPv6(cleanHost)) {
    return cleanHost;
  }
  const parts = cleanHost.split(".");
  if (parts.length < 1 || parts.length > 4) {
    return null;
  }
  const values = [];
  for (const part of parts) {
    if (!part) return null;
    const val = parseFlexiblePart(part);
    if (val === null || val < 0) return null;
    values.push(val);
  }
  let num = 0;
  if (values.length === 1) {
    if (values[0] > 4294967295) return null;
    num = values[0];
  } else if (values.length === 2) {
    if (values[0] > 255 || values[1] > 16777215) return null;
    num = values[0] << 24 | values[1];
  } else if (values.length === 3) {
    if (values[0] > 255 || values[1] > 255 || values[2] > 65535) return null;
    num = values[0] << 24 | values[1] << 16 | values[2];
  } else {
    if (values.some((v) => v > 255)) return null;
    return values.join(".");
  }
  const u = num >>> 0;
  return `${u >>> 24 & 255}.${u >>> 16 & 255}.${u >>> 8 & 255}.${u & 255}`;
}
function expandIpv6(ip) {
  let addr = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (!net.isIPv6(addr)) {
    return null;
  }
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".") && net.isIPv4(tail)) {
    const [a, b, c, d] = tail.split(".").map(Number);
    const high = (a << 8 | b).toString(16);
    const low = (c << 8 | d).toString(16);
    addr = `${addr.slice(0, lastColon)}:${high}:${low}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (missing < 0) return null;
  const full = halves.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (full.length !== 8) return null;
  const hextets = full.map((h) => parseInt(h, 16));
  if (hextets.some((n) => !Number.isFinite(n) || n < 0 || n > 65535)) return null;
  return hextets;
}
function hextetsToIpv4(high, low) {
  return `${high >>> 8 & 255}.${high & 255}.${low >>> 8 & 255}.${low & 255}`;
}
function checkIpv4(targetIp) {
  const [a, b, c] = targetIp.split(".").map(Number);
  if (a === 127) {
    return { blocked: true, code: "LOOPBACK_BLOCKED", reason: `Loopback address ${targetIp} is blocked` };
  }
  if (a === 0) {
    return { blocked: true, code: "LOOPBACK_BLOCKED", reason: `Zero-address ${targetIp} is blocked` };
  }
  if (a === 169 && b === 254) {
    return { blocked: true, code: "METADATA_ENDPOINT_BLOCKED", reason: `Cloud metadata endpoint ${targetIp} is blocked` };
  }
  if (a === 10) {
    return { blocked: true, code: "PRIVATE_IP_BLOCKED", reason: `Private RFC 1918 address ${targetIp} is blocked` };
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return { blocked: true, code: "PRIVATE_IP_BLOCKED", reason: `Private RFC 1918 address ${targetIp} is blocked` };
  }
  if (a === 192 && b === 168) {
    return { blocked: true, code: "PRIVATE_IP_BLOCKED", reason: `Private RFC 1918 address ${targetIp} is blocked` };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return { blocked: true, code: "PRIVATE_IP_BLOCKED", reason: `Carrier-grade NAT address ${targetIp} is blocked` };
  }
  if (a === 192 && b === 0 && c === 0) {
    return { blocked: true, code: "RESERVED_IP_BLOCKED", reason: `Reserved IP ${targetIp} is blocked` };
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return { blocked: true, code: "RESERVED_IP_BLOCKED", reason: `Benchmarking IP ${targetIp} is blocked` };
  }
  if (a === 192 && b === 0 && c === 2 || a === 198 && b === 51 && c === 100 || a === 203 && b === 0 && c === 113) {
    return { blocked: true, code: "RESERVED_IP_BLOCKED", reason: `Reserved documentation IP ${targetIp} is blocked` };
  }
  if (a >= 224) {
    return { blocked: true, code: "RESERVED_IP_BLOCKED", reason: `Multicast or reserved IP ${targetIp} is blocked` };
  }
  return { blocked: false };
}
function isDisallowedIp(ip) {
  const cleanIp = normalizeHostname(ip);
  if (net.isIPv4(cleanIp)) {
    return checkIpv4(cleanIp);
  }
  if (net.isIPv6(cleanIp)) {
    const h = expandIpv6(cleanIp);
    if (!h) {
      return { blocked: true, code: "MALFORMED_URL", reason: `Unrecognized IPv6 address format: ${ip}` };
    }
    const isZeroPrefix = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
    if (isZeroPrefix && h[5] === 0 && h[6] === 0 && h[7] === 0) {
      return { blocked: true, code: "LOOPBACK_BLOCKED", reason: `IPv6 unspecified address ${cleanIp} is blocked` };
    }
    if (isZeroPrefix && h[5] === 0 && h[6] === 0 && h[7] === 1) {
      return { blocked: true, code: "LOOPBACK_BLOCKED", reason: `IPv6 loopback ${cleanIp} is blocked` };
    }
    if (isZeroPrefix && h[5] === 65535) {
      const embeddedIpv4 = hextetsToIpv4(h[6], h[7]);
      return checkIpv4(embeddedIpv4);
    }
    if (isZeroPrefix && h[5] === 0) {
      const embeddedIpv4 = hextetsToIpv4(h[6], h[7]);
      return checkIpv4(embeddedIpv4);
    }
    if (h[0] === 100 && h[1] === 65435) {
      const embeddedIpv4 = hextetsToIpv4(h[6], h[7]);
      return checkIpv4(embeddedIpv4);
    }
    if (h[0] === 8194) {
      const embeddedIpv4 = hextetsToIpv4(h[1], h[2]);
      return checkIpv4(embeddedIpv4);
    }
    if (h[0] === 8193 && (h[1] === 0 || h[1] === 3512)) {
      return { blocked: true, code: "RESERVED_IP_BLOCKED", reason: `Reserved IPv6 range ${cleanIp} is blocked` };
    }
    if ((h[0] & 65024) === 64512) {
      return { blocked: true, code: "PRIVATE_IP_BLOCKED", reason: `IPv6 Unique Local address ${cleanIp} is blocked` };
    }
    if ((h[0] & 65472) === 65152) {
      return { blocked: true, code: "PRIVATE_IP_BLOCKED", reason: `IPv6 Link-local address ${cleanIp} is blocked` };
    }
    if ((h[0] & 65280) === 65280) {
      return { blocked: true, code: "RESERVED_IP_BLOCKED", reason: `IPv6 Multicast address ${cleanIp} is blocked` };
    }
    return { blocked: false };
  }
  return { blocked: true, code: "MALFORMED_URL", reason: `Unrecognized IP address format: ${ip}` };
}
async function validateUrlForScraping(rawUrl, options) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { isSafe: false, error: "URL must be a non-empty string", errorCode: "MALFORMED_URL" };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 2048) {
    return { isSafe: false, error: "URL exceeds maximum length of 2048 characters", errorCode: "MALFORMED_URL" };
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return { isSafe: false, error: "URL contains forbidden control characters", errorCode: "MALFORMED_URL" };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { isSafe: false, error: "Invalid URL syntax", errorCode: "MALFORMED_URL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      isSafe: false,
      error: `Protocol '${parsed.protocol}' is forbidden. Only HTTP and HTTPS are permitted.`,
      errorCode: "INVALID_PROTOCOL"
    };
  }
  if (parsed.username || parsed.password) {
    return {
      isSafe: false,
      error: "Embedded user authentication credentials in URL are prohibited",
      errorCode: "MALFORMED_URL"
    };
  }
  const hostname = normalizeHostname(parsed.hostname);
  if (!hostname) {
    return { isSafe: false, error: "URL is missing a valid hostname", errorCode: "MALFORMED_URL" };
  }
  const forbiddenHostnames = [
    "localhost",
    "localhost.localdomain",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.internal",
    "metadata",
    "instance-data",
    "metadata.azure.com"
  ];
  if (forbiddenHostnames.includes(hostname) || hostname.endsWith(".localhost") || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
    return {
      isSafe: false,
      hostname,
      error: `Access to internal host '${hostname}' is prohibited.`,
      errorCode: hostname.includes("metadata") ? "METADATA_ENDPOINT_BLOCKED" : "LOOPBACK_BLOCKED"
    };
  }
  const normalizedLiteralIp = normalizeIpAddress(hostname);
  if (normalizedLiteralIp) {
    const check = isDisallowedIp(normalizedLiteralIp);
    if (check.blocked) {
      return {
        isSafe: false,
        hostname,
        resolvedIps: [normalizedLiteralIp],
        error: check.reason,
        errorCode: check.code
      };
    }
    return {
      isSafe: true,
      sanitizedUrl: parsed.toString(),
      hostname,
      resolvedIps: [normalizedLiteralIp]
    };
  }
  try {
    let resolvedIps = [];
    if (options?.dohProvider && options.dohProvider !== "system") {
      try {
        const doh = await resolveViaDoH(hostname, options.dohProvider);
        resolvedIps = doh.ips;
      } catch {
      }
    }
    if (resolvedIps.length === 0) {
      const addresses = await dns.promises.lookup(hostname, { all: true });
      resolvedIps = (addresses || []).map((a) => a.address);
    }
    if (resolvedIps.length === 0) {
      return {
        isSafe: false,
        hostname,
        error: `Could not resolve hostname '${hostname}'`,
        errorCode: "DNS_RESOLUTION_FAILED"
      };
    }
    for (const addr of resolvedIps) {
      const check = isDisallowedIp(addr);
      if (check.blocked) {
        return {
          isSafe: false,
          hostname,
          resolvedIps,
          error: `DNS resolution for '${hostname}' returned blocked IP ${addr}: ${check.reason}`,
          errorCode: check.code
        };
      }
    }
    return {
      isSafe: true,
      sanitizedUrl: parsed.toString(),
      hostname,
      resolvedIps
    };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    return {
      isSafe: false,
      hostname,
      error: `DNS lookup failed for '${hostname}': ${errorMsg}`,
      errorCode: "DNS_RESOLUTION_FAILED"
    };
  }
}

// src/security/sandboxedFetcher.ts
import http from "http";
import https from "https";
import tls from "tls";

// src/security/securityLogger.ts
var SENSITIVE_QUERY_KEYS = /^(token|access_token|api_?key|key|secret|password|pass|pwd|auth|authorization|sig|signature|session|cookie)$/i;
function sanitizeLogText(value, maxLen = 300) {
  if (typeof value !== "string") return "";
  let cleaned = value.replace(/[\r\n\x00-\x1f\x7f]/g, " ").trim();
  cleaned = cleaned.replace(/([?&])([a-zA-Z0-9_-]+)=([^&#\s]*)/g, (match, sep, key) => {
    return SENSITIVE_QUERY_KEYS.test(key) ? `${sep}${key}=[REDACTED]` : match;
  });
  return cleaned.slice(0, maxLen);
}
var SecurityAuditLogger = class {
  constructor() {
    this.events = [];
    this.maxEvents = 200;
    this.totalScrapesCount = 0;
    this.blockedAttacksCount = 0;
  }
  logEvent(event) {
    const newEvent = {
      id: "sec-" + Math.random().toString(36).substring(2, 9),
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      ...event,
      targetUrl: sanitizeLogText(event.targetUrl, 240),
      details: sanitizeLogText(event.details, 320),
      clientIp: event.clientIp ? sanitizeLogText(event.clientIp, 64) : void 0,
      resolvedIp: event.resolvedIp ? sanitizeLogText(event.resolvedIp, 64) : void 0
    };
    if (event.actionTaken === "BLOCKED") {
      this.blockedAttacksCount++;
      this.lastThreatTimestamp = newEvent.timestamp;
    }
    this.events.unshift(newEvent);
    if (this.events.length > this.maxEvents) {
      this.events.pop();
    }
    console.log(
      `[SECURITY AUDIT] [${newEvent.severity}] ${newEvent.type} -> ${newEvent.targetUrl} (${newEvent.actionTaken}) - ${newEvent.details}`
    );
    return newEvent;
  }
  incrementScrapes() {
    this.totalScrapesCount++;
  }
  getEvents(limit = 50, filterType) {
    if (!filterType || filterType === "ALL") {
      return this.events.slice(0, limit);
    }
    return this.events.filter((e) => e.type === filterType || e.severity === filterType).slice(0, limit);
  }
  getStats(activeJobs = 0) {
    return {
      totalScrapes: this.totalScrapesCount,
      blockedAttacks: this.blockedAttacksCount,
      activeJobs,
      lastThreatAt: this.lastThreatTimestamp,
      sandboxHealth: "Optimal",
      dnsRebindingProtected: true,
      privateIpFilterActive: true
    };
  }
  clear() {
    this.events = [];
    this.blockedAttacksCount = 0;
    this.totalScrapesCount = 0;
  }
};
var securityLogger = new SecurityAuditLogger();

// src/utils/safeUrl.ts
function isSafeHttpUrl(url) {
  if (!url || typeof url !== "string") return false;
  const trimmed = url.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}
function getSafeMediaUrl(url, fallback = "") {
  return isSafeHttpUrl(url) ? url.trim() : fallback;
}
var TRACKING_QUERY_KEYS = /* @__PURE__ */ new Set([
  "fbclid",
  "gclid",
  "gclsrc",
  "gbraid",
  "wbraid",
  "yclid",
  "msclkid",
  "dclid",
  "twclid",
  "ttclid",
  "li_fat_id",
  "igshid",
  "si",
  "ref",
  "ref_src",
  "_hsenc",
  "_hsmi",
  "_ga",
  "_gl"
]);
var TRACKING_QUERY_PREFIX_RE = /^(?:utm_|etm_|gad_|mc_|pk_|mtm_|hsa_)/i;
function isTrackingQueryParam(key) {
  const lower = (key || "").trim().toLowerCase();
  if (!lower) return false;
  return TRACKING_QUERY_KEYS.has(lower) || TRACKING_QUERY_PREFIX_RE.test(lower);
}
function stripTrackingQueryParams(parsed) {
  const toDelete = [];
  for (const key of parsed.searchParams.keys()) {
    if (isTrackingQueryParam(key)) {
      toDelete.push(key);
    }
  }
  if (toDelete.length === 0) return false;
  for (const key of toDelete) {
    parsed.searchParams.delete(key);
  }
  return true;
}

// src/utils/playbackRecovery.ts
var BLOCKED_PROXY_MIME_RE = /(?:text\/html|application\/xhtml|image\/svg\+xml|javascript|ecmascript|text\/css|application\/json|application\/pdf)/i;
var ALLOWED_PROXY_MIME_RE = /^(?:video\/|audio\/|application\/vnd\.apple\.mpegurl|application\/x-mpegurl|application\/dash\+xml|application\/mp4|application\/octet-stream|binary\/octet-stream)/i;
var EXTENDED_MEDIA_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|ts|m2ts|mts|m4s|flv|avi|wmv|mpeg|mpg|vob|3gp|rmvb|asf|divx|mp3|m4a|wav|aac|flac|opus)(?:[?#]|$)/i;
function sniffMediaStreamFormat(rawBytes) {
  if (!rawBytes || rawBytes.length === 0) {
    return { kind: "unknown", mimeType: "" };
  }
  const prefixLen = Math.min(rawBytes.length, 512);
  let asciiPrefix = "";
  for (let i = 0; i < prefixLen; i++) {
    asciiPrefix += String.fromCharCode(rawBytes[i]);
  }
  const trimmedText = asciiPrefix.replace(/^\uFEFF/, "").trimStart();
  const lowerPrefix = trimmedText.slice(0, 256).toLowerCase();
  if (trimmedText.startsWith("#EXTM3U")) {
    return { kind: "hls", mimeType: "application/vnd.apple.mpegurl" };
  }
  if (lowerPrefix.startsWith("<mpd") || lowerPrefix.startsWith("<?xml") && trimmedText.toLowerCase().includes("<mpd")) {
    return { kind: "dash", mimeType: "application/dash+xml" };
  }
  if (lowerPrefix.startsWith("<!doctype html") || lowerPrefix.startsWith("<html") || lowerPrefix.startsWith("<head") || lowerPrefix.startsWith("<body") || lowerPrefix.startsWith("<script") || lowerPrefix.startsWith("<svg")) {
    return { kind: "html", mimeType: "text/html" };
  }
  if (rawBytes.length >= 4 && rawBytes[0] === 70 && rawBytes[1] === 76 && rawBytes[2] === 86 && rawBytes[3] === 1) {
    return { kind: "flv", mimeType: "video/x-flv" };
  }
  if (rawBytes.length >= 8 && rawBytes[4] === 102 && rawBytes[5] === 116 && rawBytes[6] === 121 && rawBytes[7] === 112) {
    const brand = rawBytes.length >= 12 ? String.fromCharCode(rawBytes[8], rawBytes[9], rawBytes[10], rawBytes[11]).toLowerCase() : "";
    if (brand.startsWith("qt")) {
      return { kind: "mp4", mimeType: "video/quicktime" };
    }
    return { kind: "mp4", mimeType: "video/mp4" };
  }
  if (rawBytes.length >= 4 && rawBytes[0] === 26 && rawBytes[1] === 69 && rawBytes[2] === 223 && rawBytes[3] === 163) {
    const headerScan = asciiPrefix.slice(0, 128).toLowerCase();
    if (headerScan.includes("webm")) {
      return { kind: "webm", mimeType: "video/webm" };
    }
    return { kind: "mkv", mimeType: "video/x-matroska" };
  }
  if (rawBytes.length >= 12 && rawBytes[0] === 82 && rawBytes[1] === 73 && rawBytes[2] === 70 && rawBytes[3] === 70 && rawBytes[8] === 65 && rawBytes[9] === 86 && rawBytes[10] === 73 && rawBytes[11] === 32) {
    return { kind: "avi", mimeType: "video/x-msvideo" };
  }
  if (rawBytes.length >= 4 && rawBytes[0] === 79 && rawBytes[1] === 103 && rawBytes[2] === 103 && rawBytes[3] === 83) {
    return { kind: "ogg", mimeType: "video/ogg" };
  }
  if (rawBytes.length >= 8 && rawBytes[0] === 48 && rawBytes[1] === 38 && rawBytes[2] === 178 && rawBytes[3] === 117 && rawBytes[4] === 142 && rawBytes[5] === 102 && rawBytes[6] === 207 && rawBytes[7] === 17) {
    return { kind: "wmv", mimeType: "video/x-ms-wmv" };
  }
  if (rawBytes[0] === 71) {
    if (rawBytes.length >= 377 && rawBytes[188] === 71 && rawBytes[376] === 71 || rawBytes.length >= 189 && rawBytes.length < 377 && rawBytes[188] === 71) {
      return { kind: "mpegts", mimeType: "video/mp2t" };
    }
  }
  if (rawBytes.length >= 389 && rawBytes[4] === 71 && rawBytes[196] === 71 && rawBytes[388] === 71) {
    return { kind: "mpegts", mimeType: "video/mp2t" };
  }
  return { kind: "unknown", mimeType: "" };
}
function inferSafeMediaContentType(url, rawContentType = "") {
  const cleanUrl = (url || "").split(/[?#]/)[0].toLowerCase();
  const baseCt = (rawContentType || "").split(";")[0].trim().toLowerCase();
  if (cleanUrl.endsWith(".m3u8") || baseCt.includes("mpegurl")) {
    return "application/vnd.apple.mpegurl";
  }
  if (cleanUrl.endsWith(".mpd") || baseCt.includes("dash+xml")) {
    return "application/dash+xml";
  }
  if ((cleanUrl.endsWith(".ts") || cleanUrl.endsWith(".m2ts") || cleanUrl.endsWith(".mts")) && (!baseCt || baseCt === "application/octet-stream" || baseCt === "binary/octet-stream" || baseCt === "text/plain")) {
    return "video/mp2t";
  }
  if (cleanUrl.endsWith(".webm")) return "video/webm";
  if (cleanUrl.endsWith(".mkv")) return "video/x-matroska";
  if (cleanUrl.endsWith(".mov")) return "video/quicktime";
  if (cleanUrl.endsWith(".flv")) return "video/x-flv";
  if (cleanUrl.endsWith(".avi") || cleanUrl.endsWith(".divx")) return "video/x-msvideo";
  if (cleanUrl.endsWith(".wmv") || cleanUrl.endsWith(".asf")) return "video/x-ms-wmv";
  if (cleanUrl.endsWith(".3gp")) return "video/3gpp";
  if (cleanUrl.endsWith(".mpeg") || cleanUrl.endsWith(".mpg") || cleanUrl.endsWith(".vob")) return "video/mpeg";
  if (cleanUrl.endsWith(".ogv")) return "video/ogg";
  if (cleanUrl.endsWith(".m4s")) return "video/iso.segment";
  if (cleanUrl.endsWith(".mp3")) return "audio/mpeg";
  if (cleanUrl.endsWith(".m4a")) return "audio/mp4";
  if (cleanUrl.endsWith(".aac")) return "audio/aac";
  if (cleanUrl.endsWith(".ogg") || cleanUrl.endsWith(".opus")) return "audio/ogg";
  if (cleanUrl.endsWith(".wav")) return "audio/wav";
  if (cleanUrl.endsWith(".flac")) return "audio/flac";
  if (baseCt.startsWith("video/") || baseCt.startsWith("audio/")) {
    return baseCt;
  }
  return "video/mp4";
}
function isAllowedMediaProxyContentType(rawContentType = "", targetUrl = "") {
  const baseCt = (rawContentType || "").split(";")[0].trim().toLowerCase();
  if (baseCt && BLOCKED_PROXY_MIME_RE.test(baseCt)) {
    return { allowed: false, normalizedType: baseCt };
  }
  const cleanUrl = (targetUrl || "").split(/[?#]/)[0].toLowerCase();
  const hasMediaExt = EXTENDED_MEDIA_EXT_RE.test(cleanUrl);
  if (!baseCt || ALLOWED_PROXY_MIME_RE.test(baseCt) || baseCt === "text/plain" && (cleanUrl.endsWith(".m3u8") || cleanUrl.endsWith(".mpd") || hasMediaExt)) {
    if (!baseCt && !hasMediaExt) {
      return { allowed: false, normalizedType: "unknown" };
    }
    if ((baseCt === "application/octet-stream" || baseCt === "binary/octet-stream") && !hasMediaExt && !EXTENDED_MEDIA_EXT_RE.test(targetUrl)) {
      return { allowed: true, normalizedType: "video/mp4" };
    }
    return { allowed: true, normalizedType: inferSafeMediaContentType(targetUrl, baseCt) };
  }
  return { allowed: false, normalizedType: baseCt };
}
function rewriteHlsManifestForProxy(manifestText, manifestUrl, refOriginUrl, buildProxyHref) {
  if (!manifestText || typeof manifestText !== "string") return manifestText;
  const toProxied = (rawUri) => {
    const trimmed = rawUri.trim();
    if (!trimmed) return rawUri;
    try {
      const resolved = new URL(trimmed, manifestUrl);
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
        return rawUri;
      }
      return buildProxyHref(resolved.toString(), refOriginUrl);
    } catch {
      return rawUri;
    }
  };
  return manifestText.split(/\r?\n/).map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    if (trimmed.startsWith("#")) {
      return line.replace(/URI="([^"]+)"/gi, (_m, uri) => `URI="${toProxied(uri)}"`);
    }
    return toProxied(trimmed);
  }).join("\n");
}

// src/security/sandboxedFetcher.ts
var DEFAULT_TIMEOUT_MS = 6e3;
var DEFAULT_MAX_SIZE = 5 * 1024 * 1024;
var DEFAULT_MAX_REDIRECTS = 6;
var DEFAULT_USER_AGENT = "SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)";
function sanitizeHeaderValue(value, fallback = "", maxLen = 256) {
  if (typeof value !== "string") return fallback;
  const cleaned = value.replace(/[\r\n\x00-\x1f\x7f]/g, "").trim().slice(0, maxLen);
  return cleaned || fallback;
}
var BINARY_MEDIA_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)$/i;
function parseContentDispositionFilename(headerValue) {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (!raw || typeof raw !== "string") return "";
  const extMatch = /filename\*\s*=\s*[^']*'[^']*'([^;\r\n]+)/i.exec(raw);
  if (extMatch && extMatch[1]) {
    try {
      const decoded = decodeURIComponent(extMatch[1].trim().replace(/^["']|["']$/g, ""));
      const base2 = decoded.split(/[\\/]/).pop() || "";
      return base2.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 180);
    } catch {
    }
  }
  const stdMatch = /filename\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^;\s\r\n]+))/i.exec(raw);
  const candidate = (stdMatch?.[1] || stdMatch?.[2] || stdMatch?.[3] || "").trim();
  if (!candidate) return "";
  const base = candidate.split(/[\\/]/).pop() || "";
  return base.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 180);
}
async function sandboxedFetch(targetUrl, options = {}) {
  const timeoutMs = typeof options.timeoutMs === "number" && Number.isFinite(options.timeoutMs) ? Math.max(1e3, Math.min(options.timeoutMs, 15e3)) : DEFAULT_TIMEOUT_MS;
  const maxSizeBytes = typeof options.maxSizeBytes === "number" && Number.isFinite(options.maxSizeBytes) && options.maxSizeBytes > 0 ? options.maxSizeBytes : DEFAULT_MAX_SIZE;
  const maxRedirects = typeof options.maxRedirects === "number" && Number.isFinite(options.maxRedirects) ? Math.max(0, Math.min(options.maxRedirects, 6)) : DEFAULT_MAX_REDIRECTS;
  const allowedHosts = options.allowedHostnames?.map((h) => h.toLowerCase().replace(/\.+$/, ""));
  const startTime = Date.now();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, DEFAULT_USER_AGENT, 256);
  const safeCustomHeaders = {};
  if (options.customHeaders) {
    for (const [k, v] of Object.entries(options.customHeaders)) {
      if (/^[a-zA-Z0-9-]+$/.test(k) && k.toLowerCase() !== "host") {
        safeCustomHeaders[k] = sanitizeHeaderValue(v, "", 512);
      }
    }
  }
  let pinnedProxy = null;
  if (options.proxyUrl && options.proxyUrl.trim()) {
    const proxyCheck = validateProxyUrlInput(options.proxyUrl);
    if (!proxyCheck.valid || !proxyCheck.normalized) {
      throw new Error(`[SECURITY HARDENING] ${proxyCheck.error || "Invalid proxy URL"}`);
    }
    const proxyParsed = new URL(proxyCheck.normalized);
    const proxyValidation = await validateUrlForScraping(proxyCheck.normalized, {
      dohProvider: options.dohProvider
    });
    if (!proxyValidation.isSafe || !proxyValidation.resolvedIps?.length) {
      throw new Error(`[SECURITY HARDENING] Proxy host blocked: ${proxyValidation.error || "unsafe proxy target"}`);
    }
    const proxyIp = proxyValidation.resolvedIps[0];
    pinnedProxy = {
      host: proxyParsed.hostname,
      port: proxyParsed.port ? parseInt(proxyParsed.port, 10) : proxyParsed.protocol === "https:" ? 443 : 80,
      isHttps: proxyParsed.protocol === "https:",
      ip: proxyIp,
      family: proxyIp.includes(":") ? 6 : 4
    };
  }
  let currentUrl = targetUrl;
  let redirectsRemaining = maxRedirects;
  while (true) {
    const validation = await validateUrlForScraping(currentUrl, {
      dohProvider: options.dohProvider
    });
    if (!validation.isSafe || !validation.sanitizedUrl) {
      securityLogger.logEvent({
        type: validation.errorCode === "METADATA_ENDPOINT_BLOCKED" ? "METADATA_ENDPOINT_BLOCKED" : validation.errorCode === "LOOPBACK_BLOCKED" ? "LOCALHOST_BLOCKED" : "SSRF_BLOCKED",
        severity: "CRITICAL",
        targetUrl: currentUrl,
        details: validation.error || "SSRF violation detected",
        resolvedIp: validation.resolvedIps?.[0],
        actionTaken: "BLOCKED"
      });
      throw new Error(`[SECURITY HARDENING] Request blocked: ${validation.error}`);
    }
    const parsed = new URL(validation.sanitizedUrl);
    const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (allowedHosts && allowedHosts.length > 0 && !allowedHosts.includes(normalizedHost)) {
      securityLogger.logEvent({
        type: "SSRF_BLOCKED",
        severity: "HIGH",
        targetUrl: validation.sanitizedUrl,
        details: `Host '${normalizedHost}' is outside the allowed host policy`,
        actionTaken: "BLOCKED"
      });
      throw new Error(`[SECURITY HARDENING] Host '${normalizedHost}' is not permitted for this operation`);
    }
    const isHttps = parsed.protocol === "https:";
    const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
    const chosenIp = validation.resolvedIps[0];
    const chosenFamily = chosenIp.includes(":") ? 6 : 4;
    const elapsedSoFar = Date.now() - startTime;
    const remainingBudgetMs = timeoutMs - elapsedSoFar;
    if (remainingBudgetMs <= 0) {
      throw new Error(`[EXECUTION TIMEOUT] Scraper request exceeded total budget of ${timeoutMs}ms`);
    }
    let tunnelSocket;
    if (pinnedProxy) {
      tunnelSocket = await new Promise((resolveTunnel, rejectTunnel) => {
        const proxyClient = pinnedProxy.isHttps ? https : http;
        const authority = `${normalizedHost}:${targetPort}`;
        const connectReq = proxyClient.request({
          hostname: pinnedProxy.host,
          port: pinnedProxy.port,
          method: "CONNECT",
          path: authority,
          servername: pinnedProxy.isHttps ? pinnedProxy.host : void 0,
          headers: { Host: authority },
          timeout: Math.min(remainingBudgetMs, 5e3),
          lookup: (_h, opts, cb) => {
            if (opts && opts.all) {
              cb(null, [{ address: pinnedProxy.ip, family: pinnedProxy.family }]);
            } else {
              cb(null, pinnedProxy.ip, pinnedProxy.family);
            }
          }
        });
        connectReq.on("connect", (connectRes, socket) => {
          if (connectRes.statusCode !== 200) {
            socket.destroy();
            rejectTunnel(new Error(`Proxy server refused tunnel (HTTP ${connectRes.statusCode})`));
            return;
          }
          if (isHttps) {
            const tlsSock = tls.connect({ socket, servername: normalizedHost });
            tlsSock.once("error", rejectTunnel);
            resolveTunnel(tlsSock);
          } else {
            resolveTunnel(socket);
          }
        });
        connectReq.on("timeout", () => {
          connectReq.destroy(new Error("[EXECUTION TIMEOUT] Proxy connection timed out"));
        });
        connectReq.on("error", rejectTunnel);
        connectReq.end();
      });
    }
    const response = await new Promise((resolve, reject) => {
      let isSettled = false;
      const reqOptions = {
        hostname: normalizedHost,
        port: targetPort,
        path: parsed.pathname + parsed.search,
        method: "GET",
        // Explicitly preserve TLS SNI hostname when connecting via pinned IP
        servername: isHttps ? normalizedHost : void 0,
        headers: {
          Host: parsed.host,
          "User-Agent": safeUserAgent,
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.5",
          "Accept-Language": "en-US,en;q=0.5",
          ...safeCustomHeaders
        },
        timeout: remainingBudgetMs,
        ...tunnelSocket ? {
          agent: false,
          createConnection: () => tunnelSocket
        } : {
          // Handle both standard and Node 20+ { all: true } lookup signatures
          lookup: (_hostname, opts, callback) => {
            if (opts && opts.all) {
              callback(null, [{ address: chosenIp, family: chosenFamily }]);
            } else {
              callback(null, chosenIp, chosenFamily);
            }
          }
        }
      };
      const client = isHttps ? https : http;
      const req = client.request(reqOptions, (res) => {
        const statusCode = res.statusCode || 200;
        if ([301, 302, 303, 307, 308].includes(statusCode) && res.headers.location) {
          res.resume();
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            resolve({
              statusCode,
              headers: res.headers,
              body: "",
              redirectLocation: Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location
            });
          }
          return;
        }
        const contentType = String(res.headers["content-type"] || "").toLowerCase();
        const detectedFilename = parseContentDispositionFilename(res.headers["content-disposition"]);
        const rawContentLen = parseInt(String(res.headers["content-length"] || ""), 10);
        const fileSizeBytes = Number.isFinite(rawContentLen) && rawContentLen > 0 ? rawContentLen : void 0;
        const isBinaryMedia = contentType.startsWith("video/") || contentType.startsWith("audio/") || contentType.includes("mpegurl") || contentType.includes("dash+xml") || (detectedFilename ? BINARY_MEDIA_EXT_RE.test(detectedFilename) : false) || (contentType.includes("octet-stream") || contentType.includes("force-download")) && BINARY_MEDIA_EXT_RE.test(parsed.pathname);
        if (options.stopOnBinaryMedia && isBinaryMedia) {
          res.destroy();
          req.destroy();
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            resolve({
              statusCode,
              headers: res.headers,
              body: "",
              isBinaryMedia: true,
              detectedFilename: detectedFilename || void 0,
              fileSizeBytes
            });
          }
          return;
        }
        let totalBytes = 0;
        const chunks = [];
        res.on("data", (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes > maxSizeBytes) {
            res.destroy();
            req.destroy();
            if (!isSettled) {
              isSettled = true;
              clearTimeout(wallClockTimer);
              reject(new Error(`[RESOURCE EXHAUSTION] Scraper response exceeded size limit of ${maxSizeBytes} bytes`));
            }
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            const body = Buffer.concat(chunks).toString("utf-8");
            resolve({
              statusCode,
              headers: res.headers,
              body
            });
          }
        });
        res.on("error", (err) => {
          if (!isSettled) {
            isSettled = true;
            clearTimeout(wallClockTimer);
            reject(err);
          }
        });
      });
      const wallClockTimer = setTimeout(() => {
        req.destroy();
        if (!isSettled) {
          isSettled = true;
          reject(new Error(`[EXECUTION TIMEOUT] Scraper request timed out after ${timeoutMs}ms`));
        }
      }, remainingBudgetMs);
      req.on("timeout", () => {
        req.destroy();
        if (!isSettled) {
          isSettled = true;
          clearTimeout(wallClockTimer);
          reject(new Error(`[EXECUTION TIMEOUT] Scraper request timed out after ${timeoutMs}ms`));
        }
      });
      req.on("error", (err) => {
        if (!isSettled) {
          isSettled = true;
          clearTimeout(wallClockTimer);
          reject(err);
        }
      });
      req.end();
    });
    if (response.redirectLocation) {
      if (redirectsRemaining <= 0) {
        throw new Error(`[SECURITY LIMIT] Exceeded maximum allowed redirects (${maxRedirects})`);
      }
      let nextUrl;
      try {
        nextUrl = new URL(response.redirectLocation, validation.sanitizedUrl).toString();
      } catch {
        throw new Error("Malformed redirect Location header received");
      }
      securityLogger.logEvent({
        type: "REDIRECT_REVALIDATED",
        severity: "INFO",
        targetUrl: nextUrl,
        details: `Redirect ${maxRedirects - redirectsRemaining + 1}/${maxRedirects} revalidated`,
        actionTaken: "ALLOWED"
      });
      currentUrl = nextUrl;
      redirectsRemaining--;
      continue;
    }
    const timeTakenMs = Date.now() - startTime;
    const byteLength = Buffer.byteLength(response.body, "utf8");
    securityLogger.logEvent({
      type: "SAFE_EXTRACTION",
      severity: "INFO",
      targetUrl: validation.sanitizedUrl,
      details: `Successfully fetched ${byteLength} bytes in ${timeTakenMs}ms (HTTP ${response.statusCode})`,
      resolvedIp: chosenIp,
      actionTaken: "ALLOWED"
    });
    return {
      statusCode: response.statusCode,
      statusText: http.STATUS_CODES[response.statusCode] || "OK",
      headers: response.headers,
      body: response.body,
      finalUrl: validation.sanitizedUrl,
      contentLength: byteLength,
      timeTakenMs,
      isBinaryMedia: response.isBinaryMedia,
      detectedFilename: response.detectedFilename,
      fileSizeBytes: response.fileSizeBytes
    };
  }
}
function isProbableDownloadResponse(statusCode, contentType = "", detectedFilename = "", finalUrl = "") {
  if (statusCode < 200 || statusCode >= 400) return false;
  const lowerType = contentType.toLowerCase();
  if (lowerType.startsWith("video/") || lowerType.startsWith("audio/") || lowerType.includes("mpegurl") || lowerType.includes("dash+xml")) {
    return true;
  }
  if (detectedFilename && BINARY_MEDIA_EXT_RE.test(detectedFilename)) {
    return true;
  }
  if (lowerType.includes("text/html") || lowerType.includes("application/xhtml")) {
    return false;
  }
  if (lowerType.includes("octet-stream") || lowerType.includes("force-download")) {
    if (finalUrl && BINARY_MEDIA_EXT_RE.test(finalUrl.split(/[?#]/)[0])) return true;
    return Boolean(detectedFilename);
  }
  return false;
}
async function probeDownloadLink(targetUrl, options = {}) {
  const safeReferer = deriveSafeOriginHeader(options.refererUrl);
  try {
    const res = await sandboxedFetch(targetUrl, {
      timeoutMs: Math.max(1500, Math.min(options.timeoutMs ?? 3800, 6e3)),
      maxSizeBytes: 128 * 1024,
      maxRedirects: 6,
      userAgent: options.userAgent,
      dohProvider: options.dohProvider,
      proxyUrl: options.proxyUrl,
      customHeaders: safeReferer ? { Referer: safeReferer } : void 0,
      stopOnBinaryMedia: true
    });
    const contentType = String(res.headers["content-type"] || "");
    const acceptRanges = String(res.headers["accept-ranges"] || "").toLowerCase().includes("bytes");
    const isDownloadableFile = Boolean(res.isBinaryMedia) || isProbableDownloadResponse(res.statusCode, contentType, res.detectedFilename, res.finalUrl);
    return {
      url: targetUrl,
      finalUrl: res.finalUrl,
      statusCode: res.statusCode,
      isDownloadableFile,
      contentType,
      detectedFilename: res.detectedFilename,
      fileSizeBytes: res.fileSizeBytes,
      acceptRanges
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Probe failed";
    const blocked = msg.startsWith("[SECURITY HARDENING]");
    return {
      url: targetUrl,
      finalUrl: targetUrl,
      statusCode: 0,
      isDownloadableFile: false,
      contentType: "",
      acceptRanges: false,
      blocked,
      error: blocked ? msg : "Unable to verify link"
    };
  }
}
var BROWSER_IMAGE_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
var IMAGE_FILE_EXT_RE = /\.(?:jpe?g|png|webp|avif|gif|bmp|ico)(?:[?#]|$)/i;
async function sandboxedFetchBinary(targetUrl, options = {}) {
  const timeoutMs = typeof options.timeoutMs === "number" && Number.isFinite(options.timeoutMs) ? Math.max(1e3, Math.min(options.timeoutMs, 1e4)) : 5500;
  const maxSizeBytes = typeof options.maxSizeBytes === "number" && Number.isFinite(options.maxSizeBytes) && options.maxSizeBytes > 0 ? options.maxSizeBytes : 3 * 1024 * 1024;
  const maxRedirects = typeof options.maxRedirects === "number" && Number.isFinite(options.maxRedirects) ? Math.max(0, Math.min(options.maxRedirects, 4)) : 3;
  const startTime = Date.now();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, BROWSER_IMAGE_USER_AGENT, 256);
  const preferredReferer = deriveSafeOriginHeader(options.refererUrl);
  const attemptBinaryFetch = async (refererMode) => {
    let currentUrl = targetUrl;
    let redirectsRemaining = maxRedirects;
    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        throw new Error(`[SECURITY HARDENING] Image blocked: ${validation.error || "unsafe target"}`);
      }
      const parsed = new URL(validation.sanitizedUrl);
      const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      const isHttps = parsed.protocol === "https:";
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
      const chosenIp = validation.resolvedIps[0];
      const chosenFamily = chosenIp.includes(":") ? 6 : 4;
      const remainingMs = timeoutMs - (Date.now() - startTime);
      if (remainingMs <= 0) {
        throw new Error("[EXECUTION TIMEOUT] Image fetch timed out");
      }
      const headers = {
        Host: parsed.host,
        "User-Agent": safeUserAgent,
        Accept: "image/avif,image/webp,image/png,image/jpeg,image/*;q=0.8,*/*;q=0.5"
      };
      if (refererMode === "preferred" && preferredReferer) {
        headers.Referer = preferredReferer;
      } else if (refererMode === "self") {
        headers.Referer = `${parsed.origin}/`;
      }
      const resData = await new Promise((resolve, reject) => {
        let settled = false;
        const client = isHttps ? https : http;
        const req = client.request(
          {
            hostname: normalizedHost,
            port: targetPort,
            path: parsed.pathname + parsed.search,
            method: "GET",
            servername: isHttps ? normalizedHost : void 0,
            headers,
            timeout: remainingMs,
            lookup: (_h, opts, cb) => {
              if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
              else cb(null, chosenIp, chosenFamily);
            }
          },
          (res) => {
            const statusCode = res.statusCode || 200;
            if ([301, 302, 303, 307, 308].includes(statusCode) && res.headers.location) {
              res.resume();
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                resolve({
                  statusCode,
                  contentType: "",
                  buffer: Buffer.alloc(0),
                  redirectLocation: Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location
                });
              }
              return;
            }
            const contentType = String(res.headers["content-type"] || "").toLowerCase();
            if (statusCode >= 400) {
              res.resume();
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                reject(new Error(`Upstream image HTTP ${statusCode}`));
              }
              return;
            }
            const cleanMime = contentType.split(";")[0].trim();
            const isBlockedPayload = cleanMime === "image/svg+xml" || cleanMime.startsWith("text/html") || cleanMime.startsWith("application/xhtml") || cleanMime.startsWith("application/json") || cleanMime.startsWith("text/plain");
            const hasImageExtension = IMAGE_FILE_EXT_RE.test(parsed.pathname);
            const isAllowedMime = !cleanMime || cleanMime.startsWith("image/") || cleanMime.includes("octet-stream") || hasImageExtension && cleanMime === "binary/octet-stream";
            if (isBlockedPayload || !isAllowedMime) {
              res.destroy();
              req.destroy();
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                reject(new Error("[SECURITY HARDENING] Upstream URL did not return an image"));
              }
              return;
            }
            let total = 0;
            const chunks = [];
            res.on("data", (chunk) => {
              total += chunk.length;
              if (total > maxSizeBytes) {
                res.destroy();
                req.destroy();
                if (!settled) {
                  settled = true;
                  clearTimeout(timer);
                  reject(new Error("[RESOURCE EXHAUSTION] Image exceeded 3MB limit"));
                }
                return;
              }
              chunks.push(chunk);
            });
            res.on("end", () => {
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                resolve({
                  statusCode,
                  contentType: cleanMime || "image/jpeg",
                  buffer: Buffer.concat(chunks)
                });
              }
            });
            res.on("error", (err) => {
              if (!settled) {
                settled = true;
                clearTimeout(timer);
                reject(err);
              }
            });
          }
        );
        const timer = setTimeout(() => {
          req.destroy();
          if (!settled) {
            settled = true;
            reject(new Error("[EXECUTION TIMEOUT] Image fetch timed out"));
          }
        }, remainingMs);
        req.on("error", (err) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(err);
          }
        });
        req.end();
      });
      if (resData.redirectLocation) {
        if (redirectsRemaining <= 0) {
          throw new Error("[SECURITY LIMIT] Too many image redirects");
        }
        currentUrl = new URL(resData.redirectLocation, validation.sanitizedUrl).toString();
        redirectsRemaining--;
        continue;
      }
      return {
        statusCode: resData.statusCode,
        contentType: resData.contentType,
        buffer: resData.buffer,
        finalUrl: validation.sanitizedUrl
      };
    }
  };
  const modes = preferredReferer ? ["preferred", "self", "none"] : ["self", "none"];
  let lastError;
  for (let i = 0; i < modes.length; i++) {
    try {
      return await attemptBinaryFetch(modes[i]);
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : "";
      const isRetryableAuth = /HTTP (?:401|403)\b/.test(msg);
      if (!isRetryableAuth || i === modes.length - 1 || Date.now() - startTime >= timeoutMs - 400) {
        throw err;
      }
    }
  }
  throw lastError instanceof Error ? lastError : new Error("Upstream image fetch failed");
}
function sanitizeRangeHeader(rawRange) {
  if (typeof rawRange !== "string") return void 0;
  const trimmed = rawRange.trim();
  if (/^bytes=\d*-\d*(?:,\s*\d*-\d*)*$/i.test(trimmed) && trimmed.length <= 64) {
    return trimmed;
  }
  return void 0;
}
function deriveSafeOriginHeader(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return void 0;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return `${parsed.origin}/`;
    }
  } catch {
  }
  return void 0;
}
async function sandboxedProxyMediaStream(targetUrl, clientReq, clientRes, options) {
  const safeRange = sanitizeRangeHeader(clientReq.headers.range);
  const safeUserAgent = sanitizeHeaderValue(
    options.userAgent,
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    256
  );
  const preferredRef = deriveSafeOriginHeader(options.refererUrl);
  const refererStrategies = preferredRef ? ["preferred", "self", "none"] : ["self", "none"];
  let lastStatus = 502;
  for (let stratIdx = 0; stratIdx < refererStrategies.length; stratIdx++) {
    const strategy = refererStrategies[stratIdx];
    let currentUrl = targetUrl;
    let redirectsRemaining = 4;
    let retryNextStrategy = false;
    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        if (!clientRes.headersSent) {
          clientRes.status(403).json({ success: false, error: "[SECURITY HARDENING] Media host blocked" });
        }
        return;
      }
      const parsed = new URL(validation.sanitizedUrl);
      const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      const isHttps = parsed.protocol === "https:";
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
      const chosenIp = validation.resolvedIps[0];
      const chosenFamily = chosenIp.includes(":") ? 6 : 4;
      const reqHeaders = {
        Host: parsed.host,
        "User-Agent": safeUserAgent,
        Accept: "*/*",
        "Accept-Language": "en-US,en;q=0.9"
      };
      if (safeRange) {
        reqHeaders.Range = safeRange;
      }
      if (strategy === "preferred" && preferredRef) {
        reqHeaders.Referer = preferredRef;
        reqHeaders.Origin = preferredRef.replace(/\/$/, "");
      } else if (strategy === "self") {
        reqHeaders.Referer = `${parsed.origin}/`;
      }
      const outcome = await new Promise((resolve, reject) => {
        let settled = false;
        const finish = (val) => {
          if (!settled) {
            settled = true;
            clearTimeout(connectTimer);
            resolve(val);
          }
        };
        const client = isHttps ? https : http;
        const upstreamReq = client.request(
          {
            hostname: normalizedHost,
            port: targetPort,
            path: parsed.pathname + parsed.search,
            method: "GET",
            servername: isHttps ? normalizedHost : void 0,
            headers: reqHeaders,
            lookup: (_h, opts, cb) => {
              if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
              else cb(null, chosenIp, chosenFamily);
            }
          },
          (upstreamRes) => {
            clearTimeout(connectTimer);
            const statusCode = upstreamRes.statusCode || 200;
            if ([301, 302, 303, 307, 308].includes(statusCode) && upstreamRes.headers.location) {
              const loc = Array.isArray(upstreamRes.headers.location) ? upstreamRes.headers.location[0] : upstreamRes.headers.location;
              upstreamRes.resume();
              finish({ kind: "redirect", location: loc });
              return;
            }
            if ((statusCode === 403 || statusCode === 401) && stratIdx < refererStrategies.length - 1) {
              upstreamRes.resume();
              finish({ kind: "retry-strategy", status: statusCode });
              return;
            }
            lastStatus = statusCode;
            if (statusCode >= 400) {
              upstreamRes.resume();
              if (!clientRes.headersSent) {
                clientRes.status(statusCode).end();
              }
              finish({ kind: "done" });
              return;
            }
            const rawCt = String(upstreamRes.headers["content-type"] || "");
            const baseRawCt = rawCt.split(";")[0].trim().toLowerCase();
            const mimeCheck = isAllowedMediaProxyContentType(rawCt, validation.sanitizedUrl);
            const isAmbiguousCt = !mimeCheck.allowed || !baseRawCt || baseRawCt === "application/octet-stream" || baseRawCt === "binary/octet-stream" || baseRawCt === "text/plain";
            const needsSniff = isAmbiguousCt || statusCode === 200 && !safeRange && mimeCheck.normalizedType === "video/mp4";
            const streamAsHlsPlaylist = (initialChunk) => {
              const chunks = initialChunk && initialChunk.length > 0 ? [initialChunk] : [];
              let total = initialChunk ? initialChunk.length : 0;
              const MAX_PLAYLIST_BYTES = 1024 * 1024;
              const onData = (chunk) => {
                total += chunk.length;
                if (total > MAX_PLAYLIST_BYTES) {
                  upstreamRes.destroy();
                  if (!clientRes.headersSent) clientRes.status(413).end();
                  finish({ kind: "done" });
                  return;
                }
                chunks.push(chunk);
              };
              const onEnd = () => {
                if (settled) return;
                const playlistText = Buffer.concat(chunks).toString("utf-8");
                const rewritten = rewriteHlsManifestForProxy(
                  playlistText,
                  validation.sanitizedUrl,
                  options.refererUrl || parsed.origin,
                  options.buildProxyHref
                );
                if (!clientRes.headersSent) {
                  clientRes.status(200);
                  clientRes.setHeader("Content-Type", "application/vnd.apple.mpegurl; charset=utf-8");
                  clientRes.setHeader("X-Detected-Format", "hls");
                  clientRes.setHeader("Cache-Control", "no-store");
                  clientRes.setHeader("Access-Control-Allow-Origin", "*");
                  clientRes.setHeader("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges, X-Detected-Format");
                  clientRes.setHeader("Content-Security-Policy", "default-src 'none'");
                  clientRes.setHeader("X-Content-Type-Options", "nosniff");
                  clientRes.send(rewritten);
                }
                finish({ kind: "done" });
              };
              upstreamRes.on("data", onData);
              upstreamRes.on("end", onEnd);
              upstreamRes.on("error", (err) => {
                if (!settled) {
                  settled = true;
                  reject(err);
                }
              });
            };
            const streamBinaryWithHeaders = (contentType, detectedFormat, firstChunk) => {
              if (!clientRes.headersSent) {
                clientRes.status(statusCode);
                clientRes.setHeader("Content-Type", contentType);
                if (detectedFormat && detectedFormat !== "unknown") {
                  clientRes.setHeader("X-Detected-Format", detectedFormat);
                }
                clientRes.setHeader("Accept-Ranges", String(upstreamRes.headers["accept-ranges"] || "bytes"));
                if (upstreamRes.headers["content-length"]) {
                  clientRes.setHeader("Content-Length", upstreamRes.headers["content-length"]);
                }
                if (upstreamRes.headers["content-range"]) {
                  clientRes.setHeader("Content-Range", upstreamRes.headers["content-range"]);
                }
                clientRes.setHeader("Cache-Control", "private, max-age=600");
                clientRes.setHeader("Access-Control-Allow-Origin", "*");
                clientRes.setHeader(
                  "Access-Control-Expose-Headers",
                  "Content-Length, Content-Range, Accept-Ranges, X-Detected-Format"
                );
                clientRes.setHeader("Content-Security-Policy", "default-src 'none'");
                clientRes.setHeader("X-Content-Type-Options", "nosniff");
              }
              const onClientClose = () => {
                upstreamRes.destroy();
                upstreamReq.destroy();
                finish({ kind: "done" });
              };
              clientReq.once("close", onClientClose);
              upstreamRes.on("end", () => {
                clientReq.off("close", onClientClose);
                finish({ kind: "done" });
              });
              upstreamRes.on("error", () => {
                clientReq.off("close", onClientClose);
                upstreamReq.destroy();
                finish({ kind: "done" });
              });
              if (firstChunk && firstChunk.length > 0) {
                clientRes.write(firstChunk);
              }
              upstreamRes.pipe(clientRes);
            };
            if (mimeCheck.allowed && mimeCheck.normalizedType === "application/vnd.apple.mpegurl") {
              streamAsHlsPlaylist();
              return;
            }
            if (!mimeCheck.allowed && baseRawCt && (baseRawCt.includes("html") || baseRawCt.includes("svg") || baseRawCt.includes("javascript") || baseRawCt.includes("css") || baseRawCt.includes("json") || baseRawCt.includes("pdf"))) {
              upstreamRes.destroy();
              upstreamReq.destroy();
              if (!clientRes.headersSent) {
                clientRes.status(415).json({
                  success: false,
                  error: "[SECURITY HARDENING] Blocked non-media content type from proxy"
                });
              }
              finish({ kind: "done" });
              return;
            }
            if (!needsSniff) {
              streamBinaryWithHeaders(mimeCheck.normalizedType, "");
              return;
            }
            let sniffResolved = false;
            const onFirstChunk = (chunk) => {
              if (sniffResolved) return;
              sniffResolved = true;
              upstreamRes.pause();
              const sniffed = sniffMediaStreamFormat(chunk);
              if (sniffed.kind === "html") {
                upstreamRes.destroy();
                upstreamReq.destroy();
                if (!clientRes.headersSent) {
                  clientRes.status(415).json({
                    success: false,
                    error: "[SECURITY HARDENING] Upstream returned an HTML page instead of a media stream"
                  });
                }
                finish({ kind: "done" });
                return;
              }
              if (sniffed.kind === "hls") {
                streamAsHlsPlaylist(chunk);
                upstreamRes.resume();
                return;
              }
              if (!mimeCheck.allowed && sniffed.kind === "unknown") {
                upstreamRes.destroy();
                upstreamReq.destroy();
                if (!clientRes.headersSent) {
                  clientRes.status(415).json({
                    success: false,
                    error: "[SECURITY HARDENING] Blocked non-media content type from proxy"
                  });
                }
                finish({ kind: "done" });
                return;
              }
              const resolvedMime = sniffed.mimeType || mimeCheck.normalizedType || "video/mp4";
              streamBinaryWithHeaders(resolvedMime, sniffed.kind, chunk);
              upstreamRes.resume();
            };
            upstreamRes.once("data", onFirstChunk);
            upstreamRes.once("end", () => {
              if (sniffResolved) return;
              sniffResolved = true;
              if (!clientRes.headersSent) {
                clientRes.status(mimeCheck.allowed ? statusCode : 415).end();
              }
              finish({ kind: "done" });
            });
            upstreamRes.once("error", () => {
              if (sniffResolved) return;
              sniffResolved = true;
              upstreamReq.destroy();
              finish({ kind: "done" });
            });
          }
        );
        const connectTimer = setTimeout(() => {
          upstreamReq.destroy(new Error("[EXECUTION TIMEOUT] Media proxy connect timed out"));
        }, 9e3);
        upstreamReq.on("error", (err) => {
          clearTimeout(connectTimer);
          if (!settled) {
            settled = true;
            reject(err);
          }
        });
        upstreamReq.end();
      });
      if (outcome.kind === "redirect") {
        if (redirectsRemaining <= 0) {
          if (!clientRes.headersSent) clientRes.status(508).end();
          return;
        }
        try {
          currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
        } catch {
          if (!clientRes.headersSent) clientRes.status(400).end();
          return;
        }
        redirectsRemaining--;
        continue;
      }
      if (outcome.kind === "retry-strategy") {
        lastStatus = outcome.status;
        retryNextStrategy = true;
        break;
      }
      return;
    }
    if (!retryNextStrategy) return;
  }
  if (!clientRes.headersSent) {
    clientRes.status(lastStatus || 502).end();
  }
}
var FORBIDDEN_LICENSE_HDR_RE = /^(?:host|cookie|set-cookie|connection|content-length|transfer-encoding|upgrade|x-forwarded-for|x-forwarded-host|x-forwarded-proto|x-real-ip)$/i;
async function sandboxedProxyDrmLicense(targetUrl, method, bodyBuffer, clientReqHeaders, clientRes, options = {}) {
  if (bodyBuffer.length > 256 * 1024) {
    if (!clientRes.headersSent) {
      clientRes.status(413).json({ success: false, error: "DRM license request exceeds 256KB limit" });
    }
    return;
  }
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, DEFAULT_USER_AGENT, 256);
  let currentUrl = targetUrl;
  let currentMethod = method;
  let redirectsRemaining = 3;
  const extraHeaders = {};
  for (const [rawKey, rawVal] of Object.entries(clientReqHeaders)) {
    const key = rawKey.toLowerCase();
    if (FORBIDDEN_LICENSE_HDR_RE.test(key)) continue;
    if (key === "content-type" || key === "accept" || key === "authorization" || key === "soapaction" || key.startsWith("x-")) {
      const valStr = Array.isArray(rawVal) ? rawVal[0] : rawVal;
      const cleanVal = sanitizeHeaderValue(valStr, "", 1024);
      if (cleanVal) extraHeaders[rawKey] = cleanVal;
    }
  }
  let preferredOrigin = "";
  if (options.refererUrl) {
    try {
      const refParsed = new URL(options.refererUrl);
      if (refParsed.protocol === "http:" || refParsed.protocol === "https:") {
        preferredOrigin = refParsed.origin;
      }
    } catch {
    }
  }
  while (true) {
    const validation = await validateUrlForScraping(currentUrl);
    if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
      if (!clientRes.headersSent) {
        clientRes.status(403).json({ success: false, error: "[SECURITY HARDENING] DRM license host blocked" });
      }
      return;
    }
    const parsed = new URL(validation.sanitizedUrl);
    const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    const isHttps = parsed.protocol === "https:";
    const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
    const chosenIp = validation.resolvedIps[0];
    const chosenFamily = chosenIp.includes(":") ? 6 : 4;
    const reqHeaders = {
      Host: parsed.host,
      "User-Agent": safeUserAgent,
      Accept: "*/*",
      ...extraHeaders
    };
    if (currentMethod === "POST") {
      reqHeaders["Content-Length"] = String(bodyBuffer.length);
      if (!reqHeaders["content-type"] && !reqHeaders["Content-Type"]) {
        reqHeaders["Content-Type"] = "application/octet-stream";
      }
    }
    if (preferredOrigin) {
      reqHeaders.Referer = `${preferredOrigin}/`;
      reqHeaders.Origin = preferredOrigin;
    }
    const outcome = await new Promise((resolve, reject) => {
      let settled = false;
      const finish = (val) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(val);
        }
      };
      const client = isHttps ? https : http;
      const upstreamReq = client.request(
        {
          hostname: normalizedHost,
          port: targetPort,
          path: parsed.pathname + parsed.search,
          method: currentMethod,
          servername: isHttps ? normalizedHost : void 0,
          headers: reqHeaders,
          lookup: (_h, opts, cb) => {
            if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
            else cb(null, chosenIp, chosenFamily);
          }
        },
        (upstreamRes) => {
          const statusCode = upstreamRes.statusCode || 200;
          if ([301, 302, 303, 307, 308].includes(statusCode) && upstreamRes.headers.location) {
            const loc = Array.isArray(upstreamRes.headers.location) ? upstreamRes.headers.location[0] : upstreamRes.headers.location;
            upstreamRes.resume();
            finish({ kind: "redirect", status: statusCode, location: loc });
            return;
          }
          const chunks = [];
          let total = 0;
          const MAX_LICENSE_BYTES = 512 * 1024;
          upstreamRes.on("data", (chunk) => {
            total += chunk.length;
            if (total > MAX_LICENSE_BYTES) {
              upstreamRes.destroy();
              if (!clientRes.headersSent) clientRes.status(502).end();
              finish({ kind: "done" });
              return;
            }
            chunks.push(chunk);
          });
          upstreamRes.on("end", () => {
            if (settled) return;
            const payload = Buffer.concat(chunks);
            const rawCt = String(upstreamRes.headers["content-type"] || "application/octet-stream").split(";")[0].trim().toLowerCase();
            const safeCt = /^(?:application\/octet-stream|application\/json|text\/xml|application\/soap\+xml|text\/plain|application\/vnd\.ms-playready)/i.test(rawCt) ? rawCt : "application/octet-stream";
            if (!clientRes.headersSent) {
              clientRes.status(statusCode);
              clientRes.setHeader("Content-Type", safeCt);
              clientRes.setHeader("Cache-Control", "no-store");
              clientRes.setHeader("Content-Security-Policy", "default-src 'none'");
              clientRes.setHeader("X-Content-Type-Options", "nosniff");
              clientRes.send(payload);
            }
            finish({ kind: "done" });
          });
          upstreamRes.on("error", (err) => {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              reject(err);
            }
          });
        }
      );
      const timer = setTimeout(() => {
        upstreamReq.destroy(new Error("[EXECUTION TIMEOUT] DRM license request timed out"));
      }, 8e3);
      upstreamReq.on("error", (err) => {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          reject(err);
        }
      });
      if (currentMethod === "POST" && bodyBuffer.length > 0) {
        upstreamReq.write(bodyBuffer);
      }
      upstreamReq.end();
    });
    if (outcome.kind === "redirect") {
      if (redirectsRemaining <= 0) {
        if (!clientRes.headersSent) clientRes.status(508).end();
        return;
      }
      try {
        currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
      } catch {
        if (!clientRes.headersSent) clientRes.status(400).end();
        return;
      }
      if ([301, 302, 303].includes(outcome.status)) {
        currentMethod = "GET";
      }
      redirectsRemaining--;
      continue;
    }
    return;
  }
}

// src/services/mediaCategorizer.ts
var SERIES_EPISODE_RE = /\b(?:episode|episodes|ep\.?\s*\d+|s\d{1,2}e\d{1,4}|season\s*\d+|web\s*series|tv\s*(?:show|series)|mini[-\s]?series|drama\s*series|chapters?\s*\d+)\b|\/(?:episode|episodes|ep|season|series|web-series|tv-shows?)[\/_-]/i;
var ANIME_RE = /\b(?:anime|donghua|ova|ona|subbed|dubbed|cartoon|animation|animated\s+(?:series|film|movie)|manga)\b/i;
var LIVE_SPORTS_RE = /\b(?:live\s*(?:stream|tv|channel|match|sports?)|iptv|24\/7|broadcast|cricket|football|soccer|tennis|nba|ufc|f1|formula\s*1|championship|highlights\s*live)\b/i;
var MUSIC_AUDIO_RE = /\b(?:music|song|songs|audio|soundtrack|ost|album|concert|symphony|acoustic|remix|lofi|lo-fi|beats?|dj\s+mix|instrumental|melody|vocal|podcast)\b|\.(?:mp3|wav|flac|aac|m4a|opus)(?:[?#]|$)/i;
var TRAILER_RE = /\b(?:trailer|teaser|sneak\s*peek|official\s*preview|first\s*look|promo)\b/i;
var DOC_TECH_RE = /\b(?:documentary|documentaries|tech|technology|nature|wildlife|open\s*source|history|science|tutorial|deep\s*dive|behind\s*the\s*scenes|interview|conference|keynote|lecture)\b/i;
var ACTION_SCIFI_RE = /\b(?:action|sci[-\s]?fi|scifi|space|robot|cyberpunk|vfx|cgi|war|combat|thriller|tears\s*of\s*steel|cosmos|superhero|martial\s*arts|adventure)\b/i;
var SHORT_CLIP_RE = /\b(?:short|shorts|clip|clips|reels|highlight|highlights|scene|snippet|moment)\b/i;
function categorizeMedia(title, description = "", durationSeconds = 0, streamUrl = "") {
  const text = `${title} ${description} ${streamUrl}`.toLowerCase();
  if (LIVE_SPORTS_RE.test(text)) {
    return "Live & Sports";
  }
  if (MUSIC_AUDIO_RE.test(text)) {
    return "Music & Audio";
  }
  if (TRAILER_RE.test(text)) {
    return "Trailers & Teasers";
  }
  if (ANIME_RE.test(text)) {
    return "Anime & Animation";
  }
  if (SERIES_EPISODE_RE.test(text)) {
    return "TV & Web Series";
  }
  if (SHORT_CLIP_RE.test(text) || durationSeconds > 0 && durationSeconds <= 90) {
    return "Shorts & Clips";
  }
  if (ACTION_SCIFI_RE.test(text)) {
    return "Action & Sci-Fi";
  }
  if (DOC_TECH_RE.test(text)) {
    return "Documentaries & Tech";
  }
  if (durationSeconds >= 600 || /\b(?:movie|movies|film|films|feature|cinema)\b/i.test(text)) {
    return "Movies & Features";
  }
  if (durationSeconds > 0 && durationSeconds <= 180) {
    return "Trailers & Teasers";
  }
  return "Movies & Features";
}

// src/utils/drmSupport.ts
var FORBIDDEN_DRM_HEADER_RE = /^(?:host|cookie|set-cookie|connection|content-length|transfer-encoding|upgrade|origin|referer|x-forwarded-for|x-forwarded-host|x-forwarded-proto|x-real-ip)$/i;
function normalizeDrmKeyToken(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/^0x/i, "");
  if (!trimmed) return null;
  const hexCandidate = trimmed.replace(/-/g, "").toLowerCase();
  if (/^[0-9a-f]{32}$/.test(hexCandidate)) {
    return hexCandidate;
  }
  if (/^[A-Za-z0-9+/_-]{22,24}={0,2}$/.test(trimmed)) {
    try {
      const stdB64 = trimmed.replace(/-/g, "+").replace(/_/g, "/");
      const padded = stdB64 + "=".repeat((4 - stdB64.length % 4) % 4);
      let bytes;
      if (typeof atob === "function") {
        const bin = atob(padded);
        bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      } else {
        bytes = Uint8Array.from(Buffer.from(padded, "base64"));
      }
      if (bytes.length === 16) {
        return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
      }
    } catch {
      return null;
    }
  }
  return null;
}
function sanitizeDrmHeaders(rawHeaders) {
  if (!rawHeaders || typeof rawHeaders !== "object" || Array.isArray(rawHeaders)) return void 0;
  const clean = {};
  for (const [rawName, rawVal] of Object.entries(rawHeaders)) {
    if (typeof rawVal !== "string") continue;
    const name = rawName.replace(/[\r\n\x00-\x1f\x7f]/g, "").trim();
    if (!name || !/^[a-zA-Z0-9-]{2,64}$/.test(name)) continue;
    if (FORBIDDEN_DRM_HEADER_RE.test(name)) continue;
    const val = rawVal.replace(/[\r\n\x00-\x1f\x7f]/g, "").trim().slice(0, 1024);
    if (!val) continue;
    clean[name] = val;
  }
  return Object.keys(clean).length > 0 ? clean : void 0;
}
function sanitizeDrmConfig(drm) {
  if (!drm || typeof drm !== "object") return void 0;
  const validSystems = /* @__PURE__ */ new Set(["auto", "widevine", "playready", "clearkey", "fairplay"]);
  const system = drm.system && validSystems.has(drm.system) ? drm.system : void 0;
  const licenseUrl = drm.licenseUrl ? getSafeMediaUrl(drm.licenseUrl) : "";
  const certificateUrl = drm.certificateUrl ? getSafeMediaUrl(drm.certificateUrl) : "";
  let clearKeys;
  if (drm.clearKeys && typeof drm.clearKeys === "object") {
    const cleanCk = {};
    for (const [k, v] of Object.entries(drm.clearKeys)) {
      const kid = normalizeDrmKeyToken(k);
      const key = typeof v === "string" ? normalizeDrmKeyToken(v) : null;
      if (kid && key) cleanCk[kid] = key;
    }
    if (Object.keys(cleanCk).length > 0) clearKeys = cleanCk;
  }
  const headers = sanitizeDrmHeaders(drm.headers);
  const detectedSystems = Array.isArray(drm.detectedSystems) ? Array.from(
    new Set(
      drm.detectedSystems.filter((s) => typeof s === "string" && s.trim().length > 0).map((s) => s.trim().slice(0, 32))
    )
  ).slice(0, 6) : void 0;
  const hasContent = Boolean(
    system || licenseUrl || certificateUrl || clearKeys || headers || drm.useLicenseProxy || detectedSystems && detectedSystems.length > 0
  );
  if (!hasContent) return void 0;
  return {
    ...system ? { system } : {},
    ...licenseUrl ? { licenseUrl } : {},
    ...certificateUrl ? { certificateUrl } : {},
    ...clearKeys ? { clearKeys } : {},
    ...headers ? { headers } : {},
    ...drm.useLicenseProxy ? { useLicenseProxy: true } : {},
    ...detectedSystems && detectedSystems.length > 0 ? { detectedSystems } : {}
  };
}
function extractDrmHintsFromText(rawText, baseUrl) {
  if (!rawText || typeof rawText !== "string") return void 0;
  const detectedSystems = [];
  const addDetected = (label) => {
    if (!detectedSystems.includes(label)) detectedSystems.push(label);
  };
  if (/edef8ba9-79d6-4ace-a3c8-27dcd51d21ed|com\.widevine\.alpha|widevine/i.test(rawText)) {
    addDetected("Widevine");
  }
  if (/9a04f079-9840-4286-ab92-e65be0885f95|com\.microsoft\.playready|playready/i.test(rawText)) {
    addDetected("PlayReady");
  }
  if (/e2719d58-a985-b3c9-781a-b030af78d30e|1077efec-c0b2-4d02-ace3-3c1e52e2fb4b|org\.w3\.clearkey|clearkey/i.test(rawText)) {
    addDetected("ClearKey");
  }
  if (/94ce86fb-07ff-4f43-adb8-93d2fa968ca2|com\.apple\.fps|fairplay|skd:\/\//i.test(rawText)) {
    addDetected("FairPlay");
  }
  const resolveSafe = (candidate) => {
    if (!candidate) return "";
    const decoded = candidate.replace(/\\u002f/gi, "/").replace(/\\\//g, "/").replace(/&amp;/gi, "&").trim();
    try {
      const resolved = new URL(decoded, baseUrl);
      if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return "";
      return getSafeMediaUrl(resolved.toString()) || "";
    } catch {
      return "";
    }
  };
  let licenseUrl = "";
  let certificateUrl = "";
  let system;
  const widevineRe = /(?:["']?(?:com\.widevine\.alpha|widevine(?:Url|LicenseUrl|Server)?|wvLicenseUrl)["']?\s*[:=]\s*(?:\{[^}]*?["']?(?:serverURL|licenseUrl|url|laUrl)["']?\s*[:=]\s*)?["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const playreadyRe = /(?:["']?(?:com\.microsoft\.playready|playready(?:Url|LicenseUrl|Server)?|prLicenseUrl)["']?\s*[:=]\s*(?:\{[^}]*?["']?(?:serverURL|licenseUrl|url|laUrl)["']?\s*[:=]\s*)?["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const fairplayRe = /(?:["']?(?:com\.apple\.fps(?:\.1_0)?|fairplay(?:Url|LicenseUrl|Server)?)["']?\s*[:=]\s*(?:\{[^}]*?["']?(?:serverURL|licenseUrl|url)["']?\s*[:=]\s*)?["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const genericLicenseRe = /(?:["']?(?:licenseUrl|licenseServer|laUrl|drmLicenseUrl|license_url|serverURL|serverUrl)["']?\s*[:=]\s*["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const certRe = /(?:["']?(?:certificateUrl|serverCertificateUri|certUrl|fairplayCertUrl|certificateUri)["']?\s*[:=]\s*["']((?:https?:|\/\/|\/)[^"'\s<>]{4,512})["'])/i;
  const wvMatch = widevineRe.exec(rawText);
  if (wvMatch?.[1]) {
    const safe = resolveSafe(wvMatch[1]);
    if (safe) {
      licenseUrl = safe;
      system = "widevine";
      addDetected("Widevine");
    }
  }
  if (!licenseUrl) {
    const prMatch = playreadyRe.exec(rawText);
    if (prMatch?.[1]) {
      const safe = resolveSafe(prMatch[1]);
      if (safe) {
        licenseUrl = safe;
        system = "playready";
        addDetected("PlayReady");
      }
    }
  }
  if (!licenseUrl) {
    const fpMatch = fairplayRe.exec(rawText);
    if (fpMatch?.[1]) {
      const safe = resolveSafe(fpMatch[1]);
      if (safe) {
        licenseUrl = safe;
        system = "fairplay";
        addDetected("FairPlay");
      }
    }
  }
  if (!licenseUrl) {
    const genMatch = genericLicenseRe.exec(rawText);
    if (genMatch?.[1]) {
      const safe = resolveSafe(genMatch[1]);
      if (safe) {
        licenseUrl = safe;
        system = detectedSystems.includes("Widevine") ? "widevine" : detectedSystems.includes("PlayReady") ? "playready" : "auto";
      }
    }
  }
  const certMatch = certRe.exec(rawText);
  if (certMatch?.[1]) {
    certificateUrl = resolveSafe(certMatch[1]);
  }
  let clearKeys;
  const clearKeysObjMatch = /["']?clearKeys["']?\s*[:=]\s*\{([^}]{10,1200})\}/i.exec(rawText);
  if (clearKeysObjMatch?.[1]) {
    const pairRe = /["']([A-Za-z0-9+/_=-]{22,36})["']\s*[:=]\s*["']([A-Za-z0-9+/_=-]{22,36})["']/g;
    const ckMap = {};
    let pm;
    while ((pm = pairRe.exec(clearKeysObjMatch[1])) !== null) {
      const kid = normalizeDrmKeyToken(pm[1]);
      const key = normalizeDrmKeyToken(pm[2]);
      if (kid && key) ckMap[kid] = key;
    }
    if (Object.keys(ckMap).length > 0) {
      clearKeys = ckMap;
      if (!system) system = "clearkey";
      addDetected("ClearKey");
    }
  }
  if (!clearKeys) {
    const kidMatch = /["']?(?:keyId|kid|clearKeyId)["']?\s*[:=]\s*["']([A-Za-z0-9+/_=-]{22,36})["']/i.exec(rawText);
    const keyMatch = /["']?(?:key|clearKey|keyValue)["']?\s*[:=]\s*["']([A-Za-z0-9+/_=-]{22,36})["']/i.exec(rawText);
    if (kidMatch?.[1] && keyMatch?.[1]) {
      const kid = normalizeDrmKeyToken(kidMatch[1]);
      const key = normalizeDrmKeyToken(keyMatch[1]);
      if (kid && key) {
        clearKeys = { [kid]: key };
        if (!system) system = "clearkey";
        addDetected("ClearKey");
      }
    }
  }
  return sanitizeDrmConfig({
    system,
    licenseUrl: licenseUrl || void 0,
    certificateUrl: certificateUrl || void 0,
    clearKeys,
    detectedSystems: detectedSystems.length > 0 ? detectedSystems : void 0
  });
}

// src/utils/episodeOrganizer.ts
var SEASON_EPISODE_RE = /\bS(?:eason)?\s*0*(\d{1,2})\s*[.\-_xX:\s]*E(?:p(?:isode)?)?\s*0*(\d{1,4})\b/i;
var X_SEASON_EPISODE_RE = /(?:^|[^a-z0-9])0*(\d{1,2})[xX]0*(\d{1,4})(?:[^a-z0-9]|$)/;
var EXPLICIT_EPISODE_RE = /\b(?:episode|episodes|ep\.?|epsiode|part|pt\.?|chapter|ch\.?|epi\.?)\s*#?\s*0*(\d{1,4})\b/i;
var COMPACT_E_PREFIX_RE = /(?:^|[\s\-_|([])E0*(\d{1,4})(?:\b|$)/i;
var TRAILING_EP_NUM_RE = /^(.*?)\s*(?:[-–—:|#]+|\bep\.?)\s*0*(\d{1,4})(?:\s*(?:of\s*\d+|4k|2160p|1080p|720p|480p|hd|fhd|uhd|sub|dub|eng|tam|hin|hindi|tamil|malayalam|telugu|\.[a-z0-9]{2,4}))*\s*$/i;
var BARE_NUMBER_RE = /^0*(\d{1,4})$/;
var URL_SEASON_EP_RE = /(?:^|[\/_\-.?&=])s(?:eason)?[-_]?0*(\d{1,2})[-_.]?e(?:p(?:isode)?)?[-_]?0*(\d{1,4})(?:[\/_\-.?&#]|$)/i;
var URL_SEASON_PATH_RE = /\/season[-_]?0*(\d{1,2})\/(?:episode|ep|e)[-_]?0*(\d{1,4})(?:[\/.?#]|$)/i;
var URL_EPISODE_RE = /(?:\/(?:episode|ep|part|chapter)[-_.]?0*(\d{1,4})(?:[\/.?#-]|$)|[?&](?:ep|episode|e|part)=0*(\d{1,4})(?:&|$))/i;
var URL_SERIES_SLUG_RE = /\/(?:series|show|shows|tv|tv-shows|drama|anime|web-series|seasons?|watch|title|movie)\/([a-z0-9][a-z0-9_-]{1,80})(?:\/|$)/i;
var EPISODE_CONTEXT_HINT_RE = /\b(?:episode|episodes|ep-list|episode-list|season|seasons|series|show|anime|chapter|chapters|part|parts|playlist)\b/i;
var QUALITY_SUFFIX_STRIP_RE = /\b(?:2160p|4k|uhd|1440p|1080p|720p|480p|360p|240p|fhd|hd|sd|bluray|web-dl|webrip|hdtv|x264|x265|hevc|aac|esub|multi|dual\s*audio)\b/gi;
var PAGINATION_FALSE_POSITIVE_RE = /(?:[?&](?:page|paged|pg|p)=\d+|\/(?:page|pg|pages)[/-]?\d+(?:\/|$))/i;
function slugifySeriesKey(input) {
  return (input || "").toLowerCase().replace(/&/g, " and ").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 72);
}
function cleanSeriesTitleCandidate(raw) {
  return (raw || "").replace(/<[^>]*>/g, " ").replace(/\.[a-z0-9]{2,4}$/i, "").replace(SEASON_EPISODE_RE, " ").replace(X_SEASON_EPISODE_RE, " ").replace(EXPLICIT_EPISODE_RE, " ").replace(QUALITY_SUFFIX_STRIP_RE, " ").replace(/\b(?:season|series)\s*0*\d{1,2}\b/gi, " ").replace(/\(\s*\)|\[\s*\]/g, " ").replace(/^[\s\-–—:|/]+|[\s\-–—:|/]+$/g, "").replace(/\s+/g, " ").trim();
}
function deriveSeriesNameFromUrl(url) {
  if (!url) return "";
  try {
    const parsed = new URL(url, "https://placeholder.invalid");
    const slugMatch = URL_SERIES_SLUG_RE.exec(parsed.pathname);
    if (slugMatch && slugMatch[1]) {
      const cleaned = slugMatch[1].replace(/[-_](?:season|s)\d+.*$/i, "").replace(/[-_](?:episode|ep|e)\d+.*$/i, "").replace(/[-_]+/g, " ").trim();
      if (cleaned.length >= 2 && !/^\d+$/.test(cleaned)) {
        return cleaned.replace(/\b\w/g, (c) => c.toUpperCase());
      }
    }
    const parts = parsed.pathname.split("/").filter(Boolean);
    for (let i = parts.length - 1; i >= 0; i--) {
      const p = parts[i];
      if (!p || /^(?:watch|video|videos|play|episode|episodes|season|s\d+|ep?\d+|\d+)$/i.test(p)) continue;
      const cleaned = cleanSeriesTitleCandidate(p.replace(/[-_]+/g, " "));
      if (cleaned.length >= 2 && !/^\d+$/.test(cleaned)) {
        return cleaned.replace(/\b\w/g, (c) => c.toUpperCase());
      }
    }
  } catch {
  }
  return "";
}
function formatEpisodeBadgeLabel(seasonNumber, episodeNumber) {
  if (typeof episodeNumber === "number" && Number.isFinite(episodeNumber) && episodeNumber >= 0) {
    if (typeof seasonNumber === "number" && Number.isFinite(seasonNumber) && seasonNumber > 0) {
      return `S${seasonNumber} \xB7 Ep ${episodeNumber}`;
    }
    return `Episode ${episodeNumber}`;
  }
  if (typeof seasonNumber === "number" && Number.isFinite(seasonNumber) && seasonNumber > 0) {
    return `Season ${seasonNumber}`;
  }
  return void 0;
}
function parseEpisodeMetadata(title, url = "", contextText = "") {
  const safeTitle = (title || "").trim();
  const safeUrl = (url || "").trim();
  const safeContext = (contextText || "").trim();
  if (safeUrl && PAGINATION_FALSE_POSITIVE_RE.test(safeUrl) && !URL_EPISODE_RE.test(safeUrl) && !URL_SEASON_EP_RE.test(safeUrl)) {
    return { isEpisode: false };
  }
  let seasonNumber;
  let episodeNumber;
  let rawSeriesPart = "";
  const seTitle = SEASON_EPISODE_RE.exec(safeTitle);
  const xTitle = !seTitle ? X_SEASON_EPISODE_RE.exec(safeTitle) : null;
  const expTitle = !seTitle && !xTitle ? EXPLICIT_EPISODE_RE.exec(safeTitle) : null;
  const compTitle = !seTitle && !xTitle && !expTitle ? COMPACT_E_PREFIX_RE.exec(safeTitle) : null;
  if (seTitle) {
    seasonNumber = parseInt(seTitle[1], 10);
    episodeNumber = parseInt(seTitle[2], 10);
    rawSeriesPart = safeTitle.slice(0, seTitle.index);
  } else if (xTitle) {
    seasonNumber = parseInt(xTitle[1], 10);
    episodeNumber = parseInt(xTitle[2], 10);
    rawSeriesPart = safeTitle.slice(0, xTitle.index);
  } else if (expTitle) {
    episodeNumber = parseInt(expTitle[1], 10);
    rawSeriesPart = safeTitle.slice(0, expTitle.index);
    const seasonInTitle = /\bseason\s*0*(\d{1,2})\b/i.exec(safeTitle) || /\bseason\s*0*(\d{1,2})\b/i.exec(safeContext);
    if (seasonInTitle) seasonNumber = parseInt(seasonInTitle[1], 10);
  } else if (compTitle && (EPISODE_CONTEXT_HINT_RE.test(safeContext) || URL_EPISODE_RE.test(safeUrl) || safeTitle.slice(0, compTitle.index).trim().length >= 3)) {
    episodeNumber = parseInt(compTitle[1], 10);
    rawSeriesPart = safeTitle.slice(0, compTitle.index);
  }
  if (episodeNumber === void 0 && safeUrl) {
    const uSeasonPath = URL_SEASON_PATH_RE.exec(safeUrl);
    const uSeasonEp = !uSeasonPath ? URL_SEASON_EP_RE.exec(safeUrl) : null;
    const uEp = !uSeasonPath && !uSeasonEp ? URL_EPISODE_RE.exec(safeUrl) : null;
    if (uSeasonPath) {
      seasonNumber = seasonNumber ?? parseInt(uSeasonPath[1], 10);
      episodeNumber = parseInt(uSeasonPath[2], 10);
    } else if (uSeasonEp) {
      seasonNumber = seasonNumber ?? parseInt(uSeasonEp[1], 10);
      episodeNumber = parseInt(uSeasonEp[2], 10);
    } else if (uEp) {
      episodeNumber = parseInt(uEp[1] || uEp[2], 10);
    }
  }
  if (episodeNumber === void 0) {
    const hasEpContext = EPISODE_CONTEXT_HINT_RE.test(safeContext) || EPISODE_CONTEXT_HINT_RE.test(safeUrl);
    const bareMatch = BARE_NUMBER_RE.exec(safeTitle);
    if (bareMatch && hasEpContext) {
      const parsed = parseInt(bareMatch[1], 10);
      if (parsed > 0 && parsed <= 2e3) {
        episodeNumber = parsed;
      }
    } else if (hasEpContext) {
      const trailingMatch = TRAILING_EP_NUM_RE.exec(safeTitle);
      if (trailingMatch) {
        const parsed = parseInt(trailingMatch[2], 10);
        if (parsed > 0 && parsed < 1900) {
          episodeNumber = parsed;
          rawSeriesPart = trailingMatch[1];
        }
      }
    }
  }
  if (episodeNumber === void 0 && seasonNumber === void 0) {
    return { isEpisode: false };
  }
  let seriesTitle = cleanSeriesTitleCandidate(rawSeriesPart || safeTitle);
  if (!seriesTitle || /^(?:episode|ep|part|chapter|season|watch|stream|video|full)$/i.test(seriesTitle) || /^\d+$/.test(seriesTitle)) {
    const fromContext = cleanSeriesTitleCandidate(safeContext.replace(EPISODE_CONTEXT_HINT_RE, " "));
    const fromUrl = deriveSeriesNameFromUrl(safeUrl);
    seriesTitle = fromContext.length >= 2 ? fromContext : fromUrl || "Series";
  }
  const seriesKey = slugifySeriesKey(seriesTitle);
  return {
    isEpisode: true,
    seriesKey: seriesKey || void 0,
    seriesTitle: seriesTitle || void 0,
    seasonNumber,
    episodeNumber,
    episodeLabel: formatEpisodeBadgeLabel(seasonNumber, episodeNumber)
  };
}

// src/security/htmlSanitizer.ts
var VIDEO_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|m3u8|mpd|avi|flv)(?:[?#\/]|$)/i;
var AUDIO_EXT_RE = /\.(?:mp3|m4a|wav|aac|flac|opus)(?:[?#\/]|$)/i;
var OGG_EXT_RE = /\.ogg(?:[?#\/]|$)/i;
var ANY_MEDIA_EXT_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:[?#\/][^"'<>\s]*)?$/i;
var MEDIA_FILENAME_VALUE_RE = /\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:[?#]|$)/i;
var PREVIEW_VIDEO_EXT_RE = /\.(?:mp4|m4v|webm|mov|ogv)(?:[?#]|$)/i;
var PREVIEW_VIDEO_ATTRS = [
  "data-preview",
  "data-preview-url",
  "data-preview-mp4",
  "data-preview-webm",
  "data-video-preview",
  "data-hover-video",
  "data-trailer",
  "data-teaser",
  "data-clip",
  "data-src-mp4",
  "data-src-webm",
  "data-video-src",
  "data-video",
  "data-mp4",
  "data-mediabook",
  "data-webm"
];
var LAZY_IMG_ATTRS = [
  "data-src",
  "data-lazy-src",
  "data-lazy",
  "data-original",
  "data-thumb",
  "data-thumb-url",
  "data-thumbnail",
  "data-poster",
  "data-image",
  "data-image-src",
  "data-img",
  "data-src-webp",
  "data-hi-res",
  "data-highres",
  "data-full-src",
  "data-echo",
  "data-ll-src",
  "data-cfsrc",
  "data-url",
  "data-srcset",
  "srcset",
  "src",
  "data-bg",
  "data-bg-src",
  "data-background",
  "data-background-image",
  "data-lazy-background"
];
var PLACEHOLDER_IMG_RE = /^(?:data:|blob:)|(?:^|\/)(?:blank|spacer|transparent|pixel|loading|lazy|grey|gray|dummy|empty|spinner|loader)\.(?:gif|png|jpg|jpeg|webp|svg)|(?:placeholder[-_]?(?:img|thumb|poster)?\.(?:gif|png|jpg|jpeg|webp|svg)|no[-_]?image|default[-_]?thumb|1x1\.[a-z]{3,4})(?:[?#]|$)/i;
var SKIP_IMG_ASSET_RE = /\b(?:site[-_]?logo|header[-_]?logo|footer[-_]?logo|nav[-_]?logo|brand[-_]?logo|favicon|sprite|spacer|pixel|banner[-_]?ad|ad[-_]?banner|avatar)\b|(?:^|\/)(?:logo|favicon|brand|sprite|spacer|pixel)\.[a-z]{3,4}(?:[?#]|$)/i;
function isPlaceholderImageCandidate(raw) {
  if (!raw) return true;
  const trimmed = decodeHtmlEntities(raw).trim();
  if (!trimmed) return true;
  return PLACEHOLDER_IMG_RE.test(trimmed);
}
function firstSrcFromSrcset(raw) {
  const parts = raw.split(",");
  for (const part of parts) {
    const candidate = part.trim().split(/\s+/)[0]?.trim();
    if (candidate && !isPlaceholderImageCandidate(candidate)) {
      return candidate;
    }
  }
  return "";
}
function extractBackgroundImageUrl(attrsOrStyle) {
  const m = /background(?:-image)?\s*:\s*(?:[^;"']*?\b)?url\(\s*['"]?([^'")]+)['"]?\s*\)/i.exec(attrsOrStyle);
  const candidate = decodeHtmlEntities(m?.[1]?.trim() || "");
  return candidate && !isPlaceholderImageCandidate(candidate) ? candidate : "";
}
function extractBestImageCandidateFromAttrs(attrs) {
  if (!attrs) return "";
  for (const attr of LAZY_IMG_ATTRS) {
    const val = extractAttr(attrs, attr);
    if (!val) continue;
    const candidate = attr.includes("srcset") ? firstSrcFromSrcset(val) : decodeHtmlEntities(val).trim();
    if (candidate && !isPlaceholderImageCandidate(candidate)) {
      return candidate;
    }
  }
  const styleVal = extractAttr(attrs, "style");
  if (styleVal) {
    const bg = extractBackgroundImageUrl(styleVal);
    if (bg) return bg;
  }
  return "";
}
function extractBestImageFromSnippet(snippet, baseUrl) {
  if (!snippet) return { rawImg: "", imgAttrs: "", safeThumb: "" };
  const imgRe = /<img\b([^>]*)\/?>/gi;
  let m;
  while ((m = imgRe.exec(snippet)) !== null) {
    const attrs = m[1] || "";
    const candidate = extractBestImageCandidateFromAttrs(attrs);
    if (!candidate) continue;
    const clsAndSrc = `${extractAttr(attrs, "class") || ""} ${extractAttr(attrs, "id") || ""} ${candidate}`;
    if (SKIP_IMG_ASSET_RE.test(clsAndSrc)) continue;
    const resolved = resolveSafeHttpUrl(candidate, baseUrl);
    if (resolved) {
      return { rawImg: candidate, imgAttrs: attrs, safeThumb: resolved };
    }
  }
  const pictureSourceRe = /<source\b([^>]+)\/?>/gi;
  let ps;
  while ((ps = pictureSourceRe.exec(snippet)) !== null) {
    const attrs = ps[1] || "";
    const srcset = extractAttr(attrs, "data-srcset") || extractAttr(attrs, "srcset") || "";
    const candidate = firstSrcFromSrcset(srcset);
    if (candidate) {
      const resolved = resolveSafeHttpUrl(candidate, baseUrl);
      if (resolved) return { rawImg: candidate, imgAttrs: attrs, safeThumb: resolved };
    }
  }
  const bgHolderRe = /<[^>]+(?:data-bg(?:-src)?|data-background(?:-image)?|data-lazy-background|data-poster|data-thumb(?:-url)?|data-image(?:-src)?|data-img|background(?:-image)?\s*:)[^>]*>/gi;
  let bh;
  while ((bh = bgHolderRe.exec(snippet)) !== null) {
    const tag = bh[0];
    if (SKIP_IMG_ASSET_RE.test(tag)) continue;
    const candidate = extractBestImageCandidateFromAttrs(tag);
    if (candidate) {
      const resolved = resolveSafeHttpUrl(candidate, baseUrl);
      if (resolved) return { rawImg: candidate, imgAttrs: tag, safeThumb: resolved };
    }
  }
  const vidPosterRe = /<video\b([^>]+)>/gi;
  let vp;
  while ((vp = vidPosterRe.exec(snippet)) !== null) {
    const poster = extractAttr(vp[1], "poster") || extractAttr(vp[1], "data-poster");
    if (poster && !isPlaceholderImageCandidate(poster)) {
      const resolved = resolveSafeHttpUrl(poster, baseUrl);
      if (resolved) return { rawImg: poster, imgAttrs: vp[1], safeThumb: resolved };
    }
  }
  return { rawImg: "", imgAttrs: "", safeThumb: "" };
}
var PREVIEW_VIDEO_JSON_KEYS = [
  "previewUrl",
  "preview_url",
  "previewVideo",
  "preview_video",
  "previewVideoUrl",
  "preview_video_url",
  "trailerUrl",
  "trailer_url",
  "hoverVideo",
  "hover_video",
  "teaserUrl",
  "teaser_url",
  "sampleUrl",
  "sample_url",
  "clipUrl",
  "clip_url",
  "mediabook"
];
function isDirectPreviewVideoUrl(url) {
  if (!url || typeof url !== "string") return false;
  const trimmed = url.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    return PREVIEW_VIDEO_EXT_RE.test(parsed.pathname + parsed.search);
  } catch {
    return false;
  }
}
function pickBestPreviewVideoUrl(candidates, baseUrl) {
  let fallback;
  for (const raw of candidates) {
    if (!raw || typeof raw !== "string") continue;
    const resolved = resolveSafeHttpUrl(raw.trim(), baseUrl);
    if (!resolved || !isDirectPreviewVideoUrl(resolved)) continue;
    if (/\.mp4(?:[?#]|$)/i.test(resolved)) return resolved;
    if (!fallback) fallback = resolved;
  }
  return fallback;
}
function extractCardPreviewVideoUrl(anchorAttrs, imgAttrs, innerHtml, baseUrl, cardAttrs = "") {
  const candidates = [];
  for (const attr of PREVIEW_VIDEO_ATTRS) {
    candidates.push(extractAttr(anchorAttrs, attr));
    if (imgAttrs) candidates.push(extractAttr(imgAttrs, attr));
    if (cardAttrs) candidates.push(extractAttr(cardAttrs, attr));
  }
  const videoTagRe = /<video\b([^>]*)>([\s\S]*?)<\/video>|<video\b([^>]*)\/?>/gi;
  let vMatch;
  while ((vMatch = videoTagRe.exec(innerHtml)) !== null) {
    const vAttrs = vMatch[1] || vMatch[3] || "";
    const vInner = vMatch[2] || "";
    candidates.push(extractAttr(vAttrs, "src"), extractAttr(vAttrs, "data-src"));
    for (const attr of PREVIEW_VIDEO_ATTRS) {
      candidates.push(extractAttr(vAttrs, attr));
    }
    const sourceRe = /<source\b([^>]*)\/?>/gi;
    let sMatch;
    while ((sMatch = sourceRe.exec(vInner)) !== null) {
      candidates.push(extractAttr(sMatch[1], "src"), extractAttr(sMatch[1], "data-src"));
    }
  }
  return pickBestPreviewVideoUrl(candidates, baseUrl);
}
var NON_HTML_EXT_RE = /\.(?:css|js|mjs|cjs|json|xml|rss|atom|png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff|pdf|zip|rar|7z|tar|gz|bz2|xz|woff2?|ttf|eot|otf|exe|dmg|apk|msi|iso|srt|vtt|ass|doc|docx|xls|xlsx|ppt|pptx|txt|csv)(?:[?#]|$)/i;
var SKIP_PATH_RE = /(?:^|\/)(?:wp-admin|wp-includes|wp-json|xmlrpc\.php|feed|comments|login|logout|signin|signout|signup|register|auth|account|cart|checkout|privacy|terms|cookie|contact|faq|cdn-cgi|mailto:|tel:|javascript:)(?:\/|$|\?)/i;
var MEDIA_PAGE_HINT_RE = /\b(?:video|videos|watch|movie|movies|film|films|media|download|downloads|dl|get|fetch|file|files|mirror|mirrors|stream|streams|audio|music|track|tracks|song|songs|album|podcast|trailer|trailers|promo|episode|episodes|clip|clips|short|shorts|gallery|details|archive|archives|cinema|series|show|shows|play|player|reel|reels|tv|mv|mp4|mkv|webm|1080p|720p|480p|4k|uhd|full-movie|direct|free5|livetv|before-tv)\b/i;
var DOWNLOAD_LINK_HINT_RE = /(?:download|direct\s*link|mirror|\bmp4\b|\bmkv\b|\bwebm\b|\bmov\b|\bm3u8\b|\/dl(?:\/|\?|$)|\/download(?:\/|\?|$)|[?&](?:dl|download|file|video|media|get)=)/i;
var PAGINATION_URL_RE = /(?:[?&](?:page|p|pg|paged|page_?num|page_?no|pno|cur_?page|start|offset|from|pn|show)=\d+|\/(?:page|pages|pg|p)[/-]?\d+(?:\/|\.html?)?(?:$|\?)|\/index[-_]?\d+\.html?(?:$|\?)|[-_]page[-_]?\d+(?:\/|\.html?)?(?:$|\?))/i;
var PAGINATION_TEXT_RE = /^(?:(?:go\s+to\s+)?page\s*\d+(?:\s*(?:of|\/)\s*\d+)?|pg\.?\s*\d+|\d+\s*(?:of|\/)\s*\d+|(?:next|prev|previous)(?:\s+(?:page|posts|entries|videos|items|playlist|»|›|>))?|(?:older|newer)(?:\s+(?:posts|entries|videos|items|pages?))?|first(?:\s+page)?|last(?:\s+page)?|(?:load|show|view)\s+more(?:\s+(?:videos|items|posts|results))?|more\s+(?:videos|items|posts)|«\s*(?:prev|previous|older)?|(?:next|older|newer|\d+)\s*»|[«»‹›<>→←]+|\d{1,4})$/i;
var PAGINATION_SUFFIX_TEXT_RE = /(?:^|[\s\-|–—:(])(?:page|pg\.?)\s*#?\s*\d+(?:\s*(?:of|\/)\s*\d+)?\)?$/i;
var PAGINATION_CONTAINER_RE = /\b(?:pagination|pager|page-numbers|page-link|page-item|wp-pagenavi|nav-links|paginator|load-more|next-page|prev-page)\b/i;
var PAGINATION_BLOCK_OPEN_RE = /<(nav|ul|ol|div|section)\b([^>]*\b(?:pagination|pager|page-numbers|wp-pagenavi|nav-links|paginator|load-more|next-page|prev-page)\b[^>]*)>/gi;
var EPISODE_URL_RE = /(?:\/(?:episode|episodes|ep|s\d{1,2}e\d{1,4}|season-\d+|part-\d+|chapter-\d+)[-/]?\d*|[?&](?:ep|episode|e|part)=\d+)/i;
var EPISODE_LINK_TEXT_RE = /^(?:(?:episode|ep\.?|part|pt\.?|chapter|ch\.?)\s*#?\s*\d{1,4}|s\d{1,2}\s*[.\-_x:\s]*e\d{1,4}|e\d{1,4})$/i;
var EPISODE_CONTAINER_RE = /\b(?:episodes?|ep-list|episode-list|episode-grid|seasons?-list|chapter-list|playlist-episodes?)\b/i;
var EPISODE_BLOCK_OPEN_RE = /<(ul|ol|div|section|nav)\b([^>]*\b(?:episodes?|ep-list|episode-list|episode-grid|seasons?-list|chapter-list|playlist-episodes?)\b[^>]*)>/gi;
var ARCHIVE_INDEX_ROOT_RE = /^(?:\/[a-z]{2})?\/(?:categories|category|genres|genre|tags|tag|playlists|playlist|channels|channel|collections|collection|topics|catalog|catalogs|browse|explore|trending|popular|latest|newest|top-rated|most-viewed|most-popular|featured|all-videos|videos|movies|films|shows|tv-shows|serials|series|web-series|before-tv|sports|specials|originals|zee5-originals|free|free5|news|live-news|music|studios|networks|languages|kids|anime|shorts|live|live-tv|livetv|global|global\/channels|programs|all-programs|sparks|[a-z0-9-]+-programs)\/?$/i;
var OTT_DETAIL_PATH_RE = /(?:\/(?:details?|watch|play)\/[^/?#]+|\/0-\d+-[a-z0-9-]+(?:\/|$|\?))/i;
var CHANNEL_HUB_PATH_RE = /^(?:\/[a-z]{2})?\/(?:[a-z0-9-]+-tv|(?:tv|zee|colors|star|sony|sun|vijay|asianet|etv|gemini|udaya|kalaignar|polimer|jaya|disney|marvel|pixar|hbo|peacock|nat-geo|espn)-[a-z0-9-]+)(?:\/[a-z0-9-]+-(?:serials?|shows?|programs?|episodes?|videos?))?\/?$/i;
var VOTING_OR_POLL_RE = /(?:[-/](?:voting|vote|poll|polls)\/?$|\bvote\s*now\b)/i;
function sanitizeHtml(html) {
  if (!html || typeof html !== "string") return "";
  return html.replace(/<!--[\s\S]*?-->/g, "").replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, "").replace(/<style\b[^<]*(?:(?!<\/style>)<[^<]*)*<\/style>/gi, "").replace(/<iframe\b[^<]*(?:(?!<\/iframe>)<[^<]*)*<\/iframe>/gi, "").replace(/<object\b[^<]*(?:(?!<\/object>)<[^<]*)*<\/object>/gi, "").replace(/<embed\b[^>]*\/?>/gi, "").replace(/\s+on[a-z]+\s*=\s*(?:'[^']*'|"[^"]*"|[^\s>]+)/gi, "").replace(/(?:href|src|poster)\s*=\s*['"]?\s*(?:javascript:|vbscript:|data:text\/html|data:image\/svg\+xml)[^'">\s]*/gi, "");
}
function decodeHtmlEntities(input) {
  return input.replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
    const code = parseInt(hex, 16);
    return Number.isFinite(code) && code > 0 && code < 1114112 ? String.fromCodePoint(code) : "";
  }).replace(/&#(\d+);/g, (_m, dec) => {
    const code = parseInt(dec, 10);
    return Number.isFinite(code) && code > 0 && code < 1114112 ? String.fromCodePoint(code) : "";
  }).replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&apos;/g, "'").replace(/&nbsp;/g, " ").replace(/&raquo;/gi, "\xBB").replace(/&laquo;/gi, "\xAB").replace(/&rsaquo;/gi, "\u203A").replace(/&lsaquo;/gi, "\u2039").replace(/&rarr;/gi, "\u2192").replace(/&larr;/gi, "\u2190").replace(/&mdash;/gi, "\u2014").replace(/&ndash;/gi, "\u2013");
}
function cleanText(input, maxLen = 240) {
  return decodeHtmlEntities(input).replace(/<[^>]*>/g, " ").replace(/[\x00-\x1f\x7f]/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLen);
}
function resolveSafeHttpUrl(relativeUrl, baseUrl) {
  if (!relativeUrl || typeof relativeUrl !== "string") return "";
  const decoded = decodeHtmlEntities(relativeUrl).trim();
  if (!decoded || /[\x00-\x1f\x7f]/.test(decoded)) return "";
  if (/^(?:javascript|vbscript|data|file|ftp|blob):/i.test(decoded)) return "";
  try {
    const resolved = new URL(decoded, baseUrl);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      return "";
    }
    return resolved.toString();
  } catch {
    return "";
  }
}
function normalizeCrawlUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u.hash = "";
    stripTrackingQueryParams(u);
    u.searchParams.sort();
    if (u.pathname.length > 1 && u.pathname.endsWith("/")) {
      u.pathname = u.pathname.slice(0, -1);
    }
    return u.toString();
  } catch {
    return null;
  }
}
function normalizeDomain(hostname) {
  return hostname.toLowerCase().replace(/^www\./, "").replace(/\.+$/, "");
}
function parseIsoDuration(iso) {
  if (!iso || typeof iso !== "string") return 0;
  const match = /^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$/i.exec(iso.trim());
  if (!match) return 0;
  const days = parseInt(match[1] || "0", 10);
  const hours = parseInt(match[2] || "0", 10);
  const minutes = parseInt(match[3] || "0", 10);
  const seconds = parseFloat(match[4] || "0");
  return Math.round(days * 86400 + hours * 3600 + minutes * 60 + seconds);
}
function detectMediaType(url, hintText = "", explicitMime = "") {
  const lowerMime = explicitMime.toLowerCase();
  if (lowerMime.startsWith("video/")) return "video";
  if (lowerMime.startsWith("audio/")) return "audio";
  if (lowerMime.includes("mpegurl") || lowerMime.includes("dash+xml")) return "video";
  if (VIDEO_EXT_RE.test(url)) return "video";
  if (AUDIO_EXT_RE.test(url)) return "audio";
  if (OGG_EXT_RE.test(url)) {
    const context = `${url} ${hintText}`.toLowerCase();
    if (/(?:^|[^a-z0-9])(?:2160p|4k|1080p|720p|480p|400p|360p|240p|trailer|movie|film|video|teaser|clip|hd|uhd|stereo|3d)(?:[^a-z0-9]|$)/i.test(context)) {
      return "video";
    }
    return "audio";
  }
  return "video";
}
function detectResolution(text) {
  if (/(?:^|[^a-z0-9])(?:2160p|4k|uhd)(?:[^a-z0-9]|$)/i.test(text)) return "4K";
  if (/(?:^|[^a-z0-9])1440p(?:[^a-z0-9]|$)/i.test(text)) return "1440p";
  if (/(?:^|[^a-z0-9])1080p(?:[^a-z0-9]|$)/i.test(text)) return "1080p";
  if (/(?:^|[^a-z0-9])720p(?:[^a-z0-9]|$)/i.test(text)) return "720p";
  if (/(?:^|[^a-z0-9])480p(?:[^a-z0-9]|$)/i.test(text)) return "480p";
  if (/(?:^|[^a-z0-9])400p(?:[^a-z0-9]|$)/i.test(text)) return "400p";
  if (/(?:^|[^a-z0-9])360p(?:[^a-z0-9]|$)/i.test(text)) return "360p";
  if (/(?:^|[^a-z0-9])240p(?:[^a-z0-9]|$)/i.test(text)) return "240p";
  return void 0;
}
function safeDecode(input) {
  try {
    return decodeURIComponent(input);
  } catch {
    return input;
  }
}
function extractMediaFilenameFromUrl(url) {
  if (!url || typeof url !== "string") return "";
  try {
    const parsed = new URL(url, "https://placeholder.invalid");
    const pathParts = parsed.pathname.split("/").filter(Boolean);
    for (let i = pathParts.length - 1; i >= 0; i--) {
      const part = safeDecode(pathParts[i]);
      if (MEDIA_FILENAME_VALUE_RE.test(part)) return part;
    }
    for (const val of parsed.searchParams.values()) {
      const decoded = safeDecode(val);
      if (MEDIA_FILENAME_VALUE_RE.test(decoded)) {
        const tail = decoded.split(/[\\/]/).pop() || decoded;
        return tail.split(/[?#]/)[0];
      }
    }
  } catch {
  }
  const m = /([^\\/?#"'\s]+\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus))/i.exec(safeDecode(url));
  return m?.[1] || "";
}
function isDirectMediaUrl(url) {
  if (!url || typeof url !== "string") return false;
  if (ANY_MEDIA_EXT_RE.test(url)) return true;
  const lower = url.toLowerCase();
  if (/\.(?:mp4|m4v|webm|mov|mkv|ogv|ogg|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:[?#&\/]|$)/i.test(safeDecode(lower))) {
    if (!/\.(?:html?|php|asp|aspx|jsp)(?:[?#]|$)/i.test(url.split("?")[0])) {
      return true;
    }
  }
  return false;
}
function formatFileSize(bytes) {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return void 0;
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}
var MP4_EXT_RE = /\.mp4(?:[?#&\/]|$)/i;
var NON_MP4_DOWNLOAD_EXT_RE = /\.(?:m4v|mov|ogg|ogv|webm|mkv|avi|flv|wmv|mp3|m4a|wav|aac|flac|opus|zip|rar|7z|tar|gz|pdf|apk|exe|dmg|iso|msi|doc|docx)(?:[?#&\/]|$)/i;
function isMp4VideoUrlOrFile(url, contentType = "", detectedFilename = "") {
  const lowerType = (contentType || "").toLowerCase();
  if (lowerType.startsWith("audio/") || lowerType.includes("zip") || lowerType.includes("pdf") || lowerType.includes("android.package")) {
    return false;
  }
  if (detectedFilename) {
    if (MP4_EXT_RE.test(detectedFilename)) return true;
    if (NON_MP4_DOWNLOAD_EXT_RE.test(detectedFilename)) return false;
  }
  if (lowerType.startsWith("video/mp4")) return true;
  if (lowerType.startsWith("video/") && !lowerType.startsWith("video/mp4")) return false;
  const decodedFile = extractMediaFilenameFromUrl(url);
  if (decodedFile) {
    if (MP4_EXT_RE.test(decodedFile)) return true;
    if (NON_MP4_DOWNLOAD_EXT_RE.test(decodedFile)) return false;
  }
  const decodedUrl = safeDecode(url || "");
  if (MP4_EXT_RE.test(decodedUrl)) return true;
  if (NON_MP4_DOWNLOAD_EXT_RE.test(decodedUrl)) return false;
  return false;
}
var DOWNLOAD_SYMBOL_RE = /[⬇↓⇩⤓⇪⬳▼📥🔽⏬]|⬇️|&#8595;|&#x2193;|&#x2b07;|&darr;/i;
var DOWNLOAD_ICON_CLASS_RE = /\b(?:fa-download|fas-download|fa-cloud-download|fa-arrow-down|bi-download|bi-cloud-download|ri-download|icon-download|lucide-download|download-icon|download-btn|btn-download|dl-btn|dl-icon|ico-download|svg-download|arrow-down-to-line|file_download|cloud_download|download_for_offline|get_app|save_alt|data-download)\b|data-icon\s*=\s*["']?(?:download|file-download|cloud-download|arrow-down)/i;
var DOWNLOAD_ATTR_LABEL_RE = /(?:aria-label|title|alt|data-original-title)\s*=\s*["'][^"']*\b(?:download|save\s*video|save\s*mp4|direct\s*mp4|get\s*mp4)\b[^"']*["']/i;
function hasDownloadSymbolOrHint(rawHtmlSnippet = "", text = "", href = "") {
  if (DOWNLOAD_SYMBOL_RE.test(rawHtmlSnippet) || DOWNLOAD_SYMBOL_RE.test(text)) return true;
  if (DOWNLOAD_ICON_CLASS_RE.test(rawHtmlSnippet)) return true;
  if (DOWNLOAD_ATTR_LABEL_RE.test(rawHtmlSnippet)) return true;
  if (/\bdownload\b/i.test(rawHtmlSnippet) && /<a\b[^>]*\bdownload\b/i.test(rawHtmlSnippet)) return true;
  if (DOWNLOAD_LINK_HINT_RE.test(text) || DOWNLOAD_LINK_HINT_RE.test(href)) return true;
  return false;
}
var SKIP_CATALOG_TEXT_RE = /^(?:home|menu|login|log\s*in|sign\s*in|sign\s*up|register|about|about\s*us|contact|contact\s*us|privacy|privacy\s*policy|terms|dmca|faq|help|support|search|categories|genres|tags|playlists?|channels?|next|prev|previous|more|load\s*more|view\s*all|see\s*all|show\s*all|watch\s*all|explore\s*all|all\s*categories|all\s*videos|page\s*\d+|\d+|skip\s*to\s*content|cookie\s*policy|copyright|rss|feed|sitemap|back|close|share|follow|subscribe)$/i;
var CATEGORY_URL_SEGMENT_RE = /\/(?:category|categories|cat|genre|genres|tag|tags|section|sections|browse|explore|collection|collections|language|languages|lang|langs|topic|topics|channel|channels|studio|studios|network|networks|hub|hubs|sport|sports|specials|originals|shows|tv-shows|web-series|before-tv|serials|free|free5|news|music|live-tv|livetv|global|playlist|playlists|pl|catalog|list|album|albums|video-category|movies-genre|c|g)\/([^/?#]+)/i;
var NON_CATEGORY_SEGMENT_RE = /^(?:details?|watch|play|player|video|videos|episode|episodes|ep|trailer|promo|all)$/i;
var CATEGORY_QUERY_KEYS = ["cat", "category", "genre", "playlist", "list", "tag", "channel", "collection", "album", "series", "type", "lang", "language", "hub", "studio", "network", "sport"];
var CATEGORY_NAV_CLASS_RE = /\b(?:nav|menu|cat|cats|cat-list|category|categories|genre|genres|genre-list|playlist|playlists|channel|channels|studios?|networks?|languages?|hubs?|collections|sidebar|filter|topics|sections|dropdown|sub-menu|browse|explore|pills|tabs|rail|carousel|verticals?|free)\b/i;
var SKIP_HEADING_SECTION_RE = /^(?:comments?|recent\s+comments?|leave\s+a\s+(?:reply|comment)|archives?|meta|search|share(?:\s+this)?|follow\s*us|subscribe|newsletter|navigation|menu|footer|copyright|tags?|categories|related\s+links?|pages|links|blogroll|calendar|recent\s+posts|about(?:\s+us)?|contact(?:\s+us)?|sponsor(?:ed|s)?|advertisements?|ads?|licensed\s+as|license|credits|posted\s+in|uncategorized|view\s+all|see\s+all|show\s+all)$/i;
var CATEGORY_PAGINATION_RE = /\b(?:newer|older|previous|prev|next)\s+(?:entries|posts|page|pages|videos|items)\b/i;
var CARD_CONTAINER_OPEN_RE = /<(article|li|figure|section|tr|div)\b([^>]*)>/gi;
var CARD_CONTAINER_CLASS_RE = /\b(?:card|item|video|movie|film|clip|post|thumb|thumbnail|tile|box|media|entry|episode|grid-item|playlist-item|reel|poster|showcase|listing|cell|vid|vod|series|gallery-item|swiper-slide|col(?:-\w+)*)\b/i;
function slugifyCategory(name) {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
}
function toTitleCase(input) {
  return input.replace(/[-_]+/g, " ").replace(/\s+/g, " ").trim().replace(/\b\w/g, (c) => c.toUpperCase());
}
function normalizeCategoryName(raw) {
  if (!raw || typeof raw !== "string") return "";
  const cleanedRaw = cleanText(raw, 80);
  if (/:\s*$/.test(cleanedRaw)) return "";
  let name = cleanedRaw.replace(/^(?:permanent\s+link\s+to|permalink\s+to|view\s+all\s+(?:posts|videos|items)\s+in|browse|explore|category:|genre:|playlist:)\s+/i, "").replace(/\s+(?:view\s*all|see\s*all|show\s*all|watch\s*all|more\s*»?|»|→)$/i, "").replace(/\s*[\(\[]\s*\d[\d,\s]*[\)\]]\s*$/g, "").replace(/^[«‹<←•|]+\s*/g, "").replace(/\s*[»›>→•|]+$/g, "").replace(/\s+/g, " ").trim();
  if (!name || name.length < 2 || name.length > 48) return "";
  if (/^\d+$/.test(name)) return "";
  if (SKIP_CATALOG_TEXT_RE.test(name)) return "";
  if (SKIP_HEADING_SECTION_RE.test(name)) return "";
  if (PAGINATION_TEXT_RE.test(name)) return "";
  if (CATEGORY_PAGINATION_RE.test(name)) return "";
  const SKIP_NOISE_CATEGORY_RE = /^(?:index|filter|sort|sort\s*by|select|choose|options?|menu|all\s*genres?|random)$/i;
  if (SKIP_NOISE_CATEGORY_RE.test(name)) return "";
  return name;
}
function inferCategoryFromUrl(url) {
  if (!url) return void 0;
  try {
    const parsed = new URL(url);
    if (OTT_DETAIL_PATH_RE.test(parsed.pathname)) return void 0;
    const match = CATEGORY_URL_SEGMENT_RE.exec(parsed.pathname);
    if (match && match[1]) {
      const decoded = safeDecode(match[1]);
      if (decoded && !/^\d+$/.test(decoded) && !NON_CATEGORY_SEGMENT_RE.test(decoded) && decoded.length >= 2) {
        const pretty = normalizeCategoryName(toTitleCase(decoded));
        if (pretty) return pretty;
      }
    }
    for (const qKey of CATEGORY_QUERY_KEYS) {
      const rawVal = parsed.searchParams.get(qKey);
      if (!rawVal) continue;
      const decoded = safeDecode(rawVal).trim();
      if (!decoded || /^\d+$/.test(decoded) || decoded.length < 2 || decoded.length > 48) continue;
      const pretty = normalizeCategoryName(toTitleCase(decoded));
      if (pretty) return pretty;
    }
    return void 0;
  } catch {
    return void 0;
  }
}
function isCategoryOrPlaylistUrl(parsed) {
  if (OTT_DETAIL_PATH_RE.test(parsed.pathname)) return false;
  const segMatch = CATEGORY_URL_SEGMENT_RE.exec(parsed.pathname);
  if (segMatch && segMatch[1] && !NON_CATEGORY_SEGMENT_RE.test(safeDecode(segMatch[1]))) {
    return true;
  }
  for (const qKey of CATEGORY_QUERY_KEYS) {
    const val = parsed.searchParams.get(qKey);
    if (val && val.trim().length >= 2 && !/^\d+$/.test(val.trim())) return true;
  }
  return false;
}
function isTrailingNumericPageSegment(parsed, baseUrl) {
  const m = /^(.*)\/(\d{1,3})\/?$/.exec(parsed.pathname);
  if (!m) return false;
  const prefixPath = m[1] || "/";
  if (baseUrl) {
    try {
      const b = new URL(baseUrl);
      const bPrefix = b.pathname.replace(/\/(?:\d{1,3}\/)?$/, "") || "/";
      if (prefixPath === bPrefix) return true;
    } catch {
    }
  }
  return /^\/(?:category|categories|genre|genres|tag|tags|playlist|playlists|videos|movies|latest|popular|trending|page)/i.test(
    prefixPath
  );
}
function classifyExtractedLink(rawUrl, options = {}) {
  if (!rawUrl || typeof rawUrl !== "string") return "other";
  if (isDirectMediaUrl(rawUrl)) return "play-link";
  let parsed;
  try {
    parsed = new URL(rawUrl, options.baseUrl || "https://placeholder.invalid");
  } catch {
    return "other";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "other";
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const relLower = (options.relAttr || "").toLowerCase();
  const textClean = cleanText(options.linkText || "", 120);
  const anchorClassAndId = options.anchorAttrs ? `${extractAttr(options.anchorAttrs, "class") || ""} ${extractAttr(options.anchorAttrs, "id") || ""}` : "";
  const attrsAndContainer = `${anchorClassAndId} ${options.containerAttrs || ""}`;
  const hasEpisodeSignal = EPISODE_URL_RE.test(pathAndQuery) || EPISODE_LINK_TEXT_RE.test(textClean) || EPISODE_CONTAINER_RE.test(attrsAndContainer) && /^\d{1,4}$/.test(textClean);
  if (/\b(?:next|prev|previous)\b/.test(relLower) || PAGINATION_URL_RE.test(pathAndQuery) || PAGINATION_CONTAINER_RE.test(attrsAndContainer) || !hasEpisodeSignal && PAGINATION_TEXT_RE.test(textClean) || PAGINATION_SUFFIX_TEXT_RE.test(textClean) || CATEGORY_PAGINATION_RE.test(textClean) || !hasEpisodeSignal && isTrailingNumericPageSegment(parsed, options.baseUrl) && (!textClean || PAGINATION_TEXT_RE.test(textClean) || PAGINATION_SUFFIX_TEXT_RE.test(textClean) || textClean.length <= 24)) {
    return "page-link";
  }
  if ((hasEpisodeSignal || OTT_DETAIL_PATH_RE.test(parsed.pathname)) && !ARCHIVE_INDEX_ROOT_RE.test(parsed.pathname)) {
    return "video-title";
  }
  if (/\b(?:tag|category)\b/.test(relLower) || /\b(?:cat-link|category-link|genre-link|tag-link|playlist-link|channel-link)\b/i.test(attrsAndContainer) || isCategoryOrPlaylistUrl(parsed) || ARCHIVE_INDEX_ROOT_RE.test(parsed.pathname) || !options.hasCardMedia && CHANNEL_HUB_PATH_RE.test(parsed.pathname)) {
    return "category-link";
  }
  if (!options.hasCardMedia && VOTING_OR_POLL_RE.test(`${pathAndQuery} ${textClean}`)) {
    return "other";
  }
  const hasExplicitDownloadSignal = hasDownloadSymbolOrHint(
    options.rawSnippet || options.anchorAttrs || "",
    options.hasCardMedia ? "" : textClean,
    pathAndQuery
  );
  if (hasExplicitDownloadSignal) {
    return "play-link";
  }
  if (!SKIP_PATH_RE.test(pathAndQuery) && !NON_HTML_EXT_RE.test(parsed.pathname) && (options.hasCardMedia || MEDIA_PAGE_HINT_RE.test(pathAndQuery))) {
    return "video-title";
  }
  return "other";
}
function extractSiteCategories(rawHtml, baseUrl, maxCategories = 0) {
  const effectiveMaxCategories = maxCategories <= 0 || !Number.isFinite(maxCategories) ? Infinity : Math.floor(maxCategories);
  const categories = [];
  if (!rawHtml || typeof rawHtml !== "string") return categories;
  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, baseUrl);
  let baseDomain = "";
  let baseNorm = "";
  try {
    const parsedBase = new URL(baseUrl);
    baseDomain = normalizeDomain(parsedBase.hostname);
    baseNorm = normalizeCrawlUrl(parsedBase.toString()) || "";
  } catch {
    return categories;
  }
  const seenSlugs = /* @__PURE__ */ new Set();
  const seenUrls = /* @__PURE__ */ new Set();
  const addCategory = (rawName, targetUrl, source) => {
    if (categories.length >= effectiveMaxCategories) return;
    const name = normalizeCategoryName(rawName);
    if (!name) return;
    const slug = slugifyCategory(name);
    if (!slug || seenSlugs.has(slug)) return;
    const safeUrl = resolveSafeHttpUrl(targetUrl, effectiveBase);
    if (!safeUrl) return;
    const normUrl = normalizeCrawlUrl(safeUrl);
    if (normUrl && seenUrls.has(normUrl)) return;
    try {
      const parsed = new URL(safeUrl);
      if (normalizeDomain(parsed.hostname) !== baseDomain) return;
      if (isDirectMediaUrl(safeUrl) || NON_HTML_EXT_RE.test(parsed.pathname) || SKIP_PATH_RE.test(parsed.pathname + parsed.search)) return;
    } catch {
      return;
    }
    seenSlugs.add(slug);
    if (normUrl) seenUrls.add(normUrl);
    categories.push({
      id: `cat-${slug}`,
      name,
      slug,
      url: safeUrl,
      itemCount: 0,
      source
    });
  };
  const jsonLdRe = /<script\b[^>]*type=["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let jMatch;
  let jsonCount = 0;
  while ((jMatch = jsonLdRe.exec(rawHtml)) !== null && jsonCount < 10 && categories.length < effectiveMaxCategories) {
    jsonCount++;
    try {
      const parsed = JSON.parse((jMatch[1] || "").trim());
      const visitList = (node, depth = 0) => {
        if (!node || depth > 5 || categories.length >= effectiveMaxCategories) return;
        if (Array.isArray(node)) {
          for (const el of node.slice(0, 30)) visitList(el, depth + 1);
          return;
        }
        if (typeof node !== "object") return;
        const obj = node;
        const rawType = Array.isArray(obj["@type"]) ? obj["@type"].join(" ") : String(obj["@type"] || "");
        if (/\b(?:ItemList|MusicPlaylist|VideoGallery|CollectionPage|Series)\b/i.test(rawType)) {
          const listName = typeof obj.name === "string" ? obj.name : "";
          const listUrl = typeof obj.url === "string" ? obj.url : "";
          if (listName && listUrl) {
            addCategory(listName, listUrl, "url");
          }
        }
        if (/\bListItem\b/i.test(rawType)) {
          const itemObj = obj.item && typeof obj.item === "object" ? obj.item : void 0;
          const itemName = (typeof obj.name === "string" ? obj.name : "") || (typeof itemObj?.name === "string" ? itemObj.name : "");
          const itemUrl = (typeof obj.url === "string" ? obj.url : "") || (typeof itemObj?.["@id"] === "string" ? itemObj["@id"] : "");
          if (itemName && itemUrl) {
            try {
              const p = new URL(resolveSafeHttpUrl(itemUrl, effectiveBase));
              if (isCategoryOrPlaylistUrl(p)) addCategory(itemName, p.toString(), "url");
            } catch {
            }
          }
        }
        if (obj["@graph"]) visitList(obj["@graph"], depth + 1);
        if (obj.itemListElement) visitList(obj.itemListElement, depth + 1);
        if (obj.mainEntity) visitList(obj.mainEntity, depth + 1);
      };
      visitList(parsed);
    } catch {
    }
  }
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch;
  while ((aMatch = anchorRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const attrs = aMatch[1] || "";
    const inner = aMatch[2] || "";
    const href = extractAttr(attrs, "href");
    if (!href || href.startsWith("#") || TEMPLATE_OR_INVALID_LINK_RE.test(href)) continue;
    const resolved = resolveSafeHttpUrl(href, effectiveBase);
    if (!resolved) continue;
    const fetchUrl = buildCleanFetchUrl(resolved);
    if (!fetchUrl) continue;
    const norm = normalizeCrawlUrl(fetchUrl);
    if (!norm || norm === baseNorm) continue;
    try {
      const p = new URL(fetchUrl);
      if (normalizeDomain(p.hostname) !== baseDomain) continue;
      if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(p.pathname) || SKIP_PATH_RE.test(p.pathname + p.search)) continue;
      if (PAGINATION_URL_RE.test(`${p.pathname}${p.search}`.toLowerCase())) continue;
      if (isCategoryOrPlaylistUrl(p)) {
        const rawText = cleanText(inner, 80);
        const inferred = inferCategoryFromUrl(fetchUrl) || "";
        const label = normalizeCategoryName(rawText) ? rawText : inferred;
        addCategory(label, fetchUrl, "url");
      }
    } catch {
    }
  }
  const navContainerRe = /<(nav|aside|ul|div)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  let nMatch;
  while ((nMatch = navContainerRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const tag = nMatch[1].toLowerCase();
    const attrs = nMatch[2] || "";
    const body = nMatch[3] || "";
    const clsAndId = `${extractAttr(attrs, "class") || ""} ${extractAttr(attrs, "id") || ""} ${extractAttr(attrs, "aria-label") || ""}`;
    if (tag !== "nav" && tag !== "aside" && !CATEGORY_NAV_CLASS_RE.test(clsAndId)) continue;
    if (body.length > 25e3) continue;
    const innerAnchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
    let iaMatch;
    while ((iaMatch = innerAnchorRe.exec(body)) !== null && categories.length < effectiveMaxCategories) {
      const aAttrs = iaMatch[1] || "";
      const aInner = iaMatch[2] || "";
      if (/<img\b|<h[1-5]\b/i.test(aInner)) continue;
      const href = extractAttr(aAttrs, "href");
      if (!href || href.startsWith("#") || TEMPLATE_OR_INVALID_LINK_RE.test(href)) continue;
      const resolved = resolveSafeHttpUrl(href, effectiveBase);
      if (!resolved) continue;
      const fetchUrl = buildCleanFetchUrl(resolved);
      if (!fetchUrl) continue;
      const norm = normalizeCrawlUrl(fetchUrl);
      if (!norm || norm === baseNorm) continue;
      try {
        const p = new URL(fetchUrl);
        if (normalizeDomain(p.hostname) !== baseDomain) continue;
        if (PAGINATION_URL_RE.test(`${p.pathname}${p.search}`.toLowerCase())) continue;
        if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(p.pathname) || SKIP_PATH_RE.test(p.pathname + p.search)) continue;
        if (/^\/\d{4}\/\d{2}\//.test(p.pathname)) continue;
        const label = cleanText(aInner, 50);
        if (!label || label.split(/\s+/).length > 4) continue;
        addCategory(label, fetchUrl, "nav");
      } catch {
      }
    }
  }
  const selectRe = /<select\b([^>]*)>([\s\S]*?)<\/select>/gi;
  let selMatch;
  while ((selMatch = selectRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const selAttrs = `${extractAttr(selMatch[1], "name") || ""} ${extractAttr(selMatch[1], "id") || ""} ${extractAttr(selMatch[1], "class") || ""} ${extractAttr(selMatch[1], "aria-label") || ""}`;
    const isCatSelect = /\b(?:cat|category|categories|genre|playlist|channel|filter|archive|sort)\b/i.test(selAttrs);
    const optionRe = /<option\b([^>]*)>([\s\S]*?)<\/option>/gi;
    let optMatch;
    while ((optMatch = optionRe.exec(selMatch[2])) !== null && categories.length < effectiveMaxCategories) {
      const val = extractAttr(optMatch[1], "value");
      if (!val || val.startsWith("#") || val === "-1" || val === "0") continue;
      const resolved = resolveSafeHttpUrl(val, effectiveBase);
      if (!resolved) continue;
      try {
        const p = new URL(resolved);
        if (normalizeDomain(p.hostname) !== baseDomain) continue;
        if (isCatSelect || isCategoryOrPlaylistUrl(p)) {
          const label = cleanText(optMatch[2], 50) || inferCategoryFromUrl(resolved) || "";
          addCategory(label, resolved, isCategoryOrPlaylistUrl(p) ? "url" : "nav");
        }
      } catch {
      }
    }
  }
  const headingWithLinkRe = /<h([2-4])\b[^>]*>([\s\S]*?)<\/h\1>(?:\s*<a\b([^>]+)>([\s\S]*?)<\/a>)?/gi;
  let hMatch;
  while ((hMatch = headingWithLinkRe.exec(sanitized)) !== null && categories.length < effectiveMaxCategories) {
    const hInner = hMatch[2] || "";
    const inlineAnchor = /<a\b([^>]+)>([\s\S]*?)<\/a>/i.exec(hInner);
    const rawHref = inlineAnchor ? extractAttr(inlineAnchor[1], "href") : hMatch[3] ? extractAttr(hMatch[3], "href") : void 0;
    if (!rawHref || rawHref.startsWith("#")) continue;
    const resolved = resolveSafeHttpUrl(rawHref, effectiveBase);
    if (!resolved) continue;
    try {
      const p = new URL(resolved);
      if (normalizeDomain(p.hostname) !== baseDomain) continue;
      if (isDirectMediaUrl(resolved) || NON_HTML_EXT_RE.test(p.pathname) || SKIP_PATH_RE.test(p.pathname + p.search)) continue;
      if (isCategoryOrPlaylistUrl(p) || hMatch[4] && /\b(?:view\s*all|see\s*all|more|all)\b/i.test(cleanText(hMatch[4], 40))) {
        const headingText = hInner.replace(/<a\b[^>]*>[\s\S]*?<\/a>/gi, (m) => {
          const linkText = cleanText(m, 60);
          return /\b(?:view\s*all|see\s*all|show\s*all|more)\b/i.test(linkText) ? "" : ` ${linkText} `;
        });
        const label = normalizeCategoryName(headingText) || inferCategoryFromUrl(resolved) || "";
        if (label) addCategory(label, resolved, "url");
      }
    } catch {
    }
  }
  const selfCat = inferCategoryFromUrl(baseUrl);
  if (selfCat) {
    addCategory(selfCat, baseUrl, "url");
  }
  return categories;
}
function isInsideIgnoredChrome(pos, ignoredRanges) {
  for (const [start, end] of ignoredRanges) {
    if (pos >= start && pos <= end) return true;
  }
  return false;
}
function findBalancedTagEnd(html, openTagEndPos, tagName, maxLookahead = 2800) {
  const limit = Math.min(html.length, openTagEndPos + maxLookahead);
  const tokenRe = new RegExp(`<(\\/)?${tagName}\\b`, "gi");
  tokenRe.lastIndex = openTagEndPos;
  let depth = 1;
  let m;
  while ((m = tokenRe.exec(html)) !== null && m.index < limit) {
    if (m[1]) {
      depth--;
      if (depth === 0) return m.index;
    } else {
      depth++;
    }
  }
  return limit;
}
function extractNearestCardContext(sanitizedHtml, anchorIndex, anchorLen) {
  const windowStart = Math.max(0, anchorIndex - 1400);
  const before = sanitizedHtml.slice(windowStart, anchorIndex);
  const candidates = [];
  CARD_CONTAINER_OPEN_RE.lastIndex = 0;
  let m;
  while ((m = CARD_CONTAINER_OPEN_RE.exec(before)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = m[2] || "";
    const matchedClass = tag === "article" || tag === "li" || tag === "figure" || tag === "tr" || CARD_CONTAINER_CLASS_RE.test(attrs);
    candidates.push({
      openPos: windowStart + m.index,
      openTagEnd: windowStart + m.index + m[0].length,
      tag,
      attrs,
      matchedClass
    });
  }
  const ordered = [
    ...candidates.filter((c) => c.matchedClass).reverse(),
    ...candidates.filter((c) => !c.matchedClass && c.tag === "div").reverse()
  ];
  let fallbackCandidate = null;
  for (const cand of ordered) {
    const endPos = findBalancedTagEnd(sanitizedHtml, cand.openTagEnd, cand.tag, 2800);
    if (endPos < anchorIndex + anchorLen) continue;
    const slice = sanitizedHtml.slice(cand.openPos, endPos);
    if (slice.length > 2800) continue;
    const hrefSet = /* @__PURE__ */ new Set();
    const hrefScan = /href\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
    let hm;
    let tooMany = false;
    while ((hm = hrefScan.exec(slice)) !== null) {
      const h = (hm[1] || hm[2] || "").trim().split("#")[0];
      if (h && !h.startsWith("#") && !CATEGORY_URL_SEGMENT_RE.test(h)) {
        hrefSet.add(h);
        if (hrefSet.size > 2) {
          tooMany = true;
          break;
        }
      }
    }
    if (tooMany) continue;
    if (!fallbackCandidate) {
      fallbackCandidate = { snippet: slice, containerAttrs: cand.attrs };
    }
    if (/<(?:img|picture|video|source)\b|background(?:-image)?\s*:|data-bg/i.test(slice)) {
      return { snippet: slice, containerAttrs: cand.attrs };
    }
  }
  return fallbackCandidate || { snippet: "", containerAttrs: "" };
}
function collectStructuredCatalogMediaHints(rawHtml, effectiveBase) {
  const map = /* @__PURE__ */ new Map();
  if (!rawHtml) return map;
  const recordHint = (rawUrl, thumbVal, durVal, previewVal) => {
    if (typeof rawUrl !== "string" || !rawUrl.trim()) return;
    const safeUrl = resolveSafeHttpUrl(rawUrl, effectiveBase);
    if (!safeUrl) return;
    const norm = normalizeCrawlUrl(safeUrl);
    if (!norm) return;
    const rawThumb = extractThumbnailValue(thumbVal);
    const safeThumb = rawThumb && !isPlaceholderImageCandidate(rawThumb) ? resolveSafeHttpUrl(rawThumb, effectiveBase) : "";
    const dur = parseDurationValue(durVal);
    const prevRaw = typeof previewVal === "string" ? previewVal : "";
    const safePrev = prevRaw && isDirectPreviewVideoUrl(resolveSafeHttpUrl(prevRaw, effectiveBase)) ? resolveSafeHttpUrl(prevRaw, effectiveBase) : void 0;
    if (!safeThumb && !dur && !safePrev) return;
    const existing = map.get(norm) || {};
    map.set(norm, {
      thumbnail: existing.thumbnail || safeThumb || void 0,
      previewVideoUrl: existing.previewVideoUrl || safePrev,
      duration: existing.duration || dur
    });
  };
  const jsonLdRe = /<script\b[^>]*type=["']?application\/(?:ld\+)?json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let jm;
  let count = 0;
  while ((jm = jsonLdRe.exec(rawHtml)) !== null && count < 15) {
    count++;
    const body = jm[1]?.trim();
    if (!body || body.length > 35e4) continue;
    try {
      const parsed = JSON.parse(body);
      const walk = (node, depth = 0) => {
        if (!node || depth > 7) return;
        if (Array.isArray(node)) {
          for (const el of node.slice(0, 120)) walk(el, depth + 1);
          return;
        }
        if (typeof node !== "object") return;
        const obj = node;
        const targetUrl = obj.url ?? obj["@id"] ?? obj.link ?? obj.href ?? obj.detailUrl;
        const thumb = obj.thumbnailUrl ?? obj.thumbnail ?? obj.poster ?? obj.posterUrl ?? obj.image ?? obj.cover;
        if (typeof targetUrl === "string" && thumb) {
          recordHint(targetUrl, thumb, obj.duration ?? obj.durationSeconds, obj.previewUrl ?? obj.previewVideoUrl);
        }
        for (const v of Object.values(obj).slice(0, 60)) {
          if (v && typeof v === "object") walk(v, depth + 1);
        }
      };
      walk(parsed);
    } catch {
    }
  }
  return map;
}
function extractPageVisualMetadata(rawHtml, baseUrl) {
  if (!rawHtml || typeof rawHtml !== "string") return {};
  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, baseUrl);
  const linkImageSrcMatch = /<link\b[^>]+rel\s*=\s*["']?image_src["']?[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(sanitized);
  const rawThumb = extractMetaContent(sanitized, "og:image:secure_url") || extractMetaContent(sanitized, "og:image") || extractMetaContent(sanitized, "twitter:image:src") || extractMetaContent(sanitized, "twitter:image") || linkImageSrcMatch?.[1] || linkImageSrcMatch?.[2] || "";
  let thumbnail = rawThumb && !isPlaceholderImageCandidate(rawThumb) ? resolveSafeHttpUrl(rawThumb, effectiveBase) : "";
  if (!thumbnail || SKIP_IMG_ASSET_RE.test(thumbnail)) {
    const vidPosterMatch = /<video\b[^>]+(?:poster|data-poster)\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(sanitized);
    const vidPosterRaw = vidPosterMatch?.[1] ?? vidPosterMatch?.[2] ?? "";
    if (vidPosterRaw && !isPlaceholderImageCandidate(vidPosterRaw)) {
      const safePoster = resolveSafeHttpUrl(vidPosterRaw, effectiveBase);
      if (safePoster) thumbnail = safePoster;
    }
  }
  if (!thumbnail || SKIP_IMG_ASSET_RE.test(thumbnail)) {
    const heroImg = extractBestImageFromSnippet(sanitized.slice(0, 6e4), effectiveBase);
    if (heroImg.safeThumb) thumbnail = heroImg.safeThumb;
  }
  const description = cleanText(
    extractMetaContent(sanitized, "og:description") || extractMetaContent(sanitized, "description") || extractMetaContent(sanitized, "twitter:description"),
    400
  );
  const ogTitle = cleanText(extractMetaContent(sanitized, "og:title"), 160);
  const ogSiteName = cleanText(extractMetaContent(sanitized, "og:site_name"), 80);
  const h1Text = cleanText(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(sanitized)?.[1] || "", 160);
  const docTitleText = cleanText(/<title[^>]*>([\s\S]*?)<\/title>/i.exec(sanitized)?.[1] || "", 160);
  const ogTitleIsBrandOnly = Boolean(ogTitle) && (ogSiteName && ogTitle.toLowerCase() === ogSiteName.toLowerCase() || ogTitle.length <= 18 && !/\s/.test(ogTitle));
  const title = (ogTitleIsBrandOnly ? h1Text || docTitleText || ogTitle : "") || ogTitle || h1Text || docTitleText;
  const previewAttrCandidates = [
    extractMetaContent(sanitized, "og:video:secure_url"),
    extractMetaContent(sanitized, "og:video:url"),
    extractMetaContent(sanitized, "og:video"),
    extractMetaContent(sanitized, "twitter:player:stream")
  ];
  const previewScope = sanitized.slice(0, 8e4);
  const attrPreviewRe = /\b(?:data-preview(?:-video|-url)?|data-trailer|data-hover-video|data-video-preview|data-webm)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  let apMatch;
  while ((apMatch = attrPreviewRe.exec(previewScope)) !== null) {
    previewAttrCandidates.push(apMatch[1] ?? apMatch[2]);
  }
  const previewVideoUrl = extractCardPreviewVideoUrl("", "", previewScope, effectiveBase, "") || pickBestPreviewVideoUrl(previewAttrCandidates, effectiveBase);
  return {
    thumbnail: thumbnail && !SKIP_IMG_ASSET_RE.test(thumbnail) ? thumbnail : void 0,
    previewVideoUrl: previewVideoUrl || void 0,
    description: description || void 0,
    title: title || void 0
  };
}
function extractCatalogContentItems(rawHtml, baseUrl, maxItems = 120) {
  const results = [];
  if (!rawHtml || typeof rawHtml !== "string") return results;
  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, baseUrl);
  let baseDomain = "";
  let basePathNorm = "";
  try {
    const parsedBase = new URL(baseUrl);
    baseDomain = normalizeDomain(parsedBase.hostname);
    basePathNorm = normalizeCrawlUrl(parsedBase.toString()) || "";
  } catch {
    return results;
  }
  const ignoredRanges = [];
  const chromeRe = /<(nav|footer)\b[^>]*>[\s\S]*?<\/\1>/gi;
  let crMatch;
  while ((crMatch = chromeRe.exec(sanitized)) !== null) {
    ignoredRanges.push([crMatch.index, crMatch.index + crMatch[0].length]);
  }
  const byNormUrl = /* @__PURE__ */ new Map();
  const seenTitles = /* @__PURE__ */ new Set();
  const orphanMediaByNormUrl = collectStructuredCatalogMediaHints(rawHtml, effectiveBase);
  const pageCategory = inferCategoryFromUrl(baseUrl);
  const pageTitleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(sanitized);
  const docPageTitle = pageTitleMatch?.[1] ? cleanText(pageTitleMatch[1], 120) : "";
  const h1Match = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(sanitized);
  const docH1Title = h1Match?.[1] ? cleanText(h1Match[1], 120) : "";
  const sectionHeadings = [];
  const headingScanRe = /<h([2-4])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
  let hsMatch;
  while ((hsMatch = headingScanRe.exec(sanitized)) !== null) {
    if (isInsideIgnoredChrome(hsMatch.index, ignoredRanges)) continue;
    const hInner = hsMatch[2] || "";
    const linkMatches = hInner.match(/<a\b/gi);
    const hasHeadingImg = /<img\b/i.test(hInner);
    const strippedForName = hInner.replace(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi, (_full, _aAttrs, linkInner) => {
      const linkText = cleanText(linkInner, 60);
      if (/^(?:view\s*all|see\s*all|show\s*all|watch\s*all|more|»|→)$/i.test(linkText)) return "";
      return ` ${linkText} `;
    });
    const hName = normalizeCategoryName(strippedForName);
    if (!hName || hName.split(/\s+/).length > 5 || hasHeadingImg) continue;
    if (linkMatches && linkMatches.length === 1) {
      const inlineHref = extractAttr(hInner, "href") || "";
      const resolvedInline = inlineHref ? resolveSafeHttpUrl(inlineHref, effectiveBase) : "";
      let isCategoryHref = false;
      if (resolvedInline) {
        try {
          isCategoryHref = isCategoryOrPlaylistUrl(new URL(resolvedInline));
        } catch {
        }
      }
      const hasViewAll = /\b(?:view\s*all|see\s*all|show\s*all|more)\b/i.test(hInner);
      if (!isCategoryHref && !hasViewAll) continue;
    }
    const firstHref = extractAttr(hInner, "href");
    const safeHeadingUrl = firstHref ? resolveSafeHttpUrl(firstHref, effectiveBase) : "";
    sectionHeadings.push({ index: hsMatch.index, name: hName, url: safeHeadingUrl || void 0 });
  }
  const getNearestSection = (pos) => {
    let found;
    for (const h of sectionHeadings) {
      if (h.index < pos) found = h;
      else break;
    }
    return found;
  };
  const candidates = [];
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let match;
  while ((match = anchorRe.exec(sanitized)) !== null) {
    if (isInsideIgnoredChrome(match.index, ignoredRanges)) continue;
    const attrs = match[1] || "";
    const inner = match[2] || "";
    const href = extractAttr(attrs, "href");
    if (!href) continue;
    const trimmedHref = href.trim();
    if (!trimmedHref || trimmedHref.startsWith("#") || TEMPLATE_OR_INVALID_LINK_RE.test(trimmedHref)) continue;
    const resolved = resolveSafeHttpUrl(trimmedHref, effectiveBase);
    if (!resolved || TEMPLATE_OR_INVALID_LINK_RE.test(resolved)) continue;
    const fetchUrl = buildCleanFetchUrl(resolved);
    if (!fetchUrl) continue;
    let parsed;
    try {
      parsed = new URL(fetchUrl);
    } catch {
      continue;
    }
    if (normalizeDomain(parsed.hostname) !== baseDomain) continue;
    if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(parsed.pathname) || SKIP_PATH_RE.test(parsed.pathname + parsed.search)) continue;
    const normKey = normalizeCrawlUrl(fetchUrl);
    if (!normKey || normKey === basePathNorm) continue;
    const pathLower = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const relAttr = extractAttr(attrs, "rel") || "";
    const linkTitleAttrEarly = cleanText(extractAttr(attrs, "title") || extractAttr(attrs, "aria-label") || "", 140);
    const rawInnerTextEarly = cleanText(inner, 140);
    const windowStart = Math.max(0, match.index - 1200);
    const beforeSlice = sanitized.slice(windowStart, match.index);
    let insidePaginationContainer = false;
    PAGINATION_BLOCK_OPEN_RE.lastIndex = 0;
    let pBlockMatch;
    let lastOpenTag = "";
    let lastOpenEnd = -1;
    while ((pBlockMatch = PAGINATION_BLOCK_OPEN_RE.exec(beforeSlice)) !== null) {
      lastOpenTag = pBlockMatch[1].toLowerCase();
      lastOpenEnd = pBlockMatch.index + pBlockMatch[0].length;
    }
    if (lastOpenTag && lastOpenEnd >= 0) {
      const afterOpen = beforeSlice.slice(lastOpenEnd);
      const closeRe = new RegExp(`<\\/${lastOpenTag}\\b`, "i");
      if (!closeRe.test(afterOpen)) {
        insidePaginationContainer = true;
      }
    }
    let insideEpisodeContainer = false;
    EPISODE_BLOCK_OPEN_RE.lastIndex = 0;
    let eBlockMatch;
    let lastEpTag = "";
    let lastEpEnd = -1;
    while ((eBlockMatch = EPISODE_BLOCK_OPEN_RE.exec(beforeSlice)) !== null) {
      lastEpTag = eBlockMatch[1].toLowerCase();
      lastEpEnd = eBlockMatch.index + eBlockMatch[0].length;
    }
    if (lastEpTag && lastEpEnd >= 0) {
      const afterEpOpen = beforeSlice.slice(lastEpEnd);
      const closeEpRe = new RegExp(`<\\/${lastEpTag}\\b`, "i");
      if (!closeEpRe.test(afterEpOpen)) {
        insideEpisodeContainer = true;
      }
    }
    const containerHint = `${insidePaginationContainer ? "pagination " : ""}${insideEpisodeContainer ? "episodes " : ""}`.trim();
    const earlyRole = classifyExtractedLink(fetchUrl, {
      baseUrl,
      linkText: rawInnerTextEarly || linkTitleAttrEarly,
      relAttr,
      anchorAttrs: attrs,
      containerAttrs: containerHint
    });
    if (earlyRole === "page-link" || earlyRole === "category-link") {
      continue;
    }
    const cardCtx = extractNearestCardContext(sanitized, match.index, match[0].length);
    if (PAGINATION_CONTAINER_RE.test(cardCtx.containerAttrs) || PAGINATION_URL_RE.test(pathLower)) {
      continue;
    }
    let imgInfo = extractBestImageFromSnippet(inner, effectiveBase);
    if (!imgInfo.safeThumb && cardCtx.snippet) {
      imgInfo = extractBestImageFromSnippet(cardCtx.snippet, effectiveBase);
    }
    if (!imgInfo.safeThumb && /<img\b/i.test(inner) && SKIP_IMG_ASSET_RE.test(inner)) {
      continue;
    }
    const previewVideoUrl = extractCardPreviewVideoUrl(attrs, imgInfo.imgAttrs, inner, effectiveBase, cardCtx.containerAttrs) || (cardCtx.snippet ? extractCardPreviewVideoUrl(attrs, imgInfo.imgAttrs, cardCtx.snippet, effectiveBase, cardCtx.containerAttrs) : void 0);
    const durationSourceText = cardCtx.snippet ? cleanText(cardCtx.snippet, 220) : rawInnerTextEarly;
    const clockMatch = /\b(\d{1,2}:\d{2}(?::\d{2})?)\b/.exec(rawInnerTextEarly) || /\b(\d{1,2}:\d{2}(?::\d{2})?)\b/.exec(durationSourceText);
    const duration = clockMatch ? parseDurationValue(clockMatch[1]) : void 0;
    if (imgInfo.safeThumb || previewVideoUrl || duration) {
      const prevOrphan = orphanMediaByNormUrl.get(normKey) || {};
      orphanMediaByNormUrl.set(normKey, {
        thumbnail: prevOrphan.thumbnail || imgInfo.safeThumb || void 0,
        previewVideoUrl: prevOrphan.previewVideoUrl || previewVideoUrl,
        duration: prevOrphan.duration || duration
      });
    }
    candidates.push({
      index: match.index,
      fullLen: match[0].length,
      attrs,
      inner,
      fetchUrl,
      parsed,
      normKey,
      pathLower,
      relAttr,
      linkTitleAttrEarly,
      rawInnerTextEarly,
      insideEpisodeContainer,
      containerHint,
      cardCtx,
      imgInfo,
      previewVideoUrl,
      duration
    });
  }
  for (const cand of candidates) {
    const {
      attrs,
      inner,
      fetchUrl,
      parsed,
      normKey,
      pathLower,
      relAttr,
      linkTitleAttrEarly,
      rawInnerTextEarly,
      insideEpisodeContainer,
      containerHint,
      cardCtx,
      imgInfo,
      previewVideoUrl,
      duration
    } = cand;
    const imgAlt = cleanText(extractAttr(imgInfo.imgAttrs, "alt") || extractAttr(imgInfo.imgAttrs, "title") || "", 140);
    const headingMatch = /<h[1-5]\b[^>]*>([\s\S]*?)<\/h[1-5]>/i.exec(inner);
    const headingText = headingMatch ? cleanText(headingMatch[1], 140) : "";
    const cleanedInnerTitle = rawInnerTextEarly.replace(/\b\d{1,2}:\d{2}(?::\d{2})?\b/g, "").replace(/\s+/g, " ").trim();
    const cleanedLinkTitle = linkTitleAttrEarly.replace(/^(?:permanent\s+link\s+to|permalink\s+to|read\s+more\s+about|view\s+all\s+posts\s+in)\s+/i, "").trim();
    const rawCandidateTitle = headingText || cleanedInnerTitle || imgAlt || cleanedLinkTitle;
    let title = rawCandidateTitle.replace(/^(?:permanent\s+link\s+to|permalink\s+to)\s+/i, "").trim();
    const nearestSec = getNearestSection(cand.index);
    const anchorClassAndId = `${extractAttr(attrs, "class") || ""} ${extractAttr(attrs, "id") || ""}`;
    const isEpisodeContainerOrUrl = insideEpisodeContainer || EPISODE_CONTAINER_RE.test(cardCtx.containerAttrs) || EPISODE_CONTAINER_RE.test(anchorClassAndId) || EPISODE_URL_RE.test(pathLower) || EPISODE_LINK_TEXT_RE.test(title);
    const epContext = [nearestSec?.name || "", docH1Title || docPageTitle || "", insideEpisodeContainer ? "episodes" : "", cardCtx.containerAttrs].filter(Boolean).join(" ");
    const parsedEp = parseEpisodeMetadata(title, fetchUrl, epContext);
    const isEpisodeAnchor = parsedEp.isEpisode || isEpisodeContainerOrUrl;
    if (isEpisodeAnchor && parsedEp.isEpisode && parsedEp.episodeNumber !== void 0) {
      const bareEpOnly = /^(?:\d{1,4}|(?:episode|ep\.?|part|pt\.?|chapter|ch\.?)\s*#?\s*\d{1,4}|e\d{1,4}|s\d{1,2}\s*[.\-_x:\s]*e\d{1,4})$/i.test(title);
      if (bareEpOnly && parsedEp.seriesTitle && parsedEp.seriesTitle !== "Series") {
        title = parsedEp.seasonNumber ? `${parsedEp.seriesTitle} - S${parsedEp.seasonNumber} Episode ${parsedEp.episodeNumber}` : `${parsedEp.seriesTitle} - Episode ${parsedEp.episodeNumber}`;
      } else if (/^\d{1,4}$/.test(title)) {
        title = `Episode ${parseInt(title, 10)}`;
      }
    }
    if (!title || title.length < 3 && !isEpisodeAnchor) {
      continue;
    }
    if (SKIP_CATALOG_TEXT_RE.test(title) && !isEpisodeAnchor) continue;
    if (!isEpisodeAnchor && PAGINATION_TEXT_RE.test(title) || CATEGORY_PAGINATION_RE.test(title)) continue;
    if (/\bpage\s*\d+(?:\s*(?:of|\/)\s*\d+)?$/i.test(title)) continue;
    const orphan = orphanMediaByNormUrl.get(normKey);
    const finalThumb = imgInfo.safeThumb || orphan?.thumbnail || "";
    const finalPreview = previewVideoUrl || orphan?.previewVideoUrl;
    const finalDuration = duration || orphan?.duration;
    const existingItem = byNormUrl.get(normKey);
    if (existingItem) {
      if (headingText && headingText.length >= 3 && (!existingItem.title || existingItem.title === imgAlt || headingText.length > existingItem.title.length)) {
        existingItem.title = headingText;
      }
      if (!existingItem.thumbnail && finalThumb) existingItem.thumbnail = finalThumb;
      if (!existingItem.previewVideoUrl && finalPreview) existingItem.previewVideoUrl = finalPreview;
      if (!existingItem.duration && finalDuration) existingItem.duration = finalDuration;
      continue;
    }
    if (results.length >= maxItems) continue;
    const looksLikeMediaPage = MEDIA_PAGE_HINT_RE.test(pathLower) || hasDownloadSymbolOrHint(`<a ${attrs}>${inner}</a>`, title, pathLower);
    const looksLikeHubOrPoll = !finalThumb && !finalPreview && !headingMatch && !isEpisodeAnchor && (CHANNEL_HUB_PATH_RE.test(parsed.pathname) || VOTING_OR_POLL_RE.test(`${pathLower} ${title}`));
    if (looksLikeHubOrPoll) continue;
    if (!finalThumb && !finalPreview && !headingMatch && !looksLikeMediaPage && !isEpisodeAnchor) continue;
    const finalRole = classifyExtractedLink(fetchUrl, {
      baseUrl,
      linkText: title,
      relAttr,
      anchorAttrs: attrs,
      containerAttrs: `${cardCtx.containerAttrs} ${containerHint}`.trim(),
      hasCardMedia: Boolean(finalThumb || finalPreview || headingMatch || isEpisodeAnchor),
      rawSnippet: `<a ${attrs}>${inner}</a>`
    });
    if (finalRole === "page-link" || finalRole === "category-link") continue;
    const titleKey = `${title.toLowerCase()}::${parsedEp.episodeNumber ?? ""}`;
    if (seenTitles.has(titleKey)) continue;
    seenTitles.add(titleKey);
    let archiveHeadingCategory;
    try {
      if (new URL(baseUrl).pathname !== "/" && docH1Title && !/\b(?:episode|ep\.?)\s*\d|\d{2}[-/]\d{2}[-/]\d{4}|\|/i.test(docH1Title)) {
        const cleanH1Cat = normalizeCategoryName(docH1Title);
        if (cleanH1Cat && cleanH1Cat.split(/\s+/).length <= 5) {
          archiveHeadingCategory = cleanH1Cat;
        }
      }
    } catch {
    }
    const siteCategory = pageCategory || inferCategoryFromUrl(fetchUrl) || nearestSec?.name || archiveHeadingCategory || (parsedEp.isEpisode && parsedEp.seriesTitle && parsedEp.seriesTitle !== "Series" ? parsedEp.seriesTitle : void 0);
    const siteCategoryUrl = pageCategory ? baseUrl : nearestSec?.url || (archiveHeadingCategory ? baseUrl : void 0);
    const item = {
      streamUrl: fetchUrl,
      detailPageUrl: fetchUrl,
      mediaType: "video",
      format: "page",
      title,
      description: parsedEp.episodeLabel ? `${parsedEp.seriesTitle || title} (${parsedEp.episodeLabel}) from ${parsed.hostname}` : `Click preview to find & play .mp4 or embedded stream from ${parsed.hostname}`,
      thumbnail: finalThumb || void 0,
      previewVideoUrl: finalPreview,
      duration: finalDuration,
      resolution: detectResolution(`${title} ${fetchUrl}`),
      hasDownloadHint: hasDownloadSymbolOrHint(`<a ${attrs}>${inner}</a>`, title, pathLower),
      siteCategory,
      siteCategoryUrl,
      sourceKind: "catalog",
      playMode: "direct",
      ...parsedEp.isEpisode ? {
        seriesKey: parsedEp.seriesKey,
        seriesTitle: parsedEp.seriesTitle,
        seasonNumber: parsedEp.seasonNumber,
        episodeNumber: parsedEp.episodeNumber,
        episodeLabel: parsedEp.episodeLabel
      } : {}
    };
    byNormUrl.set(normKey, item);
    results.push(item);
  }
  return results;
}
function formatViewCount(raw) {
  if (raw === void 0 || raw === null) return void 0;
  const num = typeof raw === "number" ? raw : parseInt(String(raw).replace(/[^0-9]/g, ""), 10);
  if (!Number.isFinite(num) || num <= 0) return void 0;
  if (num >= 1e9) return `${(num / 1e9).toFixed(1)}B views`;
  if (num >= 1e6) return `${(num / 1e6).toFixed(1)}M views`;
  if (num >= 1e3) return `${(num / 1e3).toFixed(1)}K views`;
  return `${num} views`;
}
function normalizeUploadDate(raw) {
  if (typeof raw !== "string") return void 0;
  const cleaned = raw.trim();
  if (!cleaned) return void 0;
  const isoMatch = /^(\d{4}-\d{2}-\d{2})/.exec(cleaned);
  if (isoMatch) return isoMatch[1];
  const parsed = Date.parse(cleaned);
  if (Number.isFinite(parsed)) {
    return new Date(parsed).toISOString().slice(0, 10);
  }
  return cleaned.length <= 32 ? cleanText(cleaned, 32) : void 0;
}
function resolutionFromDimensions(width, height) {
  const h = typeof height === "number" ? height : parseInt(String(height || ""), 10);
  const w = typeof width === "number" ? width : parseInt(String(width || ""), 10);
  if (Number.isFinite(h) && h > 0) {
    if (h >= 2160) return "4K";
    if (h >= 1440) return "1440p";
    if (h >= 1080) return "1080p";
    if (h >= 720) return "720p";
    if (h >= 480) return "480p";
    if (h >= 360) return "360p";
    if (h >= 240) return "240p";
  }
  if (Number.isFinite(w) && w > 0) {
    if (w >= 3840) return "4K";
    if (w >= 2560) return "1440p";
    if (w >= 1920) return "1080p";
    if (w >= 1280) return "720p";
  }
  return void 0;
}
function parseKeywords(raw) {
  if (!raw) return void 0;
  if (Array.isArray(raw)) {
    const out = raw.filter((k) => typeof k === "string").map((k) => cleanText(k, 40)).filter(Boolean).slice(0, 12);
    return out.length > 0 ? Array.from(new Set(out)) : void 0;
  }
  if (typeof raw === "string") {
    const out = raw.split(/[,;|]/).map((k) => cleanText(k, 40)).filter(Boolean).slice(0, 12);
    return out.length > 0 ? Array.from(new Set(out)) : void 0;
  }
  return void 0;
}
function extractCreatorName(raw) {
  if (!raw) return void 0;
  if (typeof raw === "string") return cleanText(raw, 80) || void 0;
  if (Array.isArray(raw)) return extractCreatorName(raw[0]);
  if (typeof raw === "object") {
    const obj = raw;
    if (typeof obj.name === "string") return cleanText(obj.name, 80) || void 0;
    if (typeof obj.alternateName === "string") return cleanText(obj.alternateName, 80) || void 0;
  }
  return void 0;
}
function extractThumbnailValue(raw) {
  if (!raw) return void 0;
  if (typeof raw === "string") return raw.trim() || void 0;
  if (Array.isArray(raw)) {
    for (const entry of raw) {
      const found = extractThumbnailValue(entry);
      if (found) return found;
    }
    return void 0;
  }
  if (typeof raw === "object") {
    const obj = raw;
    for (const key of [
      "url",
      "contentUrl",
      "thumbnailUrl",
      "src",
      "image",
      "poster",
      "cover_image",
      "cover",
      "list_image",
      "list",
      "app_cover",
      "card_image",
      "portrait",
      "landscape",
      "banner_image"
    ]) {
      if (typeof obj[key] === "string" && obj[key]) return String(obj[key]).trim();
    }
  }
  return void 0;
}
function parseDurationValue(raw) {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0 && raw < 86400 * 7) {
    return Math.round(raw);
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    const iso = parseIsoDuration(trimmed);
    if (iso > 0) return iso;
    const clock = /^(?:(\d{1,2}):)?(\d{1,2}):(\d{2})$/.exec(trimmed);
    if (clock) {
      const h = parseInt(clock[1] || "0", 10);
      const m = parseInt(clock[2], 10);
      const s = parseInt(clock[3], 10);
      const total = h * 3600 + m * 60 + s;
      return total > 0 ? total : void 0;
    }
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      const secs = Math.round(parseFloat(trimmed));
      if (secs > 0 && secs < 86400 * 7) return secs;
    }
  }
  return void 0;
}
function derivePlayerThumbnail(url) {
  if (!url || typeof url !== "string") return void 0;
  const ytMatch = /(?:youtube(?:-nocookie)?\.com\/(?:embed\/|watch\?v=|shorts\/)|youtu\.be\/)([a-zA-Z0-9_-]{11})(?:[?&#/]|$)/i.exec(url);
  if (ytMatch && ytMatch[1]) {
    return `https://i.ytimg.com/vi/${ytMatch[1]}/hqdefault.jpg`;
  }
  return void 0;
}
function extractContextString(windowText, keys) {
  const keyGroup = keys.join("|");
  const re = new RegExp(`["']?(?:${keyGroup})["']?\\s*:\\s*(?:"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"|'([^'\\\\]*(?:\\\\.[^'\\\\]*)*)')`, "i");
  const m = re.exec(windowText);
  if (!m) return void 0;
  const val = (m[1] ?? m[2] ?? "").replace(/\\\//g, "/").replace(/\\"/g, '"').replace(/\\'/g, "'").replace(/\\n/g, " ").trim();
  return val || void 0;
}
function extractContextNumber(windowText, keys) {
  const keyGroup = keys.join("|");
  const re = new RegExp(`["']?(?:${keyGroup})["']?\\s*:\\s*["']?(\\d+(?:\\.\\d+)?)["']?`, "i");
  const m = re.exec(windowText);
  if (!m) return void 0;
  const num = parseFloat(m[1]);
  return Number.isFinite(num) && num > 0 ? num : void 0;
}
var JSON_STREAM_KEYS = [
  "streamUrl",
  "stream_url",
  "videoUrl",
  "video_url",
  "hlsUrl",
  "hls_url",
  "hls",
  "dashUrl",
  "dash_url",
  "dash",
  "m3u8",
  "mpd",
  "mpdUrl",
  "mpd_url",
  "contentUrl",
  "file",
  "src",
  "source",
  "manifestUrl",
  "manifest_url",
  "playbackUrl",
  "playback_url",
  "freeStreamUrl",
  "free_stream_url",
  "trailerUrl",
  "trailer_url",
  "promoUrl",
  "promo_url",
  "url"
];
var JSON_NESTED_STREAM_KEYS = ["video_details", "videoDetails", "playback", "stream", "manifest", "media"];
var JSON_DETAIL_URL_KEYS = ["web_url", "webUrl", "permalink", "canonical_url", "canonicalUrl", "share_url", "shareUrl", "deep_link", "deepLink", "slug"];
var JSON_RAIL_ARRAY_KEYS = ["items", "assets", "list", "shows", "movies", "contents", "videos", "episodes", "results"];
var JSON_SKIP_RAIL_TITLES = /^(?:home|root|page|data|props|response|default|all|main|header|footer|navigation|menu)$/i;
var JSON_ASSET_VIDEO_SUBTYPE_RE = /^(?:movie|movies|tvshow|tv_show|show|episode|web_series|webseries|original|originals|trailer|promo|clip|video|music|music_video|news|live|live_tv|livetv|sports?|short|shorts|documentary|special)$/i;
function pickFirstString(obj, keys) {
  for (const k of keys) {
    const val = obj[k];
    if (typeof val === "string" && val.trim()) return val.trim();
  }
  return void 0;
}
function findDirectStreamInObject(obj) {
  for (const k of JSON_STREAM_KEYS) {
    const val = obj[k];
    if (typeof val === "string") {
      const candidate = decodeHtmlEntities(val).trim();
      if (/^(?:https?:\/\/|\/\/|\/)/i.test(candidate) && isDirectMediaUrl(candidate)) {
        return candidate;
      }
    }
  }
  return "";
}
function parseJsonPositiveInt(raw) {
  if (typeof raw === "number" && Number.isInteger(raw) && raw > 0 && raw < 1e5) return raw;
  if (typeof raw === "string" && /^\d{1,5}$/.test(raw.trim())) {
    const n = parseInt(raw.trim(), 10);
    if (n > 0 && n < 1e5) return n;
  }
  return void 0;
}
function parseJsonLabelList(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    const out = [];
    for (const entry of raw.slice(0, 12)) {
      if (typeof entry === "string") {
        const cleaned = cleanText(entry, 40);
        if (cleaned) out.push(cleaned);
      } else if (entry && typeof entry === "object") {
        const o = entry;
        const lbl = pickFirstString(o, ["value", "name", "title", "label", "id"]);
        if (lbl) out.push(cleanText(lbl, 40));
      }
    }
    return out;
  }
  if (typeof raw === "string") {
    return parseKeywords(raw) || [];
  }
  return [];
}
function extractJsonDrmHints(obj, nestedObj, baseUrl) {
  const sources = [obj, nestedObj].filter(Boolean);
  const detected = [];
  let licenseUrl;
  for (const s of sources) {
    const rawLic = pickFirstString(s, ["license_url", "licenseUrl", "widevine_url", "widevineUrl", "playready_url", "drm_url", "drmUrl"]);
    if (rawLic && /^https?:\/\//i.test(rawLic)) {
      licenseUrl = licenseUrl || rawLic;
    }
    if (s.is_drm === true || s.isDrm === true || s.drm_protected === true || s.drmProtected === true) {
      detected.push("DRM");
    }
    const drmStr = pickFirstString(s, ["drm_type", "drmType", "encryption"]);
    if (drmStr) detected.push(drmStr);
  }
  if (licenseUrl || detected.length > 0) {
    const textHint = `${licenseUrl || ""} ${detected.join(" ")}`;
    const parsedHint = extractDrmHintsFromText(textHint, baseUrl || licenseUrl || "");
    return sanitizeDrmConfig({
      ...parsedHint,
      ...licenseUrl ? { licenseUrl } : {},
      ...detected.length > 0 ? { detectedSystems: Array.from(/* @__PURE__ */ new Set([...parsedHint?.detectedSystems || [], ...detected])) } : {}
    });
  }
  return void 0;
}
function extractStructuredJsonMedia(node, out, opts = {}, depth = 0, contextCategory) {
  if (!node || depth > 12 || out.length >= 160) return;
  if (Array.isArray(node)) {
    for (const item of node.slice(0, 80)) {
      extractStructuredJsonMedia(item, out, opts, depth + 1, contextCategory);
    }
    return;
  }
  if (typeof node !== "object") return;
  const obj = node;
  let foundStream = findDirectStreamInObject(obj);
  let nestedStreamObj;
  if (!foundStream) {
    for (const nk of JSON_NESTED_STREAM_KEYS) {
      const sub = obj[nk];
      if (sub && typeof sub === "object" && !Array.isArray(sub)) {
        const subObj = sub;
        const subStream = findDirectStreamInObject(subObj);
        if (subStream) {
          foundStream = subStream;
          nestedStreamObj = subObj;
          break;
        }
      }
    }
  } else {
    const vd = obj.video_details ?? obj.videoDetails;
    if (vd && typeof vd === "object" && !Array.isArray(vd)) {
      nestedStreamObj = vd;
    }
  }
  const title = pickFirstString(obj, [
    "title",
    "name",
    "videoTitle",
    "original_title",
    "originalTitle",
    "asset_title",
    "assetTitle",
    "show_name",
    "showName",
    "display_name",
    "displayName"
  ]);
  const description = pickFirstString(obj, [
    "description",
    "overview",
    "synopsis",
    "summary",
    "short_desc",
    "shortDesc",
    "short_description"
  ]);
  const thumb = extractThumbnailValue(
    obj.thumbnailUrl ?? obj.thumbnail ?? obj.poster ?? obj.posterUrl ?? obj.poster_url ?? obj.previewImage ?? obj.preview ?? obj.image ?? obj.image_url ?? obj.imageUrl ?? obj.cover ?? obj.cover_image ?? obj.coverImage ?? obj.list_image ?? obj.listImage ?? obj.app_cover ?? obj.appCover ?? obj.card_image ?? obj.cardImage ?? obj.banner_image ?? obj.bannerImage ?? obj.portrait_image ?? obj.portraitImage ?? obj.backdrop ?? obj.backdrop_url ?? obj.backdropUrl
  );
  const duration = parseDurationValue(
    obj.duration ?? obj.durationSeconds ?? obj.length ?? obj.runtime ?? nestedStreamObj?.duration
  );
  const artistOrCreator = extractCreatorName(
    obj.author ?? obj.creator ?? obj.channel ?? obj.channelName ?? obj.channel_name ?? obj.publisher ?? obj.uploader
  );
  const uploadDate = normalizeUploadDate(
    obj.uploadDate ?? obj.datePublished ?? obj.publishedAt ?? obj.release_date ?? obj.releaseDate ?? obj.createdAt
  );
  const views = formatViewCount(obj.views ?? obj.viewCount ?? obj.views_count);
  const qualityLabel = typeof obj.quality === "string" ? cleanText(obj.quality, 24) : typeof obj.label === "string" ? cleanText(obj.label, 24) : void 0;
  const mergedKeywords = Array.from(
    /* @__PURE__ */ new Set([
      ...parseJsonLabelList(obj.keywords),
      ...parseJsonLabelList(obj.tags),
      ...parseJsonLabelList(obj.genres ?? obj.genre),
      ...parseJsonLabelList(obj.audio_languages ?? obj.audioLanguages ?? obj.languages)
    ])
  ).slice(0, 12);
  const businessType = pickFirstString(obj, ["business_type", "businessType", "billing_type", "billingType", "access_tier", "accessTier"]);
  if (businessType && /^(?:free|avod)$/i.test(businessType) && !mergedKeywords.includes("FREE")) {
    mergedKeywords.push("FREE");
  }
  const assetSubtype = pickFirstString(obj, ["asset_subtype", "assetSubtype", "asset_type_label", "content_type"]);
  const explicitSiteCat = pickFirstString(obj, ["rail_title", "railTitle", "section_title", "sectionTitle", "tray_title", "trayTitle", "bucket_title", "category_name", "categoryName"]) || contextCategory;
  const resolvedSiteCategory = explicitSiteCat && !JSON_SKIP_RAIL_TITLES.test(explicitSiteCat) ? cleanText(explicitSiteCat, 64) : void 0;
  const episodeNumber = parseJsonPositiveInt(obj.episode_number ?? obj.episodeNumber ?? obj.ep_no ?? obj.epNo);
  const seasonNumber = parseJsonPositiveInt(obj.season_number ?? obj.seasonNumber);
  const seriesTitleRaw = pickFirstString(obj, ["show_name", "showName", "series_title", "seriesTitle", "tvshow_name"]);
  const detailPathRaw = pickFirstString(obj, JSON_DETAIL_URL_KEYS);
  const resolvedDetailUrl = detailPathRaw && opts.baseUrl && !/\s/.test(detailPathRaw) ? resolveSafeHttpUrl(detailPathRaw.startsWith("http") || detailPathRaw.startsWith("/") ? detailPathRaw : `/${detailPathRaw}`, opts.baseUrl) : void 0;
  const hasRailArray = JSON_RAIL_ARRAY_KEYS.some((k) => Array.isArray(obj[k]) && obj[k].length > 0);
  const childContextCategory = !foundStream && !resolvedDetailUrl && hasRailArray && title && title.length >= 2 && title.length <= 64 && !JSON_SKIP_RAIL_TITLES.test(title) ? cleanText(title, 64) : resolvedSiteCategory;
  if (foundStream) {
    const resolution = resolutionFromDimensions(obj.width ?? nestedStreamObj?.width, obj.height ?? nestedStreamObj?.height) || detectResolution(`${qualityLabel || ""} ${foundStream} ${title || ""}`);
    let previewVideoUrl;
    for (const pk of PREVIEW_VIDEO_JSON_KEYS) {
      const pVal = obj[pk] ?? nestedStreamObj?.[pk];
      if (typeof pVal === "string") {
        const cleanPrev = decodeHtmlEntities(pVal).trim();
        if (PREVIEW_VIDEO_EXT_RE.test(cleanPrev.split("#")[0]) && /^(?:https?:\/\/|\/\/|\/)/i.test(cleanPrev)) {
          previewVideoUrl = cleanPrev;
          if (/\.mp4(?:[?#]|$)/i.test(previewVideoUrl)) break;
        }
      }
    }
    const drm = extractJsonDrmHints(obj, nestedStreamObj, opts.baseUrl);
    const derivedEp = episodeNumber !== void 0 && seriesTitleRaw ? {
      seriesKey: slugifyCategory(seriesTitleRaw),
      seriesTitle: cleanText(seriesTitleRaw, 100),
      seasonNumber,
      episodeNumber,
      episodeLabel: seasonNumber ? `S${seasonNumber} E${episodeNumber}` : `Ep ${episodeNumber}`
    } : void 0;
    out.push({
      streamUrl: foundStream,
      mediaType: detectMediaType(foundStream, title || ""),
      format: detectFormat(foundStream),
      title: title ? cleanText(title, 160) : void 0,
      description: description ? cleanText(description, 400) : void 0,
      thumbnail: thumb,
      previewVideoUrl,
      duration,
      resolution,
      artistOrCreator,
      uploadDate,
      views,
      qualityLabel,
      keywords: mergedKeywords.length > 0 ? mergedKeywords : void 0,
      detailPageUrl: resolvedDetailUrl,
      siteCategory: resolvedSiteCategory,
      drm,
      ...derivedEp || (episodeNumber !== void 0 ? { episodeNumber, seasonNumber } : {}),
      sourceKind: "script"
    });
  } else if (opts.includeCatalog && !hasRailArray && title && title.length >= 2 && resolvedDetailUrl && (thumb || episodeNumber !== void 0 || Boolean(duration) || Boolean(obj.video_details || obj.videoDetails) || assetSubtype && JSON_ASSET_VIDEO_SUBTYPE_RE.test(assetSubtype))) {
    const isDetailCandidate = OTT_DETAIL_PATH_RE.test(resolvedDetailUrl) || MEDIA_PAGE_HINT_RE.test(resolvedDetailUrl) || Boolean(assetSubtype && JSON_ASSET_VIDEO_SUBTYPE_RE.test(assetSubtype));
    if (isDetailCandidate) {
      const derivedEp = episodeNumber !== void 0 && seriesTitleRaw ? {
        seriesKey: slugifyCategory(seriesTitleRaw),
        seriesTitle: cleanText(seriesTitleRaw, 100),
        seasonNumber,
        episodeNumber,
        episodeLabel: seasonNumber ? `S${seasonNumber} E${episodeNumber}` : `Ep ${episodeNumber}`
      } : void 0;
      out.push({
        streamUrl: resolvedDetailUrl,
        detailPageUrl: resolvedDetailUrl,
        mediaType: "video",
        format: "page",
        title: cleanText(title, 160),
        description: description ? cleanText(description, 400) : void 0,
        thumbnail: thumb,
        duration,
        artistOrCreator,
        uploadDate,
        views,
        keywords: mergedKeywords.length > 0 ? mergedKeywords : void 0,
        siteCategory: resolvedSiteCategory,
        drm: extractJsonDrmHints(obj, nestedStreamObj, opts.baseUrl),
        ...derivedEp || (episodeNumber !== void 0 ? { episodeNumber, seasonNumber } : {}),
        sourceKind: "catalog"
      });
    }
  }
  for (const [key, val] of Object.entries(obj).slice(0, 60)) {
    if (foundStream && JSON_NESTED_STREAM_KEYS.includes(key)) continue;
    if (val && typeof val === "object") {
      extractStructuredJsonMedia(val, out, opts, depth + 1, childContextCategory);
    }
  }
}
function extractEmbeddedScriptMedia(rawHtml, opts = {}) {
  const results = [];
  if (!rawHtml || typeof rawHtml !== "string") return results;
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let sMatch;
  let scriptsChecked = 0;
  const urlRe = /(?:https?:)?\/\/[^\s"'<>\\`]+?\.(?:mp4|m4v|webm|mov|mkv|ogv|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:\?[^\s"'<>\\`]*)?|["'](\/[^"'\s<>\\`]+?\.(?:mp4|m4v|webm|mov|mkv|ogv|m3u8|mpd|avi|flv|mp3|m4a|wav|aac|flac|opus)(?:\?[^"'\s<>\\`]*)?)["']/gi;
  while ((sMatch = scriptRe.exec(rawHtml)) !== null && scriptsChecked < 35 && results.length < 160) {
    scriptsChecked++;
    const attrs = sMatch[1] || "";
    if (/application\/ld\+json/i.test(attrs)) continue;
    const rawBody = sMatch[2];
    if (!rawBody) continue;
    const isJsonScript = /type\s*=\s*["']?application\/json["']?/i.test(attrs) || /id\s*=\s*["']?__NEXT_DATA__["']?/i.test(attrs);
    const maxLen = isJsonScript ? 15e5 : 5e5;
    if (rawBody.length > maxLen) continue;
    if (isJsonScript) {
      try {
        const parsed = JSON.parse(rawBody.trim());
        const beforeCount = results.length;
        extractStructuredJsonMedia(parsed, results, opts);
        if (results.length > beforeCount) continue;
      } catch {
      }
    }
    const unescaped = rawBody.replace(/\\\//g, "/").replace(/\\u002f/gi, "/").replace(/\\u0026/gi, "&").replace(/\\u003d/gi, "=").replace(/\\u003f/gi, "?").replace(/\\x26/gi, "&").replace(/\\x3d/gi, "=").replace(/\\x2f/gi, "/").replace(/&amp;/gi, "&");
    let uMatch;
    urlRe.lastIndex = 0;
    while ((uMatch = urlRe.exec(unescaped)) !== null && results.length < 120) {
      const rawCandidate = uMatch[1] ?? uMatch[0];
      const candidate = rawCandidate.replace(/[),;.\]"']+$/, "");
      if (!candidate || candidate.length > 1500) continue;
      if (candidate.includes("${") || candidate.includes("{{")) continue;
      const startCtx = Math.max(0, uMatch.index - 700);
      const endCtx = Math.min(unescaped.length, uMatch.index + uMatch[0].length + 700);
      const ctxWindow = unescaped.slice(startCtx, endCtx);
      const fileName = extractMediaFilenameFromUrl(candidate);
      const ctxTitle = extractContextString(ctxWindow, ["title", "name", "videoTitle", "headline", "caption"]);
      const ctxDesc = extractContextString(ctxWindow, ["description", "overview", "synopsis", "summary", "desc"]);
      const ctxThumb = extractContextString(ctxWindow, ["poster", "thumbnailUrl", "thumbnail", "previewImage", "preview", "image", "cover", "thumb", "backdrop"]);
      const ctxCreator = extractContextString(ctxWindow, ["author", "creator", "channel", "channelName", "uploader", "publisher"]);
      const ctxQuality = extractContextString(ctxWindow, ["quality", "label", "res"]);
      const ctxDate = extractContextString(ctxWindow, ["uploadDate", "datePublished", "publishedAt", "releaseDate"]);
      const ctxDur = extractContextNumber(ctxWindow, ["duration", "durationSeconds", "length"]);
      const ctxViews = extractContextNumber(ctxWindow, ["views", "viewCount", "views_count"]);
      const cleanThumb = ctxThumb && /^(?:https?:\/\/|\/\/|\/)/i.test(ctxThumb) && !/\.(?:mp4|m3u8|mpd|webm|mov)(?:[?#]|$)/i.test(ctxThumb) ? ctxThumb : void 0;
      const ctxPreview = extractContextString(ctxWindow, PREVIEW_VIDEO_JSON_KEYS);
      const cleanPreview = ctxPreview && /^(?:https?:\/\/|\/\/|\/)/i.test(ctxPreview) && PREVIEW_VIDEO_EXT_RE.test(ctxPreview.split("#")[0]) ? ctxPreview : void 0;
      results.push({
        streamUrl: candidate,
        mediaType: detectMediaType(fileName || candidate, `${ctxTitle || ""} ${candidate}`),
        format: detectFormat(fileName || candidate),
        title: (ctxTitle ? cleanText(ctxTitle, 160) : void 0) || (fileName ? cleanText(fileName.replace(/\.[a-z0-9]+$/i, "").replace(/[-_]+/g, " "), 120) : void 0),
        description: ctxDesc ? cleanText(ctxDesc, 400) : void 0,
        thumbnail: cleanThumb,
        previewVideoUrl: cleanPreview,
        duration: ctxDur && ctxDur < 86400 * 7 ? Math.round(ctxDur) : void 0,
        resolution: detectResolution(`${ctxQuality || ""} ${candidate} ${ctxTitle || ""}`),
        artistOrCreator: ctxCreator ? cleanText(ctxCreator, 80) : void 0,
        uploadDate: normalizeUploadDate(ctxDate),
        views: formatViewCount(ctxViews),
        qualityLabel: ctxQuality ? cleanText(ctxQuality, 24) : void 0,
        sourceKind: "script"
      });
    }
  }
  return results;
}
function extractJsonLdMedia(rawHtml) {
  const results = [];
  if (!rawHtml || typeof rawHtml !== "string") return results;
  const jsonLdRe = /<script\b[^>]*type=["']?application\/ld\+json["']?[^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  let count = 0;
  while ((match = jsonLdRe.exec(rawHtml)) !== null && count < 15) {
    count++;
    const rawJson = match[1]?.trim();
    if (!rawJson || rawJson.length > 2e5) continue;
    try {
      const parsed = JSON.parse(rawJson);
      const visit = (node, depth = 0) => {
        if (!node || depth > 6) return;
        if (Array.isArray(node)) {
          for (const item of node.slice(0, 50)) visit(item, depth + 1);
          return;
        }
        if (typeof node !== "object") return;
        const obj = node;
        const rawType = obj["@type"];
        const typeStr = Array.isArray(rawType) ? rawType.join(" ") : String(rawType || "");
        const isVideoObj = /\b(?:VideoObject|Movie|TVEpisode|Clip|VideoGallery)\b/i.test(typeStr);
        const isAudioObj = /\b(?:AudioObject|MusicRecording|PodcastEpisode)\b/i.test(typeStr);
        if (isVideoObj || isAudioObj) {
          const contentUrl = typeof obj.contentUrl === "string" ? obj.contentUrl : "";
          const associatedUrl = obj.associatedMedia && typeof obj.associatedMedia === "object" && typeof obj.associatedMedia.contentUrl === "string" ? String(obj.associatedMedia.contentUrl) : "";
          const rawEmbedUrl = typeof obj.embedUrl === "string" ? obj.embedUrl : "";
          const primaryDirect = contentUrl || associatedUrl;
          const embedIsDirect = rawEmbedUrl ? isDirectMediaUrl(rawEmbedUrl) : false;
          const candidateUrl = primaryDirect || rawEmbedUrl;
          if (candidateUrl) {
            const isExternalPlayer = !primaryDirect && !embedIsDirect && Boolean(rawEmbedUrl);
            const thumb = extractThumbnailValue(obj.thumbnailUrl ?? obj.image ?? obj.poster);
            const name = typeof obj.name === "string" ? obj.name : void 0;
            const description = typeof obj.description === "string" ? obj.description : void 0;
            const duration = parseDurationValue(obj.duration);
            const mime = typeof obj.encodingFormat === "string" ? obj.encodingFormat : "";
            const artistOrCreator = extractCreatorName(obj.author ?? obj.creator ?? obj.publisher ?? obj.director);
            const uploadDate = normalizeUploadDate(obj.uploadDate ?? obj.datePublished ?? obj.dateCreated);
            const keywords = parseKeywords(obj.keywords ?? obj.genre);
            const resolution = resolutionFromDimensions(obj.width, obj.height) || detectResolution(`${candidateUrl} ${name || ""}`);
            let views;
            const interaction = obj.interactionStatistic;
            if (Array.isArray(interaction)) {
              const first = interaction[0];
              views = formatViewCount(first?.userInteractionCount);
            } else if (interaction && typeof interaction === "object") {
              views = formatViewCount(interaction.userInteractionCount);
            } else if (obj.interactionCount) {
              views = formatViewCount(obj.interactionCount);
            }
            const trailerObj = obj.trailer && typeof obj.trailer === "object" ? obj.trailer : void 0;
            const rawPreview = (typeof trailerObj?.contentUrl === "string" ? trailerObj.contentUrl : void 0) || PREVIEW_VIDEO_JSON_KEYS.map((k) => typeof obj[k] === "string" ? obj[k] : void 0).find(
              (v) => Boolean(v && isDirectPreviewVideoUrl(v))
            );
            const cleanPreview = rawPreview && isDirectPreviewVideoUrl(rawPreview) ? rawPreview.trim() : void 0;
            if (!isExternalPlayer || isLikelyOnlinePlayerUrl(candidateUrl)) {
              results.push({
                streamUrl: candidateUrl,
                mediaType: isAudioObj ? "audio" : detectMediaType(candidateUrl, name || "", mime),
                format: isExternalPlayer ? "player" : detectFormat(candidateUrl, mime),
                title: name,
                description,
                thumbnail: thumb || (isExternalPlayer ? derivePlayerThumbnail(candidateUrl) : void 0),
                previewVideoUrl: cleanPreview,
                duration,
                resolution,
                artistOrCreator,
                uploadDate,
                views,
                keywords,
                sourceKind: isExternalPlayer ? "online-player" : "jsonld",
                playMode: isExternalPlayer ? "external" : "direct"
              });
            }
          }
        }
        if (obj["@graph"]) visit(obj["@graph"], depth + 1);
        if (obj.video) visit(obj.video, depth + 1);
        if (obj.audio) visit(obj.audio, depth + 1);
        if (obj.hasPart) visit(obj.hasPart, depth + 1);
        if (obj.itemListElement) visit(obj.itemListElement, depth + 1);
        if (obj.item) visit(obj.item, depth + 1);
      };
      visit(parsed);
    } catch {
    }
  }
  return results;
}
function extractMicrodataMedia(sanitized) {
  const results = [];
  if (!sanitized || !/itemprop\s*=/i.test(sanitized)) return results;
  const getItemProp = (key) => {
    const reMeta1 = new RegExp(`<meta\\b[^>]+itemprop\\s*=\\s*["']?${key}["']?[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i");
    const m1 = reMeta1.exec(sanitized);
    if (m1) return m1[1] ?? m1[2];
    const reMeta2 = new RegExp(`<meta\\b[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')[^>]+itemprop\\s*=\\s*["']?${key}["']?`, "i");
    const m2 = reMeta2.exec(sanitized);
    if (m2) return m2[1] ?? m2[2];
    const reLink = new RegExp(`<link\\b[^>]+itemprop\\s*=\\s*["']?${key}["']?[^>]+href\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i");
    const ml = reLink.exec(sanitized);
    if (ml) return ml[1] ?? ml[2];
    return void 0;
  };
  const contentUrl = getItemProp("contentUrl");
  const embedUrl = getItemProp("embedUrl");
  const targetUrl = contentUrl || embedUrl;
  if (!targetUrl) return results;
  const isExternal = !contentUrl && Boolean(embedUrl) && !isDirectMediaUrl(embedUrl || "");
  if (isExternal && !isLikelyOnlinePlayerUrl(targetUrl)) return results;
  const name = getItemProp("name");
  const description = getItemProp("description");
  const thumbnail = getItemProp("thumbnailUrl") || (isExternal ? derivePlayerThumbnail(targetUrl) : void 0);
  const duration = parseDurationValue(getItemProp("duration"));
  const uploadDate = normalizeUploadDate(getItemProp("uploadDate"));
  const resolution = resolutionFromDimensions(getItemProp("width"), getItemProp("height")) || detectResolution(`${targetUrl} ${name || ""}`);
  const views = formatViewCount(getItemProp("interactionCount"));
  results.push({
    streamUrl: targetUrl,
    mediaType: detectMediaType(targetUrl, name || ""),
    format: isExternal ? "player" : detectFormat(targetUrl),
    title: name ? cleanText(name, 160) : void 0,
    description: description ? cleanText(description, 400) : void 0,
    thumbnail,
    duration,
    resolution,
    uploadDate,
    views,
    sourceKind: isExternal ? "online-player" : "jsonld",
    playMode: isExternal ? "external" : "direct"
  });
  return results;
}
function extractAttr(attrs, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\`]+))`, "i");
  const m = re.exec(attrs);
  if (!m) return void 0;
  return m[1] ?? m[2] ?? m[3];
}
function extractMetaContent(sanitized, keyPattern) {
  const re1 = new RegExp(`<meta\\b[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i");
  const m1 = re1.exec(sanitized);
  if (m1) return m1[1] ?? m1[2] ?? "";
  const re2 = new RegExp(`<meta\\b[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?`, "i");
  const m2 = re2.exec(sanitized);
  if (m2) return m2[1] ?? m2[2] ?? "";
  return "";
}
function extractAllMetaContents(sanitized, keyPattern) {
  const out = [];
  const re1 = new RegExp(`<meta\\b[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "gi");
  const re2 = new RegExp(`<meta\\b[^>]+content\\s*=\\s*(?:"([^"]*)"|'([^']*)')[^>]+(?:property|name)\\s*=\\s*["']?${keyPattern}["']?`, "gi");
  let m;
  while ((m = re1.exec(sanitized)) !== null) out.push(m[1] ?? m[2] ?? "");
  while ((m = re2.exec(sanitized)) !== null) out.push(m[1] ?? m[2] ?? "");
  return out.filter(Boolean);
}
function buildDirectMediaItem(url, contentType = "", detectedFilename = "", fileSizeBytes) {
  const safeUrl = resolveSafeHttpUrl(url, url);
  if (!safeUrl) return null;
  let baseHostname = "unknown";
  try {
    baseHostname = new URL(safeUrl).hostname.replace(/^www\./, "");
  } catch {
    return null;
  }
  const cleanFileHint = detectedFilename || extractMediaFilenameFromUrl(safeUrl);
  const titleFromFile = cleanFileHint ? cleanText(cleanFileHint.replace(/\.[a-z0-9]+$/i, "").replace(/[-_]+/g, " "), 120) : "";
  const title = titleFromFile || extractTitleFromUrl(safeUrl) || `Direct Media from ${baseHostname}`;
  const mediaType = detectMediaType(cleanFileHint || safeUrl, title, contentType);
  const format = detectFormat(cleanFileHint || safeUrl, contentType);
  const duration = estimateDuration(title);
  const category = categorizeMedia(title, "", duration, cleanFileHint || safeUrl);
  const resolution = mediaType === "video" ? detectResolution(`${cleanFileHint} ${safeUrl} ${title}`) || "HD" : void 0;
  const thumb = defaultThumbnail(mediaType);
  const fileSizeFormatted = formatFileSize(fileSizeBytes);
  return {
    id: "media-" + Math.random().toString(36).substring(2, 9),
    title,
    description: `${detectedFilename ? "Downloadable" : "Direct"} ${mediaType} file from ${baseHostname}${fileSizeFormatted ? ` (${fileSizeFormatted})` : ""}`,
    sourceUrl: safeUrl,
    streamUrl: safeUrl,
    mediaType,
    format,
    resolution,
    duration,
    durationFormatted: formatDuration(duration),
    thumbnail: thumb,
    backdrop: thumb,
    artistOrCreator: baseHostname,
    category,
    tags: generateTags(title, category, mediaType),
    extractedAt: (/* @__PURE__ */ new Date()).toISOString(),
    verifiedSafe: true,
    fileSizeBytes,
    fileSizeFormatted,
    sourceKind: detectedFilename ? "download" : "stream",
    playMode: "direct",
    downloadAvailable: true,
    verificationStatus: "verified",
    securityChecks: {
      ssrfClean: true,
      noXss: true,
      validProtocol: true,
      mimeVerified: true
    }
  };
}
var SKIP_IFRAME_RE = /(?:doubleclick\.net|googlesyndication\.com|googletagmanager\.com|google-analytics\.com|recaptcha|hcaptcha|challenges\.cloudflare|facebook\.com\/plugins|platform\.twitter\.com|syndication\.twitter\.com|disqus\.com|ads\.|adserver|adservice|analytics|pixel|beacon|consent|cookiebot|onetrust|stripe\.com|paypal\.com|maps\.google|google\.com\/maps|about:blank)/i;
var ONLINE_PLAYER_HINT_RE = /(?:youtube(?:-nocookie)?\.com\/embed|youtu\.be|player\.vimeo\.com|vimeo\.com\/video|dailymotion\.com\/embed|streamable\.com|twitch\.tv|embed|player|watch|video|stream|play|media|movie|episode|e\/[a-z0-9]+)/i;
function isLikelyOnlinePlayerUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  const lower = rawUrl.toLowerCase();
  if (SKIP_IFRAME_RE.test(lower)) return false;
  return ONLINE_PLAYER_HINT_RE.test(lower);
}
function extractOnlinePlayerLinks(rawHtml, baseUrl) {
  const results = [];
  if (!rawHtml || typeof rawHtml !== "string") return results;
  const iframeRe = /<iframe\b([^>]*)>(?:[\s\S]*?<\/iframe>)?/gi;
  let match;
  let count = 0;
  while ((match = iframeRe.exec(rawHtml)) !== null && count < 30) {
    const attrs = match[1] || "";
    const candidate = extractAttr(attrs, "src") || extractAttr(attrs, "data-src") || extractAttr(attrs, "data-embed") || extractAttr(attrs, "data-iframe") || extractAttr(attrs, "data-player");
    if (!candidate) continue;
    const resolved = resolveSafeHttpUrl(candidate, baseUrl);
    if (!resolved) continue;
    if (SKIP_IFRAME_RE.test(resolved)) continue;
    const rawTitle = cleanText(extractAttr(attrs, "title") || extractAttr(attrs, "aria-label") || "", 120);
    const titleLooksLikeMedia = /\b(?:video|player|movie|watch|stream|trailer|episode|audio|podcast|music|clip)\b/i.test(rawTitle);
    if (!isLikelyOnlinePlayerUrl(resolved) && !titleLooksLikeMedia) continue;
    count++;
    let hostLabel = "";
    try {
      hostLabel = new URL(resolved).hostname.replace(/^www\./, "");
    } catch {
    }
    const direct = isDirectMediaUrl(resolved);
    const iframeThumb = extractAttr(attrs, "data-poster") || extractAttr(attrs, "data-thumbnail") || extractAttr(attrs, "data-image") || derivePlayerThumbnail(resolved);
    results.push({
      streamUrl: resolved,
      mediaType: direct ? detectMediaType(resolved, rawTitle) : "video",
      format: direct ? detectFormat(resolved) : "player",
      title: rawTitle || (hostLabel ? `Online Player (${hostLabel})` : void 0),
      description: hostLabel ? `External online player hosted on ${hostLabel}` : "External online player link",
      thumbnail: iframeThumb,
      artistOrCreator: hostLabel || void 0,
      sourceKind: direct ? "stream" : "online-player",
      playMode: direct ? "direct" : "external"
    });
  }
  return results;
}
function extractMediaFromHtml(html, baseUrl, options = {}) {
  if (!html || typeof html !== "string") return [];
  const mp4Only = Boolean(options.mp4Only);
  const includeCatalog = Boolean(options.includeCatalog);
  const jsonLdItems = extractJsonLdMedia(html);
  const scriptMediaItems = extractEmbeddedScriptMedia(html, { includeCatalog, baseUrl });
  const onlinePlayerItems = extractOnlinePlayerLinks(html, baseUrl);
  const sanitized = sanitizeHtml(html);
  const effectiveBaseUrl = resolveDocumentBaseUrl(sanitized, baseUrl);
  const pageDrmHints = extractDrmHintsFromText(html, effectiveBaseUrl);
  const microdataItems = extractMicrodataMedia(sanitized);
  const catalogItems = includeCatalog ? extractCatalogContentItems(html, baseUrl, 120) : [];
  const items = [];
  const seenUrls = /* @__PURE__ */ new Set();
  let baseHostname = "unknown";
  try {
    baseHostname = new URL(baseUrl).hostname.replace(/^www\./, "");
  } catch {
    return [];
  }
  let pageTitle = `Media from ${baseHostname}`;
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(sanitized);
  if (titleMatch && titleMatch[1]) {
    pageTitle = cleanText(titleMatch[1], 160) || pageTitle;
  }
  const ogTitle = extractMetaContent(sanitized, "og:title");
  if (ogTitle) {
    pageTitle = cleanText(ogTitle, 160) || pageTitle;
  }
  const linkImageSrcMatch = /<link\b[^>]+rel\s*=\s*["']?image_src["']?[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(sanitized);
  const ogImageRaw = extractMetaContent(sanitized, "og:image:secure_url") || extractMetaContent(sanitized, "og:image") || extractMetaContent(sanitized, "twitter:image:src") || extractMetaContent(sanitized, "twitter:image") || linkImageSrcMatch?.[1] || linkImageSrcMatch?.[2] || "";
  const ogImage = ogImageRaw ? resolveSafeHttpUrl(ogImageRaw, effectiveBaseUrl) : "";
  const ogDesc = cleanText(extractMetaContent(sanitized, "og:description") || extractMetaContent(sanitized, "description") || extractMetaContent(sanitized, "twitter:description"), 400);
  const ogDuration = parseDurationValue(
    extractMetaContent(sanitized, "og:video:duration") || extractMetaContent(sanitized, "video:duration")
  );
  const ogResolution = resolutionFromDimensions(
    extractMetaContent(sanitized, "og:video:width"),
    extractMetaContent(sanitized, "og:video:height")
  );
  const pageCreator = cleanText(
    extractMetaContent(sanitized, "author") || extractMetaContent(sanitized, "article:author") || extractMetaContent(sanitized, "og:site_name"),
    80
  );
  const pageUploadDate = normalizeUploadDate(
    extractMetaContent(sanitized, "article:published_time") || extractMetaContent(sanitized, "video:release_date") || extractMetaContent(sanitized, "uploadDate")
  );
  const pageKeywords = parseKeywords(
    extractAllMetaContents(sanitized, "video:tag").join(",") || extractMetaContent(sanitized, "keywords")
  );
  const addCandidate = (raw) => {
    const cleanStream = resolveSafeHttpUrl(raw.streamUrl, effectiveBaseUrl);
    if (!cleanStream) return;
    const format = (raw.format || detectFormat(cleanStream)).replace(/[^a-z0-9]/gi, "").toLowerCase().slice(0, 10) || "mp4";
    const isEmbedPlayer = raw.sourceKind === "online-player";
    const isCatalogCard = raw.sourceKind === "catalog";
    const isHlsStream = format === "hls" || format === "dash";
    if (mp4Only && !isEmbedPlayer && !isCatalogCard && !isHlsStream) {
      const isValidMp4 = raw.mediaType === "video" && (format === "mp4" || isMp4VideoUrlOrFile(cleanStream));
      if (!isValidMp4) return;
    }
    const dedupeKey = cleanStream.split("#")[0];
    if (seenUrls.has(dedupeKey)) return;
    seenUrls.add(dedupeKey);
    const urlTitle = extractTitleFromUrl(cleanStream);
    const title = cleanText(raw.title || urlTitle || pageTitle, 160) || pageTitle;
    const desc = cleanText(raw.description || ogDesc || `Extracted from ${baseHostname}`, 400);
    const safeThumb = raw.thumbnail ? resolveSafeHttpUrl(raw.thumbnail, effectiveBaseUrl) : "";
    const derivedThumb = isEmbedPlayer ? derivePlayerThumbnail(cleanStream) || "" : "";
    const thumb = isCatalogCard ? safeThumb || derivedThumb || "" : safeThumb || ogImage || derivedThumb || defaultThumbnail(raw.mediaType);
    const realDuration = raw.duration && raw.duration > 0 ? raw.duration : isCatalogCard ? 0 : ogDuration && ogDuration > 0 ? ogDuration : 0;
    const category = categorizeMedia(title, desc, realDuration, cleanStream);
    const durationFormatted = realDuration > 0 ? formatDuration(realDuration) : isCatalogCard ? "PREVIEW" : isHlsStream || isEmbedPlayer ? "STREAM" : "MP4";
    const resolution = raw.resolution || (raw.mediaType === "video" ? detectResolution(`${cleanStream} ${title}`) || ogResolution || "HD" : void 0);
    const artistOrCreator = cleanText(raw.artistOrCreator || pageCreator || baseHostname, 80) || baseHostname;
    const keywords = raw.keywords || pageKeywords;
    const tags = Array.from(/* @__PURE__ */ new Set([...generateTags(title, category, raw.mediaType), ...keywords || []])).slice(0, 8);
    const safePreviewVideo = raw.previewVideoUrl ? resolveSafeHttpUrl(raw.previewVideoUrl, effectiveBaseUrl) : "";
    const validPreviewVideo = safePreviewVideo && isDirectPreviewVideoUrl(safePreviewVideo) ? safePreviewVideo : void 0;
    const itemDrm = isCatalogCard ? void 0 : sanitizeDrmConfig(raw.drm || (isEmbedPlayer ? void 0 : pageDrmHints));
    const derivedEp = raw.episodeNumber !== void 0 || raw.seriesKey ? {
      isEpisode: true,
      seriesKey: raw.seriesKey,
      seriesTitle: raw.seriesTitle,
      seasonNumber: raw.seasonNumber,
      episodeNumber: raw.episodeNumber,
      episodeLabel: raw.episodeLabel
    } : parseEpisodeMetadata(title, raw.detailPageUrl || cleanStream, `${raw.siteCategory || ""} ${desc}`);
    items.push({
      id: "media-" + Math.random().toString(36).substring(2, 9),
      title,
      description: desc,
      sourceUrl: resolveSafeHttpUrl(baseUrl, baseUrl) || baseUrl,
      streamUrl: cleanStream,
      mediaType: raw.mediaType,
      format: isCatalogCard ? "page" : format,
      resolution,
      duration: realDuration,
      durationFormatted,
      thumbnail: thumb,
      backdrop: thumb,
      previewVideoUrl: validPreviewVideo,
      artistOrCreator,
      category,
      tags,
      extractedAt: (/* @__PURE__ */ new Date()).toISOString(),
      verifiedSafe: true,
      sourceKind: raw.sourceKind || "stream",
      playMode: raw.playMode || (isEmbedPlayer ? "external" : "direct"),
      downloadAvailable: isEmbedPlayer || isCatalogCard ? false : void 0,
      verificationStatus: isEmbedPlayer || isCatalogCard ? "html-page" : "unchecked",
      detailPageUrl: raw.detailPageUrl,
      hasDownloadHint: raw.hasDownloadHint,
      siteCategory: raw.siteCategory || inferCategoryFromUrl(baseUrl),
      siteCategories: raw.siteCategory || inferCategoryFromUrl(baseUrl) ? [raw.siteCategory || inferCategoryFromUrl(baseUrl)] : void 0,
      siteCategoryUrl: raw.siteCategoryUrl || (inferCategoryFromUrl(baseUrl) ? baseUrl : void 0),
      uploadDate: raw.uploadDate || pageUploadDate,
      views: raw.views,
      qualityLabel: raw.qualityLabel || resolution,
      keywords,
      ...derivedEp.isEpisode ? {
        seriesKey: derivedEp.seriesKey,
        seriesTitle: derivedEp.seriesTitle,
        seasonNumber: derivedEp.seasonNumber,
        episodeNumber: derivedEp.episodeNumber,
        episodeLabel: derivedEp.episodeLabel
      } : {},
      ...itemDrm ? { drm: itemDrm } : {},
      securityChecks: {
        ssrfClean: true,
        noXss: true,
        validProtocol: true,
        mimeVerified: !isEmbedPlayer && !isCatalogCard
      }
    });
  };
  for (const jItem of jsonLdItems) {
    addCandidate(jItem);
  }
  for (const mItem of microdataItems) {
    addCandidate(mItem);
  }
  const videoRegex = /<(?:video|video-player|media-player|mux-player|bunny-player)\b([^>]*)>([\s\S]*?)<\/(?:video|video-player|media-player|mux-player|bunny-player)>|<(?:video|video-player|media-player|mux-player|bunny-player)\b([^>]*)\/?>/gi;
  let videoMatch;
  while ((videoMatch = videoRegex.exec(sanitized)) !== null) {
    const attrs = videoMatch[1] || videoMatch[3] || "";
    const inner = videoMatch[2] || "";
    const src = extractAttr(attrs, "content-src") || extractAttr(attrs, "cast-src") || extractAttr(attrs, "src") || extractAttr(attrs, "data-src") || extractAttr(attrs, "data-video-src") || extractAttr(attrs, "data-hls-src") || extractAttr(attrs, "data-hls") || extractAttr(attrs, "data-m3u8") || extractAttr(attrs, "data-manifest") || extractAttr(attrs, "data-stream") || extractAttr(attrs, "data-mp4") || extractAttr(attrs, "data-webm") || extractAttr(attrs, "data-url");
    const poster = extractAttr(attrs, "poster") || extractAttr(attrs, "data-poster") || extractAttr(attrs, "data-preview") || extractAttr(attrs, "data-thumbnail");
    const tagTitle = extractAttr(attrs, "title") || extractAttr(attrs, "aria-label") || extractAttr(attrs, "data-title");
    const tagDesc = extractAttr(attrs, "data-description") || extractAttr(attrs, "data-desc");
    const tagDur = parseDurationValue(extractAttr(attrs, "data-duration"));
    const tagRes = resolutionFromDimensions(extractAttr(attrs, "width"), extractAttr(attrs, "height"));
    if (src) {
      addCandidate({
        streamUrl: src,
        mediaType: "video",
        format: /data-hls|data-m3u8|data-manifest/i.test(attrs) && !/\.(?:mp4|webm|mov)/i.test(src) ? "hls" : detectFormat(src),
        thumbnail: poster,
        title: tagTitle,
        description: tagDesc,
        duration: tagDur,
        resolution: tagRes || detectResolution(`${src} ${tagTitle || ""}`)
      });
    }
    const dataSetupRaw = extractAttr(attrs, "data-setup") || extractAttr(attrs, "data-config") || extractAttr(attrs, "data-options");
    if (dataSetupRaw && dataSetupRaw.trim().startsWith("{")) {
      try {
        const decodedSetup = decodeHtmlEntities(dataSetupRaw);
        const setupDrm = extractDrmHintsFromText(decodedSetup, effectiveBaseUrl);
        const setupObj = JSON.parse(decodedSetup);
        if (Array.isArray(setupObj?.sources)) {
          for (const sEntry of setupObj.sources.slice(0, 10)) {
            const sUrl = sEntry?.src || sEntry?.file;
            if (!sUrl) continue;
            addCandidate({
              streamUrl: sUrl,
              mediaType: detectMediaType(sUrl, tagTitle || "", sEntry?.type || ""),
              format: detectFormat(sUrl, sEntry?.type || ""),
              thumbnail: setupObj.poster || poster,
              title: tagTitle,
              resolution: detectResolution(`${sEntry?.label || ""} ${sEntry?.res || ""} ${sUrl} ${tagTitle || ""}`),
              qualityLabel: sEntry?.label ? cleanText(sEntry.label, 24) : void 0,
              ...setupDrm ? { drm: setupDrm } : {}
            });
          }
        }
      } catch {
      }
    }
    const sourceRegex = /<source\b([^>]*)\/?>/gi;
    let sMatch;
    while ((sMatch = sourceRegex.exec(inner)) !== null) {
      const sAttrs = sMatch[1];
      const sSrc = extractAttr(sAttrs, "src") || extractAttr(sAttrs, "data-src");
      const sType = extractAttr(sAttrs, "type") || "";
      const sLabel = extractAttr(sAttrs, "label") || extractAttr(sAttrs, "data-res") || "";
      if (sSrc) {
        const mediaType = detectMediaType(sSrc, tagTitle || "", sType);
        addCandidate({
          streamUrl: sSrc,
          mediaType,
          format: detectFormat(sSrc, sType),
          thumbnail: poster,
          title: tagTitle,
          resolution: detectResolution(`${sLabel} ${sSrc} ${tagTitle || ""}`),
          qualityLabel: sLabel ? cleanText(sLabel, 24) : void 0
        });
      }
    }
  }
  const audioRegex = /<audio\b([^>]*)>([\s\S]*?)<\/audio>|<audio\b([^>]*)\/?>/gi;
  let audioMatch;
  while ((audioMatch = audioRegex.exec(sanitized)) !== null) {
    const attrs = audioMatch[1] || audioMatch[3] || "";
    const inner = audioMatch[2] || "";
    const src = extractAttr(attrs, "src") || extractAttr(attrs, "data-src") || extractAttr(attrs, "data-audio");
    const tagTitle = extractAttr(attrs, "title") || extractAttr(attrs, "aria-label") || extractAttr(attrs, "data-title");
    if (src) {
      addCandidate({
        streamUrl: src,
        mediaType: "audio",
        format: detectFormat(src),
        title: tagTitle
      });
    }
    const sourceRegex = /<source\b([^>]*)\/?>/gi;
    let sMatch;
    while ((sMatch = sourceRegex.exec(inner)) !== null) {
      const sAttrs = sMatch[1];
      const sSrc = extractAttr(sAttrs, "src") || extractAttr(sAttrs, "data-src");
      const sType = extractAttr(sAttrs, "type") || "";
      if (sSrc) {
        addCandidate({
          streamUrl: sSrc,
          mediaType: "audio",
          format: detectFormat(sSrc, sType),
          title: tagTitle
        });
      }
    }
  }
  const metaVideoUrls = [
    ...extractAllMetaContents(sanitized, "og:video(?::secure_url|:url)?"),
    ...extractAllMetaContents(sanitized, "twitter:player:stream")
  ];
  for (const mUrl of metaVideoUrls) {
    if (isDirectMediaUrl(mUrl) || /\/(?:video|stream|media|watch)\//i.test(mUrl)) {
      const direct = isDirectMediaUrl(mUrl);
      addCandidate({
        streamUrl: mUrl,
        mediaType: detectMediaType(mUrl, pageTitle),
        format: direct ? detectFormat(mUrl) : "player",
        title: extractTitleFromUrl(mUrl) || pageTitle,
        thumbnail: ogImage,
        sourceKind: direct ? "stream" : "online-player",
        playMode: direct ? "direct" : "external"
      });
    }
  }
  const twitterPlayer = extractMetaContent(sanitized, "twitter:player");
  if (twitterPlayer && isLikelyOnlinePlayerUrl(twitterPlayer)) {
    addCandidate({
      streamUrl: twitterPlayer,
      mediaType: "video",
      format: "player",
      title: `${pageTitle} - Online Player`,
      thumbnail: ogImage || derivePlayerThumbnail(twitterPlayer),
      sourceKind: "online-player",
      playMode: "external"
    });
  }
  const anchorMediaRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch;
  while ((aMatch = anchorMediaRe.exec(sanitized)) !== null) {
    const attrs = aMatch[1];
    const innerHtml = aMatch[2] || "";
    const href = extractAttr(attrs, "href");
    if (!href) continue;
    const cleanHref = decodeHtmlEntities(href);
    const downloadAttr = extractAttr(attrs, "download") || "";
    const hasDownloadAttr = /\bdownload\b/i.test(attrs);
    const typeAttr = (extractAttr(attrs, "type") || "").toLowerCase();
    const urlIsMedia = isDirectMediaUrl(cleanHref);
    const downloadAttrIsMedia = Boolean(downloadAttr && MEDIA_FILENAME_VALUE_RE.test(downloadAttr));
    const typeAttrIsMedia = typeAttr.startsWith("video/") || typeAttr.startsWith("audio/");
    if (!urlIsMedia && !downloadAttrIsMedia && !typeAttrIsMedia) continue;
    const anchorText = cleanText(innerHtml, 120);
    const attrTitle = cleanText(extractAttr(attrs, "title") || "", 120);
    const fileHint = downloadAttrIsMedia ? downloadAttr : extractMediaFilenameFromUrl(cleanHref);
    const fileTitle = fileHint ? cleanText(fileHint.replace(/\.[a-z0-9]+$/i, "").replace(/[-_]+/g, " "), 120) : extractTitleFromUrl(cleanHref);
    const isGeneric = /^(?:download(?:\s+(?:now|mp4|mkv|video|file|hd|here))?|mirror\s*\d*|link|here|click|watch|play|direct|http|ftp|\d+(\.\d+)?\s*(?:kb|mb|gb)?)$/i.test(anchorText);
    const chosenTitle = (!isGeneric && anchorText.length >= 4 ? anchorText : "") || attrTitle || fileTitle || pageTitle;
    const mediaType = detectMediaType(fileHint || cleanHref, `${anchorText} ${attrTitle}`, typeAttr);
    const format = detectFormat(fileHint || cleanHref, typeAttr);
    const dlDetected = hasDownloadAttr || hasDownloadSymbolOrHint(aMatch[0], anchorText, cleanHref);
    addCandidate({
      streamUrl: cleanHref,
      mediaType,
      format,
      title: chosenTitle,
      thumbnail: ogImage,
      resolution: detectResolution(`${fileHint} ${cleanHref} ${anchorText} ${attrTitle}`),
      hasDownloadHint: dlDetected,
      sourceKind: dlDetected ? "download" : "stream"
    });
  }
  const preloadRe = /<link\b([^>]+)\/?>/gi;
  let pMatch;
  while ((pMatch = preloadRe.exec(sanitized)) !== null) {
    const attrs = pMatch[1];
    const asAttr = (extractAttr(attrs, "as") || "").toLowerCase();
    const href = extractAttr(attrs, "href");
    if ((asAttr === "video" || asAttr === "audio") && href) {
      const cleanHref = decodeHtmlEntities(href);
      addCandidate({
        streamUrl: cleanHref,
        mediaType: asAttr === "audio" ? "audio" : "video",
        format: detectFormat(cleanHref, extractAttr(attrs, "type") || ""),
        title: extractTitleFromUrl(cleanHref) || pageTitle,
        thumbnail: ogImage,
        sourceKind: "stream"
      });
    }
  }
  const dataAttrRe = /\b(?:content-src|cast-src|data-(?:src|video|video-src|stream|hls|hls-src|mp4|mp4-src|manifest|file|audio|media|url|download|download-url))\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  let dMatch;
  while ((dMatch = dataAttrRe.exec(sanitized)) !== null) {
    const candidate = decodeHtmlEntities(dMatch[1] || dMatch[2] || "");
    if (!candidate || !isDirectMediaUrl(candidate)) continue;
    const mediaType = detectMediaType(candidate);
    addCandidate({
      streamUrl: candidate,
      mediaType,
      format: detectFormat(candidate),
      title: extractTitleFromUrl(candidate) || pageTitle,
      thumbnail: ogImage,
      resolution: detectResolution(candidate),
      sourceKind: /download/i.test(dMatch[0]) ? "download" : "stream"
    });
  }
  for (const sItem of scriptMediaItems) {
    addCandidate({
      ...sItem,
      thumbnail: sItem.sourceKind === "catalog" ? sItem.thumbnail : sItem.thumbnail || ogImage
    });
  }
  for (const pItem of onlinePlayerItems) {
    addCandidate({
      ...pItem,
      title: pItem.title || `${pageTitle} - Online Player`,
      thumbnail: pItem.thumbnail || ogImage
    });
  }
  if (includeCatalog) {
    for (const cItem of catalogItems) {
      addCandidate(cItem);
    }
  }
  return items;
}
function resolveDocumentBaseUrl(sanitizedHtml, fallbackUrl) {
  const baseMatch = /<base\b[^>]+href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(sanitizedHtml);
  const rawBase = baseMatch?.[1] ?? baseMatch?.[2] ?? baseMatch?.[3];
  if (!rawBase) return fallbackUrl;
  const resolved = resolveSafeHttpUrl(rawBase, fallbackUrl);
  if (!resolved) return fallbackUrl;
  try {
    const fallbackHost = normalizeDomain(new URL(fallbackUrl).hostname);
    const resolvedHost = normalizeDomain(new URL(resolved).hostname);
    if (resolvedHost !== fallbackHost) return fallbackUrl;
    return resolved;
  } catch {
    return fallbackUrl;
  }
}
var TEMPLATE_OR_INVALID_LINK_RE = /(?:\{|\}|%7b|%7d|\$\(|\\|\/(?:undefined|null|nan)(?:\/|$|\?))/i;
function buildCleanFetchUrl(resolvedUrl) {
  try {
    const u = new URL(resolvedUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    u.hash = "";
    stripTrackingQueryParams(u);
    return u.toString();
  } catch {
    return null;
  }
}
function discoverCrawlLinks(html, baseUrl, visitedUrls = /* @__PURE__ */ new Set(), maxPerBucket = 40) {
  const paginationLinks = [];
  const categoryLinks = [];
  const downloadLinks = [];
  const detailLinks = [];
  const otherLinks = [];
  if (!html || typeof html !== "string") {
    return { paginationLinks, categoryLinks, downloadLinks, detailLinks, otherLinks };
  }
  let baseDomain = "";
  try {
    baseDomain = normalizeDomain(new URL(baseUrl).hostname);
  } catch {
    return { paginationLinks, categoryLinks, downloadLinks, detailLinks, otherLinks };
  }
  const sanitized = sanitizeHtml(html);
  const effectiveBaseUrl = resolveDocumentBaseUrl(sanitized, baseUrl);
  const seen = /* @__PURE__ */ new Set();
  for (const v of visitedUrls) {
    const norm = normalizeCrawlUrl(v);
    if (norm) seen.add(norm);
  }
  const tryClassify = (rawHref, relAttr, text, forcePagination = false, rawHtmlSnippet = "", anchorAttrs = "") => {
    const trimmedHref = rawHref.trim();
    if (!trimmedHref || trimmedHref.startsWith("#") || TEMPLATE_OR_INVALID_LINK_RE.test(trimmedHref)) return;
    const resolved = resolveSafeHttpUrl(trimmedHref, effectiveBaseUrl);
    if (!resolved || TEMPLATE_OR_INVALID_LINK_RE.test(resolved)) return;
    const dedupeKey = normalizeCrawlUrl(resolved);
    if (!dedupeKey || seen.has(dedupeKey)) return;
    const fetchUrl = buildCleanFetchUrl(resolved);
    if (!fetchUrl) return;
    let parsed;
    try {
      parsed = new URL(fetchUrl);
    } catch {
      return;
    }
    if (normalizeDomain(parsed.hostname) !== baseDomain) return;
    if (isDirectMediaUrl(fetchUrl) || NON_HTML_EXT_RE.test(parsed.pathname) || SKIP_PATH_RE.test(parsed.pathname + parsed.search)) {
      return;
    }
    const relLower = relAttr.toLowerCase();
    const textClean = cleanText(text, 80);
    const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const role = classifyExtractedLink(fetchUrl, {
      baseUrl,
      linkText: textClean,
      relAttr: relLower,
      anchorAttrs,
      hasCardMedia: /<(?:img|picture|video)\b/i.test(rawHtmlSnippet),
      rawSnippet: rawHtmlSnippet
    });
    if (forcePagination || role === "page-link") {
      if (paginationLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        paginationLinks.push(fetchUrl);
      }
      return;
    }
    if (role === "category-link") {
      if (categoryLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        categoryLinks.push(fetchUrl);
      }
      return;
    }
    if (role === "play-link" || hasDownloadSymbolOrHint(rawHtmlSnippet, textClean, pathAndQuery)) {
      if (downloadLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        downloadLinks.push(fetchUrl);
      }
      return;
    }
    if (role === "video-title" || MEDIA_PAGE_HINT_RE.test(pathAndQuery) || MEDIA_PAGE_HINT_RE.test(textClean)) {
      if (detailLinks.length < maxPerBucket) {
        seen.add(dedupeKey);
        detailLinks.push(fetchUrl);
      }
      return;
    }
    if (otherLinks.length < maxPerBucket) {
      seen.add(dedupeKey);
      otherLinks.push(fetchUrl);
    }
  };
  const linkTagRe = /<link\b([^>]+)\/?>/gi;
  let lMatch;
  while ((lMatch = linkTagRe.exec(sanitized)) !== null) {
    const attrs = lMatch[1];
    const rel = extractAttr(attrs, "rel") || "";
    const href = extractAttr(attrs, "href");
    if (href && rel.toLowerCase().includes("next")) {
      tryClassify(href, rel, "next", true, lMatch[0], attrs);
    }
  }
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch;
  while ((aMatch = anchorRe.exec(sanitized)) !== null) {
    const attrs = aMatch[1];
    const inner = aMatch[2] || "";
    const href = extractAttr(attrs, "href");
    if (!href) continue;
    const rel = extractAttr(attrs, "rel") || "";
    const ariaLabel = extractAttr(attrs, "aria-label") || "";
    const titleAttr = extractAttr(attrs, "title") || "";
    tryClassify(href, rel, `${inner} ${ariaLabel} ${titleAttr}`.trim(), false, aMatch[0], attrs);
  }
  return { paginationLinks, categoryLinks, downloadLinks, detailLinks, otherLinks };
}
function detectFormat(url, mime = "") {
  const lowerMime = mime.toLowerCase();
  if (lowerMime.includes("mpegurl")) return "hls";
  if (lowerMime.includes("dash+xml")) return "dash";
  if (lowerMime.includes("webm")) return "webm";
  if (lowerMime.includes("quicktime")) return "mov";
  if (lowerMime.includes("mp4")) return "mp4";
  if (lowerMime.includes("mpeg") && lowerMime.includes("audio")) return "mp3";
  const clean = url.split(/[?#]/)[0].toLowerCase();
  if (clean.endsWith(".mp4")) return "mp4";
  if (clean.endsWith(".m4v")) return "m4v";
  if (clean.endsWith(".webm")) return "webm";
  if (clean.endsWith(".mov")) return "mov";
  if (clean.endsWith(".mkv")) return "mkv";
  if (clean.endsWith(".ogv")) return "ogv";
  if (clean.endsWith(".avi")) return "avi";
  if (clean.endsWith(".flv")) return "flv";
  if (clean.endsWith(".m3u8")) return "hls";
  if (clean.endsWith(".mpd")) return "dash";
  if (clean.endsWith(".mp3")) return "mp3";
  if (clean.endsWith(".m4a")) return "m4a";
  if (clean.endsWith(".ogg")) return "ogg";
  if (clean.endsWith(".opus")) return "opus";
  if (clean.endsWith(".wav")) return "wav";
  if (clean.endsWith(".aac")) return "aac";
  if (clean.endsWith(".flac")) return "flac";
  return "mp4";
}
function extractTitleFromUrl(url) {
  try {
    const filename = new URL(url).pathname.split("/").pop() || "";
    const stripped = decodeURIComponent(filename).replace(/\.[a-z0-9]+$/i, "").replace(/[-_]+/g, " ");
    return cleanText(stripped, 120);
  } catch {
    return "";
  }
}
function formatDuration(sec) {
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${s < 10 ? "0" : ""}${s}`;
}
function estimateDuration(title) {
  const t = title.toLowerCase();
  if (t.includes("trailer") || t.includes("teaser")) return 145;
  if (t.includes("short") || t.includes("clip")) return 88;
  if (t.includes("song") || t.includes("track") || t.includes("music")) return 224;
  return 620;
}
function defaultThumbnail(_mediaType) {
  return "";
}
function generateTags(title, category, type) {
  const tags = [type.toUpperCase(), category];
  const words = title.split(/\s+/).filter((w) => w.length > 3);
  for (const w of words.slice(0, 3)) {
    tags.push(w.replace(/[^a-zA-Z0-9]/g, ""));
  }
  return Array.from(new Set(tags)).filter(Boolean);
}

// src/security/linkPicker.ts
var AD_OR_SPAM_DOMAIN_RE = /(?:doubleclick\.net|googlesyndication\.com|googleadservices\.com|googletagmanager\.com|google-analytics\.com|adsterra|popads\.net|popcash\.net|propellerads|exoclick|juicyads|trafficjunky|hilltopads|onclickads|clickadu|galaksion|monetag|outbrain\.com|taboola\.com|mgid\.com|revcontent\.com|criteo\.com|pubmatic\.com|openx\.net|rubiconproject\.com|adnxs\.com|adservice\.|adserver\.|amazon-adsystem|facebook\.com\/tr|mc\.yandex|mixpanel|amplitude|hotjar|recaptcha|hcaptcha|challenges\.cloudflare|consent\.|cookiebot|onetrust|stripe\.com|paypal\.com|play\.google\.com\/store|apps\.apple\.com|t\.me\/|telegram\.me\/|wa\.me\/|chat\.whatsapp\.com)/i;
var AD_OR_SPAM_PATH_RE = /(?:^|\/)(?:wp-admin|wp-includes|wp-json|xmlrpc\.php|feed|comments|login|logout|signin|signout|signup|register|auth|account|cart|checkout|privacy|terms|cookie|contact|faq|about|dmca|report|abuse|ads?|banner|popunder|popup|sponsor|promo|affiliate|casino|betting|slots|install-extension|allow-notifications)(?:\/|$|\?)/i;
var AD_OR_SPAM_TEXT_RE = /\b(?:bet\s*now|casino|slots?|poker|jackpot|install\s*(?:extension|app|vpn|codec|update|plugin)|sign\s*up\s*free|claim\s*bonus|advertisement|sponsored\s*(?:ad|link)?|join\s*telegram|whatsapp\s*group|allow\s*notifications|enable\s*cookies|click\s*allow)\b/i;
var NON_MEDIA_ASSET_EXT_RE = /\.(?:css|js|mjs|cjs|json|xml|rss|atom|png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff|pdf|zip|rar|7z|tar|gz|woff2?|ttf|eot|otf|apk|exe|msi|dmg)(?:[?#]|$)/i;
var PLAY_OR_DOWNLOAD_CTA_RE = /\b(?:download(?:\s+(?:now|here|file|video|mp4|hd|link))?|get\s*link|generate\s*link|create\s*link|direct\s*(?:link|download)|fast\s*download|mirror\s*\d*|server\s*\d*|watch\s*(?:now|online|here|video|episode)|tap\s*to\s*watch|play\s*(?:now|video|stream|episode)?|stream\s*(?:now|hd)?|video\s*source|jw\s*player|plyr(?:\s*player)?|continue(?:\s+to\s+(?:video|link|download))?|proceed(?:\s+to\s+(?:video|link|download))?|skip\s*(?:ad|ads|timer|countdown)?|go\s*to\s*(?:link|video|download)|unlock\s*(?:link|video)|verify(?:\s+link|\s+human)?|open\s*(?:player|video|link)|fetch\s*link|1080p|720p|480p|360p|2160p|4k|uhd|hd\s*mp4)\b/i;
var LINK_PATH_HINT_RE = /(?:\/(?:player|embed|play|watch|download|dl|stream|mirror|file|get|go|out|redirect|link|server|video|v|e|d)\b|[?&](?:dl|download|file|video|video_id|vid|stream|mirror|server|id|embed|play|v|e)=)/i;
var WRAPPER_PARAM_KEYS = [
  "url",
  "u",
  "target",
  "dest",
  "destination",
  "link",
  "go",
  "next",
  "redirect",
  "redirect_url",
  "redirect_uri",
  "return",
  "r",
  "ref_url",
  "to",
  "out",
  "file",
  "dl",
  "src",
  "embed",
  "q",
  "data",
  "token"
];
var WALLED_EMBED_HOST_RE = /(?:^|\.)(?:youtube\.com|youtube-nocookie\.com|youtu\.be|vimeo\.com|dailymotion\.com|twitch\.tv)$/i;
var WALLED_MIRROR_HINT_RE = /#(?:vimeo|youtube|dailymotion|twitch)\b|\b(?:vimeo|dailymotion|youtube)\b/i;
var DIRECT_PLAYER_MIRROR_HINT_RE = /\b(?:jw\s*player|plyr(?:\s*player)?|hls|m3u8|mp4|stream\s*server|tap\s*to\s*watch)\b/i;
var SEARCH_OR_NON_VIDEO_FORM_ATTR_RE = /\b(?:role\s*=\s*["']?search["']?|search[-_]?(?:form|box|bar|widget|wrap)|wp-block-search|newsletter|subscribe|comment[-_]?form|login[-_]?form|respond)\b/i;
var SEARCH_OR_EMAIL_INPUT_RE = /<input\b[^>]*(?:\btype\s*=\s*["']?(?:search|email)["']?|\bname\s*=\s*["']?(?:s|search|query|keyword|term|email|comment|author)["']?)/i;
function decodeEntitiesLite(raw) {
  return raw.replace(/&amp;/gi, "&").replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
    const cp = parseInt(hex, 16);
    return Number.isFinite(cp) && cp > 0 && cp <= 1114111 ? String.fromCodePoint(cp) : "";
  }).replace(/&#(\d+);/g, (_, dec) => {
    const cp = parseInt(dec, 10);
    return Number.isFinite(cp) && cp > 0 && cp <= 1114111 ? String.fromCodePoint(cp) : "";
  });
}
function readAttr(attrs, name) {
  if (!attrs) return void 0;
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\\x60]+))`, "i");
  const m = re.exec(attrs);
  const val = m?.[1] ?? m?.[2] ?? m?.[3];
  return val !== void 0 ? decodeEntitiesLite(val.trim()) : void 0;
}
function stripTagsText(raw, maxLen = 140) {
  return decodeEntitiesLite(raw.replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim().slice(0, maxLen);
}
function tryDecodeBase64HttpUrl(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(trimmed)) return null;
  if (!/^(?:aHR0cDov|aHR0cHM6Ly)/i.test(trimmed)) return null;
  try {
    const std = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const padded = std + "=".repeat((4 - std.length % 4) % 4);
    if (typeof atob !== "function") return null;
    const decoded = atob(padded).trim();
    if (/^https?:\/\//i.test(decoded)) {
      return decoded;
    }
  } catch {
  }
  return null;
}
var PATH_REDIRECT_KEYS = /* @__PURE__ */ new Set([
  "url",
  "target",
  "dest",
  "destination",
  "redirect",
  "redirect_url",
  "redirect_uri",
  "next",
  "go",
  "to",
  "out"
]);
function unwrapWrappedTargetUrl(rawUrl, baseUrl) {
  const initialSafe = resolveSafeHttpUrl(rawUrl, baseUrl);
  if (!initialSafe) return "";
  let current = initialSafe;
  for (let pass = 0; pass < 2; pass++) {
    let parsed;
    try {
      parsed = new URL(current);
    } catch {
      break;
    }
    let extracted = "";
    for (const key of WRAPPER_PARAM_KEYS) {
      const val = parsed.searchParams.get(key);
      if (!val) continue;
      let candidate = val.trim();
      for (let d = 0; d < 2; d++) {
        if (/^(?:https?(?::|%3a)|%2f)/i.test(candidate)) {
          try {
            candidate = decodeURIComponent(candidate);
          } catch {
            break;
          }
        }
      }
      if (!/^(?:https?:)?\/\//i.test(candidate)) {
        const b64 = tryDecodeBase64HttpUrl(candidate);
        if (b64) {
          candidate = b64;
        } else if (!(PATH_REDIRECT_KEYS.has(key) && candidate.startsWith("/") && !candidate.startsWith("//"))) {
          continue;
        }
      }
      const safeTarget = resolveSafeHttpUrl(candidate, current);
      if (safeTarget && !AD_OR_SPAM_DOMAIN_RE.test(safeTarget)) {
        extracted = safeTarget;
        break;
      }
    }
    if (!extracted || extracted === current) break;
    current = extracted;
  }
  return current;
}
function isLikelyAdOrSpamUrl(rawUrl, contextText = "") {
  if (!rawUrl || typeof rawUrl !== "string") return true;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.startsWith("#")) return true;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return true;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return true;
  if (AD_OR_SPAM_DOMAIN_RE.test(trimmed)) return true;
  if (NON_MEDIA_ASSET_EXT_RE.test(parsed.pathname)) return true;
  if (AD_OR_SPAM_PATH_RE.test(parsed.pathname + parsed.search) && !isDirectMediaUrl(trimmed)) return true;
  if (contextText && AD_OR_SPAM_TEXT_RE.test(contextText) && !PLAY_OR_DOWNLOAD_CTA_RE.test(contextText)) {
    return true;
  }
  return false;
}
function scoreHtmlCandidate(url, baseKind, label, hasDownloadAttr, insideChrome) {
  if (isDirectMediaUrl(url)) return 100;
  let score = 45;
  if (baseKind === "meta-refresh") score = 92;
  else if (baseKind === "js-redirect") score = 90;
  else if (baseKind === "form-action") score = 84;
  else if (baseKind === "embed-player") score = 76;
  else if (baseKind === "cta-link") score = 72;
  const combined = `${label} ${url}`;
  if (hasDownloadAttr || hasDownloadSymbolOrHint("", label, url)) score += 14;
  if (PLAY_OR_DOWNLOAD_CTA_RE.test(label)) score += 12;
  if (LINK_PATH_HINT_RE.test(url)) score += 10;
  if (/\b(?:mp4|1080p|720p|480p|4k|uhd|m3u8|hls|direct)\b/i.test(combined)) score += 8;
  if (/\b(?:skip|continue|proceed|get\s*link|unlock)\b/i.test(label)) score += 10;
  if (DIRECT_PLAYER_MIRROR_HINT_RE.test(label)) score += 8;
  if (WALLED_MIRROR_HINT_RE.test(combined)) score -= 18;
  if (insideChrome && !PLAY_OR_DOWNLOAD_CTA_RE.test(label)) score -= 45;
  return score;
}
function extractRedirectUrlFromOnclick(onclickValue, baseUrl) {
  if (!onclickValue) return "";
  const m = /(?:location(?:\s*\.\s*(?:href|replace|assign))?\s*(?:=|\()\s*|window\.open\s*\(\s*|openLink\s*\(\s*)["']([^"']+)["']/i.exec(
    onclickValue
  );
  if (!m?.[1]) return "";
  return unwrapWrappedTargetUrl(m[1], baseUrl);
}
function extractRedirectAndPickerCandidates(rawHtml, pageUrl) {
  if (!rawHtml || typeof rawHtml !== "string") return [];
  const sanitized = sanitizeHtml(rawHtml);
  const effectiveBase = resolveDocumentBaseUrl(sanitized, pageUrl);
  const pageNorm = normalizeCrawlUrl(pageUrl);
  const byNormUrl = /* @__PURE__ */ new Map();
  const register = (rawCandidate, kind, label = "", hasDownloadAttr = false, insideChrome = false) => {
    if (!rawCandidate || /[{}$\\]/.test(rawCandidate) && !rawCandidate.startsWith("http")) return;
    const unwrapped = unwrapWrappedTargetUrl(rawCandidate, effectiveBase);
    if (!unwrapped) return;
    const norm = normalizeCrawlUrl(unwrapped);
    if (!norm || norm === pageNorm) return;
    if (isLikelyAdOrSpamUrl(unwrapped, label)) return;
    const cleanLabel = stripTagsText(label, 120);
    const score = scoreHtmlCandidate(unwrapped, kind, cleanLabel, hasDownloadAttr, insideChrome);
    if (score < 40) return;
    const resolvedKind = isDirectMediaUrl(unwrapped) ? "direct-media" : kind;
    const existing = byNormUrl.get(norm);
    if (!existing || score > existing.score) {
      byNormUrl.set(norm, {
        url: unwrapped,
        score,
        kind: resolvedKind,
        label: cleanLabel || existing?.label
      });
    }
  };
  const metaRefreshRe = /<meta\b([^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*)>/gi;
  let mrMatch;
  while ((mrMatch = metaRefreshRe.exec(sanitized)) !== null) {
    const content = readAttr(mrMatch[1] || "", "content") || "";
    const urlPart = /\burl\s*=\s*['"]?([^'">\s]+)['"]?/i.exec(content)?.[1];
    if (urlPart) {
      register(urlPart, "meta-refresh", "Meta redirect");
    }
  }
  const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
  let scMatch;
  let scriptsChecked = 0;
  while ((scMatch = scriptRe.exec(rawHtml)) !== null && scriptsChecked < 30) {
    scriptsChecked++;
    const body = scMatch[1];
    if (!body || body.length > 3e5) continue;
    const unescaped = body.replace(/\\\//g, "/").replace(/\\u002f/gi, "/").replace(/\\u0026/gi, "&").replace(/\\u003d/gi, "=").replace(/\\u003f/gi, "?").replace(/\\x2f/gi, "/").replace(/\\x26/gi, "&").replace(/&amp;/gi, "&");
    const jsRedirectPatterns = [
      /(?:window|top|self|document)?\s*\.\s*location(?:\s*\.\s*(?:href|replace|assign))?\s*(?:=|\()\s*["']([^"'\s<>]{6,1500})["']/gi,
      /(?:redirectUrl|redirect_url|targetUrl|target_url|downloadUrl|download_url|streamUrl|stream_url|videoUrl|video_url|playUrl|play_url|finalUrl|nextUrl|goUrl|mirrorUrl)\s*[:=]\s*["']([^"'\s<>]{6,1500})["']/gi,
      /window\.open\s*\(\s*["']([^"'\s<>]{6,1500})["']/gi
    ];
    for (const pat of jsRedirectPatterns) {
      let m;
      pat.lastIndex = 0;
      while ((m = pat.exec(unescaped)) !== null) {
        register(m[1], "js-redirect", "Script redirect");
      }
    }
    const atobRe = /atob\s*\(\s*["']([A-Za-z0-9+/=_-]{12,1500})["']\s*\)/gi;
    let bMatch;
    while ((bMatch = atobRe.exec(unescaped)) !== null) {
      const decodedUrl = tryDecodeBase64HttpUrl(bMatch[1]);
      if (decodedUrl) {
        register(decodedUrl, "js-redirect", "Decoded redirect");
      }
    }
  }
  const chromeRanges = [];
  const chromeRe = /<(nav|footer)\b[^>]*>[\s\S]*?<\/\1>/gi;
  let crMatch;
  while ((crMatch = chromeRe.exec(sanitized)) !== null) {
    chromeRanges.push([crMatch.index, crMatch.index + crMatch[0].length]);
  }
  const isInChrome = (pos) => chromeRanges.some(([s, e]) => pos >= s && pos < e);
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fMatch;
  while ((fMatch = formRe.exec(sanitized)) !== null) {
    const fAttrs = fMatch[1] || "";
    const fInner = fMatch[2] || "";
    const action = readAttr(fAttrs, "action");
    const method = (readAttr(fAttrs, "method") || "get").toLowerCase();
    if (!action || method === "post") continue;
    if (SEARCH_OR_NON_VIDEO_FORM_ATTR_RE.test(fAttrs) || SEARCH_OR_EMAIL_INPUT_RE.test(fInner)) continue;
    const baseAction = resolveSafeHttpUrl(action, effectiveBase);
    if (!baseAction) continue;
    try {
      const formUrl = new URL(baseAction);
      const inputRe = /<input\b([^>]*)\/?>/gi;
      let iMatch;
      while ((iMatch = inputRe.exec(fInner)) !== null) {
        const iAttrs = iMatch[1] || "";
        const name = readAttr(iAttrs, "name");
        const value = readAttr(iAttrs, "value");
        if (name && value !== void 0 && !formUrl.searchParams.has(name)) {
          formUrl.searchParams.set(name, value);
        }
      }
      const btnText = stripTagsText(fInner, 100);
      if (/^(?:search|go|find|subscribe|sign\s*up|login|submit\s*comment)$/i.test(btnText) && formUrl.pathname === "/" && !formUrl.search) {
        continue;
      }
      register(formUrl.toString(), "form-action", btnText || "Continue form", /\bdownload\b/i.test(fInner), isInChrome(fMatch.index));
    } catch {
    }
  }
  const buttonRe = /<button\b([^>]*)>([\s\S]*?)<\/button>/gi;
  let btnMatch;
  while ((btnMatch = buttonRe.exec(sanitized)) !== null) {
    const attrs = btnMatch[1] || "";
    const label = stripTagsText(
      `${btnMatch[2] || ""} ${readAttr(attrs, "title") || ""} ${readAttr(attrs, "aria-label") || ""}`,
      120
    );
    const dataAttrs = ["data-url", "data-href", "data-link", "data-download", "data-stream", "data-player", "data-embed", "data-video", "data-file", "data-mirror", "data-src"];
    for (const dAttr of dataAttrs) {
      const val = readAttr(attrs, dAttr);
      if (val) {
        register(val, "cta-link", label, dAttr.includes("download"), isInChrome(btnMatch.index));
      }
    }
    const onclickAttr = readAttr(attrs, "onclick");
    if (onclickAttr) {
      const ocUrl = extractRedirectUrlFromOnclick(onclickAttr, effectiveBase);
      if (ocUrl) register(ocUrl, "cta-link", label, /\bdownload\b/i.test(label), isInChrome(btnMatch.index));
    }
  }
  const figureRanges = [];
  const figureRe = /<figure\b[^>]*>([\s\S]*?)<\/figure>/gi;
  let figMatch;
  while ((figMatch = figureRe.exec(sanitized)) !== null) {
    if (figMatch[1].length <= 2400) {
      figureRanges.push({
        start: figMatch.index,
        end: figMatch.index + figMatch[0].length,
        contextText: stripTagsText(figMatch[1], 140)
      });
    }
  }
  const anchorRe = /<a\b([^>]+)>([\s\S]*?)<\/a>/gi;
  let aMatch;
  while ((aMatch = anchorRe.exec(sanitized)) !== null) {
    const attrs = aMatch[1] || "";
    const inner = aMatch[2] || "";
    const href = readAttr(attrs, "href");
    const onclickUrl = extractRedirectUrlFromOnclick(readAttr(attrs, "onclick") || "", effectiveBase);
    const dataUrl = readAttr(attrs, "data-url") || readAttr(attrs, "data-href") || readAttr(attrs, "data-link") || readAttr(attrs, "data-download") || readAttr(attrs, "data-stream") || readAttr(attrs, "data-player") || readAttr(attrs, "data-embed");
    const imgAttrsMatch = /<img\b([^>]*)>/i.exec(inner);
    const imgAltHint = imgAttrsMatch ? `${readAttr(imgAttrsMatch[1], "alt") || ""} ${readAttr(imgAttrsMatch[1], "title") || ""}` : "";
    const enclosingFigure = figureRanges.find((f) => aMatch.index >= f.start && aMatch.index < f.end);
    const label = stripTagsText(
      `${inner} ${imgAltHint} ${readAttr(attrs, "title") || ""} ${readAttr(attrs, "aria-label") || ""} ${enclosingFigure?.contextText || ""}`,
      140
    );
    const hasDownloadAttr = /\bdownload\b/i.test(attrs);
    const inChrome = isInChrome(aMatch.index);
    if (dataUrl) register(dataUrl, "cta-link", label, hasDownloadAttr, inChrome);
    if (onclickUrl) register(onclickUrl, "cta-link", label, hasDownloadAttr, inChrome);
    if (href) {
      const isActionableHint = hasDownloadAttr || PLAY_OR_DOWNLOAD_CTA_RE.test(label) || LINK_PATH_HINT_RE.test(href) || isDirectMediaUrl(href);
      if (isActionableHint || !inChrome) {
        register(
          href,
          PLAY_OR_DOWNLOAD_CTA_RE.test(label) || hasDownloadAttr ? "cta-link" : "mirror-link",
          label,
          hasDownloadAttr,
          inChrome
        );
      }
    }
  }
  const iframeRe = /<iframe\b([^>]*)>/gi;
  let ifMatch;
  while ((ifMatch = iframeRe.exec(rawHtml)) !== null) {
    const attrs = ifMatch[1] || "";
    const src = readAttr(attrs, "src") || readAttr(attrs, "data-src") || readAttr(attrs, "data-embed") || readAttr(attrs, "data-player");
    if (!src) continue;
    const safeIframeUrl = resolveSafeHttpUrl(src, effectiveBase);
    if (!safeIframeUrl || !isLikelyOnlinePlayerUrl(safeIframeUrl)) continue;
    try {
      const host = new URL(safeIframeUrl).hostname.toLowerCase();
      if (WALLED_EMBED_HOST_RE.test(host)) continue;
    } catch {
      continue;
    }
    register(safeIframeUrl, "embed-player", readAttr(attrs, "title") || "Embed player");
  }
  return Array.from(byNormUrl.values()).sort((a, b) => b.score - a.score);
}
function rankPlayableItem(item) {
  if (item.verificationStatus === "blocked" || item.verificationStatus === "unreachable" || item.sourceKind !== "online-player" && item.verificationStatus === "html-page") {
    return -1;
  }
  if (item.playMode !== "external" && item.verificationStatus === "verified" && item.format === "mp4") return 7;
  if (item.playMode !== "external" && item.format === "mp4") return 6;
  if (item.playMode !== "external" && (item.format === "hls" || item.format === "dash")) return 5;
  if (item.playMode !== "external" && ["webm", "m4v", "mov", "ogv"].includes(item.format)) return 4;
  if (item.playMode !== "external") return 3;
  if (item.sourceKind === "online-player") {
    try {
      const host = new URL(item.streamUrl).hostname.toLowerCase();
      return WALLED_EMBED_HOST_RE.test(host) ? 1 : 2;
    } catch {
      return 1;
    }
  }
  return 0;
}
function hasUsableDirectPlayableStream(items) {
  return items.some(
    (item) => item.mediaType === "video" && item.playMode !== "external" && item.verificationStatus !== "html-page" && item.verificationStatus !== "blocked" && item.verificationStatus !== "unreachable"
  );
}
async function resolvePlayableLinkWithHops(params) {
  const maxHops = Math.max(1, Math.min(params.maxHops ?? 4, 6));
  const maxFetches = Math.max(2, Math.min(params.maxFetches ?? 7, 10));
  const totalBudgetMs = Math.max(3e3, Math.min(params.totalBudgetMs ?? 12e3, 2e4));
  const startTime = Date.now();
  const { initialPage, mp4Only, fetchPage, probeHead, signal } = params;
  const items = [];
  const seenStreams = /* @__PURE__ */ new Set();
  const visitedPages = /* @__PURE__ */ new Set();
  const hopsVisited = [initialPage.finalUrl];
  let pageMeta = {};
  const initialNorm = normalizeCrawlUrl(initialPage.finalUrl);
  if (initialNorm) visitedPages.add(initialNorm);
  const pushUniqueItems = (incoming, refererPage) => {
    for (const item of incoming) {
      if (item.mediaType !== "video") continue;
      const key = item.streamUrl.split("#")[0];
      if (!key || seenStreams.has(key)) continue;
      seenStreams.add(key);
      items.push(refererPage && !item.sourceUrl ? { ...item, sourceUrl: refererPage } : item);
    }
  };
  const probePendingDownloads = async (refererUrl) => {
    if (!probeHead) return;
    const toProbe = items.filter(
      (i) => i.sourceKind === "download" && i.playMode !== "external" && i.verificationStatus === "unchecked"
    ).slice(0, 3);
    if (toProbe.length === 0) return;
    const probes = await Promise.all(
      toProbe.map(
        (candidate) => probeHead(candidate.streamUrl, refererUrl).catch(
          () => ({
            finalUrl: candidate.streamUrl,
            statusCode: 0,
            isDownloadableFile: false
          })
        )
      )
    );
    probes.forEach((probe, idx) => {
      const target = toProbe[idx];
      const accepted = probe.isDownloadableFile;
      target.downloadAvailable = accepted;
      target.verificationStatus = probe.blocked ? "blocked" : accepted ? "verified" : probe.statusCode >= 200 && probe.statusCode < 400 ? "html-page" : "unreachable";
      if (accepted && probe.finalUrl) {
        target.streamUrl = probe.finalUrl;
        target.playMode = "direct";
      }
      if (probe.fileSizeBytes) {
        target.fileSizeBytes = probe.fileSizeBytes;
        target.fileSizeFormatted = formatFileSize(probe.fileSizeBytes);
      }
    });
  };
  const extractHtmlPageStreams = (rawHtml, finalUrl, allowRelaxedFormats) => {
    let extracted = extractMediaFromHtml(rawHtml, finalUrl, {
      mp4Only,
      includeCatalog: false
    }).filter((i) => i.mediaType === "video");
    if (!extracted.some((i) => i.playMode !== "external") && (mp4Only || allowRelaxedFormats)) {
      const relaxed = extractMediaFromHtml(rawHtml, finalUrl, {
        mp4Only: false,
        includeCatalog: false
      }).filter(
        (i) => i.mediaType === "video" && (i.sourceKind === "online-player" || ["mp4", "hls", "dash", "webm", "m4v", "mov", "ogv", "mkv", "avi", "flv", "ts"].includes(
          i.format.toLowerCase()
        ))
      );
      if (relaxed.length > 0) {
        extracted = relaxed;
      }
    }
    return extracted;
  };
  const inspectBinaryResponse = (res) => {
    const ct = String(res.headers["content-type"] || "").toLowerCase();
    const looksBinary = Boolean(res.isBinaryMedia) || ct.startsWith("video/") || ct.startsWith("audio/") || ct.includes("mpegurl") || ct.includes("dash+xml") || Boolean(res.detectedFilename) || (ct.includes("octet-stream") || ct.includes("force-download")) && isDirectMediaUrl(res.finalUrl);
    if (!looksBinary) return null;
    const direct = buildDirectMediaItem(res.finalUrl, ct, res.detectedFilename || "", res.fileSizeBytes);
    if (!direct || direct.mediaType !== "video") return null;
    const allowed = !mp4Only || direct.format === "hls" || direct.format === "dash" || ["mp4", "webm", "m4v", "mov", "ogv"].includes(direct.format) || isMp4VideoUrlOrFile(res.finalUrl, ct, res.detectedFilename || "");
    if (!allowed) return null;
    direct.verificationStatus = "verified";
    direct.downloadAvailable = true;
    direct.playMode = "direct";
    return direct;
  };
  const initialMeta = !initialPage.isBinaryMedia && initialPage.statusCode < 400 ? extractPageVisualMetadata(initialPage.body, initialPage.finalUrl) : {};
  let initialHostname = "";
  try {
    initialHostname = new URL(initialPage.finalUrl).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
  }
  const directInitial = inspectBinaryResponse(initialPage);
  if (directInitial) {
    pushUniqueItems([directInitial], initialPage.finalUrl);
  } else if (initialPage.statusCode < 400) {
    pageMeta = { ...initialMeta };
    pushUniqueItems(extractHtmlPageStreams(initialPage.body, initialPage.finalUrl, true), initialPage.finalUrl);
    await probePendingDownloads(initialPage.finalUrl);
  }
  if (!hasUsableDirectPlayableStream(items) && initialPage.statusCode < 400 && !initialPage.isBinaryMedia) {
    const queue = [];
    const queuedSet = /* @__PURE__ */ new Set();
    const enqueueCandidatesFromHtml = (html, pageUrl, depth) => {
      if (depth > maxHops) return;
      const candidates = extractRedirectAndPickerCandidates(html, pageUrl);
      for (const cand of candidates) {
        if (cand.kind === "direct-media") {
          const direct = buildDirectMediaItem(cand.url);
          if (direct && direct.mediaType === "video") {
            if (cand.label && !/^Resolved/i.test(cand.label)) {
              direct.resolution = detectResolution(`${cand.label} ${cand.url}`) || direct.resolution;
            }
            pushUniqueItems([direct], pageUrl);
            continue;
          }
        }
        if (cand.score < 54) continue;
        const norm = normalizeCrawlUrl(cand.url);
        if (!norm || visitedPages.has(norm) || queuedSet.has(norm)) continue;
        queuedSet.add(norm);
        queue.push({
          url: cand.url,
          refererUrl: pageUrl,
          depth,
          score: cand.score,
          label: cand.label
        });
      }
      for (const it of items) {
        if (it.verificationStatus === "html-page" && it.sourceKind === "download") {
          const norm = normalizeCrawlUrl(it.streamUrl);
          if (norm && !visitedPages.has(norm) && !queuedSet.has(norm)) {
            queuedSet.add(norm);
            queue.push({
              url: it.streamUrl,
              refererUrl: pageUrl,
              depth,
              score: 88,
              label: it.title
            });
          }
        }
      }
    };
    enqueueCandidatesFromHtml(initialPage.body, initialPage.finalUrl, 1);
    await probePendingDownloads(initialPage.finalUrl);
    let fetchesUsed = 0;
    while (!hasUsableDirectPlayableStream(items) && queue.length > 0 && fetchesUsed < maxFetches) {
      if (signal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      if (Date.now() - startTime >= totalBudgetMs - 1e3) {
        break;
      }
      queue.sort((a, b) => b.score !== a.score ? b.score - a.score : a.depth - b.depth);
      const next = queue.shift();
      const norm = normalizeCrawlUrl(next.url);
      if (!norm || visitedPages.has(norm)) continue;
      visitedPages.add(norm);
      fetchesUsed++;
      try {
        const hopRes = await fetchPage(next.url, next.refererUrl);
        hopsVisited.push(hopRes.finalUrl);
        const hopFinalNorm = normalizeCrawlUrl(hopRes.finalUrl);
        if (hopFinalNorm) visitedPages.add(hopFinalNorm);
        const hopDirect = inspectBinaryResponse(hopRes);
        if (hopDirect) {
          pushUniqueItems([hopDirect], hopRes.finalUrl);
          break;
        }
        if (hopRes.statusCode < 400 && hopRes.body) {
          const hopMeta = extractPageVisualMetadata(hopRes.body, hopRes.finalUrl);
          if (!pageMeta.thumbnail && hopMeta.thumbnail) pageMeta.thumbnail = hopMeta.thumbnail;
          if (!pageMeta.previewVideoUrl && hopMeta.previewVideoUrl) pageMeta.previewVideoUrl = hopMeta.previewVideoUrl;
          if (!pageMeta.description && hopMeta.description) pageMeta.description = hopMeta.description;
          const extracted = extractHtmlPageStreams(hopRes.body, hopRes.finalUrl, true);
          pushUniqueItems(extracted, hopRes.finalUrl);
          await probePendingDownloads(hopRes.finalUrl);
          if (hasUsableDirectPlayableStream(items)) {
            break;
          }
          if (next.depth < maxHops) {
            enqueueCandidatesFromHtml(hopRes.body, hopRes.finalUrl, next.depth + 1);
            await probePendingDownloads(hopRes.finalUrl);
          }
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") throw err;
      }
    }
  }
  const usableItems = items.filter(
    (i) => i.verificationStatus !== "blocked" && i.verificationStatus !== "unreachable" && (i.sourceKind === "online-player" || i.verificationStatus !== "html-page")
  );
  const bestItem = usableItems.length > 0 ? [...usableItems].sort((a, b) => rankPlayableItem(b) - rankPlayableItem(a))[0] : null;
  const resolvedPageThumb = initialMeta.thumbnail || pageMeta.thumbnail || items.find((i) => i.thumbnail)?.thumbnail;
  const resolvedPagePreview = initialMeta.previewVideoUrl || pageMeta.previewVideoUrl || items.find((i) => i.previewVideoUrl)?.previewVideoUrl;
  const resolvedPageDesc = initialMeta.description || pageMeta.description;
  if (bestItem) {
    let bestSourceHost = "";
    try {
      bestSourceHost = new URL(bestItem.sourceUrl || bestItem.streamUrl).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
    }
    const crossedExternalDomain = Boolean(initialHostname && bestSourceHost && bestSourceHost !== initialHostname);
    if (initialMeta.thumbnail && (crossedExternalDomain || !bestItem.thumbnail)) {
      bestItem.thumbnail = initialMeta.thumbnail;
      bestItem.backdrop = initialMeta.thumbnail;
    } else if (!bestItem.thumbnail && resolvedPageThumb) {
      bestItem.thumbnail = resolvedPageThumb;
      bestItem.backdrop = resolvedPageThumb;
    }
    if (!bestItem.previewVideoUrl && resolvedPagePreview) bestItem.previewVideoUrl = resolvedPagePreview;
    if (!bestItem.description && resolvedPageDesc) bestItem.description = resolvedPageDesc;
    if (initialMeta.title && (/^(?:playlist|master|index|video|embed|watch|stream|online\s+player\b)/i.test(bestItem.title) || /^[0-9a-f-]{8,}(?:\.[a-z0-9]+)?$/i.test(bestItem.title))) {
      bestItem.title = initialMeta.title;
    }
  }
  return {
    items,
    bestItem,
    pageThumbnail: resolvedPageThumb,
    pagePreviewVideoUrl: resolvedPagePreview,
    pageDescription: resolvedPageDesc,
    hopsVisited
  };
}

// src/security/githubConfigValidator.ts
import crypto from "crypto";
var MAX_CONFIG_SIZE = 64 * 1024;
var ALLOWED_CATEGORIES = /* @__PURE__ */ new Set([
  "Movies & Features",
  "TV & Web Series",
  "Anime & Animation",
  "Music & Audio",
  "Action & Sci-Fi",
  "Trailers & Teasers",
  "Documentaries & Tech",
  "Live & Sports",
  "Shorts & Clips"
]);
var DANGEROUS_PATTERNS = [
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
  /\bonclick\s*=/i
];
function validateGitHubUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { isValid: false, error: "GitHub URL is required" };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 1024 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { isValid: false, error: "Invalid or overly long GitHub URL" };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { isValid: false, error: "Invalid URL syntax" };
  }
  if (parsed.protocol !== "https:") {
    return { isValid: false, error: "GitHub URLs must use HTTPS protocol" };
  }
  if (parsed.username || parsed.password) {
    return { isValid: false, error: "Embedded credentials in GitHub URLs are prohibited" };
  }
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return { isValid: false, error: "Malformed percent-encoding in GitHub URL path" };
  }
  if (parsed.pathname.includes("..") || decodedPath.includes("..") || decodedPath.includes("\\") || decodedPath.includes("\0")) {
    return { isValid: false, error: "Path traversal (..) is strictly prohibited" };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const validSegment = /^[a-zA-Z0-9._-]+$/;
  if (hostname === "raw.githubusercontent.com") {
    const parts = decodedPath.split("/").filter(Boolean);
    if (parts.length < 4 || !validSegment.test(parts[0]) || !validSegment.test(parts[1])) {
      return {
        isValid: false,
        error: "Incomplete raw.githubusercontent.com path. Expected /:owner/:repo/:branch/:filePath"
      };
    }
    return { isValid: true, normalizedRawUrl: parsed.toString() };
  }
  if (hostname === "github.com") {
    const parts = decodedPath.split("/").filter(Boolean);
    if (parts.length >= 5 && (parts[2] === "raw" || parts[2] === "blob") && validSegment.test(parts[0]) && validSegment.test(parts[1]) && parts[3].length > 0) {
      const owner = parts[0];
      const repo = parts[1];
      const branch = encodeURIComponent(parts[3]);
      const filePath = parts.slice(4).map((s) => encodeURIComponent(s)).join("/");
      return {
        isValid: true,
        normalizedRawUrl: `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`
      };
    }
    return {
      isValid: false,
      error: "GitHub URL must point to a specific file (e.g., https://github.com/:owner/:repo/raw/:branch/config.json)"
    };
  }
  return {
    isValid: false,
    error: `Forbidden host '${hostname}'. Only github.com and raw.githubusercontent.com are allowed.`
  };
}
function validateScraperConfig(jsonString) {
  if (typeof jsonString !== "string") {
    return { isValid: false, error: "Configuration must be a JSON string" };
  }
  const byteLength = Buffer.byteLength(jsonString, "utf8");
  if (byteLength > MAX_CONFIG_SIZE) {
    securityLogger.logEvent({
      type: "MALICIOUS_CONFIG_REJECTED",
      severity: "HIGH",
      targetUrl: "scraper-config.json",
      details: `Config size ${byteLength} bytes exceeded max allowed ${MAX_CONFIG_SIZE} bytes`,
      actionTaken: "BLOCKED"
    });
    return { isValid: false, error: `Config exceeds maximum allowed size of 64KB (got ${byteLength} bytes)` };
  }
  for (const pattern of DANGEROUS_PATTERNS) {
    if (pattern.test(jsonString)) {
      securityLogger.logEvent({
        type: "MALICIOUS_CONFIG_REJECTED",
        severity: "CRITICAL",
        targetUrl: "scraper-config.json",
        details: `Config contains dangerous pattern: ${pattern.toString()}`,
        actionTaken: "BLOCKED"
      });
      return {
        isValid: false,
        error: `Security violation: Configuration contains potentially malicious or executable syntax matching ${pattern.toString()}`,
        violations: [`Pattern violation: ${pattern.toString()}`]
      };
    }
  }
  let parsed;
  try {
    parsed = JSON.parse(jsonString);
  } catch (err) {
    return {
      isValid: false,
      error: `Malformed JSON configuration: ${err instanceof Error ? err.message : String(err)}`
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { isValid: false, error: "Configuration root must be a JSON object" };
  }
  const obj = parsed;
  const allowedRootKeys = /* @__PURE__ */ new Set([
    "name",
    "version",
    "description",
    "allowedDomains",
    "selectors",
    "extractors",
    "categoryRules",
    "rateLimit",
    "timeoutMs"
  ]);
  const unexpectedKeys = Object.keys(obj).filter((k) => !allowedRootKeys.has(k));
  if (unexpectedKeys.length > 0) {
    return {
      isValid: false,
      error: `Configuration contains unexpected properties: ${unexpectedKeys.join(", ")}`,
      violations: unexpectedKeys.map((k) => `Unknown property: ${k}`)
    };
  }
  if (typeof obj.name !== "string" || obj.name.trim().length === 0 || obj.name.length > 80) {
    return { isValid: false, error: "Config 'name' must be a string between 1 and 80 characters" };
  }
  if (obj.version !== void 0 && (typeof obj.version !== "string" || obj.version.length > 32)) {
    return { isValid: false, error: "Config 'version' must be a string <= 32 characters" };
  }
  if (obj.description !== void 0 && (typeof obj.description !== "string" || obj.description.length > 500)) {
    return { isValid: false, error: "Config 'description' must be a string <= 500 characters" };
  }
  if (!obj.selectors || typeof obj.selectors !== "object" || Array.isArray(obj.selectors)) {
    return { isValid: false, error: "Config 'selectors' must be an object" };
  }
  const selectors = obj.selectors;
  const allowedSelectorKeys = /* @__PURE__ */ new Set([
    "videoSelector",
    "audioSelector",
    "titleSelector",
    "descriptionSelector",
    "thumbnailSelector",
    "durationSelector"
  ]);
  for (const [k, v] of Object.entries(selectors)) {
    if (!allowedSelectorKeys.has(k)) {
      return { isValid: false, error: `Disallowed selector key: ${k}` };
    }
    if (v !== void 0 && (typeof v !== "string" || v.length > 256)) {
      return { isValid: false, error: `Selector '${k}' must be a string <= 256 characters` };
    }
    if (typeof v === "string" && /<\/?script|javascript:|vbscript:|data:|[\x00-\x1f]/i.test(v)) {
      return { isValid: false, error: `Suspicious characters in selector '${k}'` };
    }
  }
  const allowedExtractorKeys = /* @__PURE__ */ new Set(["srcAttribute", "posterAttribute"]);
  let safeSrcAttr = "src";
  let safePosterAttr = "poster";
  if (obj.extractors !== void 0) {
    if (!obj.extractors || typeof obj.extractors !== "object" || Array.isArray(obj.extractors)) {
      return { isValid: false, error: "Config 'extractors' must be an object" };
    }
    const ext = obj.extractors;
    for (const [k, v] of Object.entries(ext)) {
      if (!allowedExtractorKeys.has(k)) {
        return { isValid: false, error: `Disallowed extractor key: ${k}` };
      }
      if (v !== void 0 && (typeof v !== "string" || !/^[a-zA-Z][a-zA-Z0-9-]{0,31}$/.test(v))) {
        return { isValid: false, error: `Extractor attribute '${k}' must be a valid HTML attribute name` };
      }
    }
    if (typeof ext.srcAttribute === "string") safeSrcAttr = ext.srcAttribute;
    if (typeof ext.posterAttribute === "string") safePosterAttr = ext.posterAttribute;
  }
  let safeAllowedDomains;
  if (obj.allowedDomains !== void 0) {
    if (!Array.isArray(obj.allowedDomains) || obj.allowedDomains.length > 50) {
      return { isValid: false, error: "Config 'allowedDomains' must be an array of up to 50 hostnames" };
    }
    safeAllowedDomains = [];
    for (const d of obj.allowedDomains) {
      if (typeof d !== "string" || !/^[a-zA-Z0-9.-]{1,253}$/.test(d)) {
        return { isValid: false, error: `Invalid domain entry in allowedDomains` };
      }
      safeAllowedDomains.push(d.toLowerCase());
    }
  }
  let safeCategoryRules;
  if (obj.categoryRules !== void 0) {
    if (!Array.isArray(obj.categoryRules) || obj.categoryRules.length > 50) {
      return { isValid: false, error: "Config 'categoryRules' must be an array of up to 50 rules" };
    }
    safeCategoryRules = [];
    for (const rule of obj.categoryRules) {
      if (!rule || typeof rule !== "object" || typeof rule.keyword !== "string" || !ALLOWED_CATEGORIES.has(rule.category)) {
        return { isValid: false, error: "Each categoryRule must have a string keyword and valid category" };
      }
      const kw = String(rule.keyword).trim().slice(0, 64);
      if (kw) {
        safeCategoryRules.push({
          keyword: kw,
          category: rule.category
        });
      }
    }
  }
  const checksum = crypto.createHash("sha256").update(jsonString, "utf8").digest("hex");
  const sanitized = {
    name: String(obj.name).trim(),
    version: typeof obj.version === "string" ? obj.version.trim() : "1.0.0",
    description: typeof obj.description === "string" ? obj.description.trim() : "",
    allowedDomains: safeAllowedDomains,
    selectors: {
      videoSelector: typeof selectors.videoSelector === "string" ? selectors.videoSelector : void 0,
      audioSelector: typeof selectors.audioSelector === "string" ? selectors.audioSelector : void 0,
      titleSelector: typeof selectors.titleSelector === "string" ? selectors.titleSelector : void 0,
      descriptionSelector: typeof selectors.descriptionSelector === "string" ? selectors.descriptionSelector : void 0,
      thumbnailSelector: typeof selectors.thumbnailSelector === "string" ? selectors.thumbnailSelector : void 0,
      durationSelector: typeof selectors.durationSelector === "string" ? selectors.durationSelector : void 0
    },
    extractors: {
      srcAttribute: safeSrcAttr,
      posterAttribute: safePosterAttr
    },
    categoryRules: safeCategoryRules,
    rateLimit: typeof obj.rateLimit === "number" && Number.isFinite(obj.rateLimit) && obj.rateLimit >= 1 && obj.rateLimit <= 60 ? obj.rateLimit : 30,
    timeoutMs: typeof obj.timeoutMs === "number" && Number.isFinite(obj.timeoutMs) && obj.timeoutMs >= 1e3 && obj.timeoutMs <= 1e4 ? obj.timeoutMs : 6e3,
    checksum
  };
  return {
    isValid: true,
    sanitizedConfig: sanitized,
    checksum
  };
}

// src/security/githubRepoIntegrator.ts
import crypto2 from "crypto";
var VALID_GH_SEGMENT = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/;
var GITHUB_PAGES_HOST_RE = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.github\.io$/;
var MAX_IMPORTED_MEDIA = 200;
var MAX_DISCOVERED_SITES = 12;
var EXECUTABLE_EXT_RE = /\.(?:js|mjs|cjs|jsx|ts|tsx|py|rb|php|go|rs|java|kt|c|cpp|h|sh|bash|ps1|bat|cmd|exe|dll|so|apk|ipa|wasm|jar|bin)$/i;
var PLAYLIST_EXT_RE = /\.(?:m3u8|m3u)$/i;
var CONFIG_JSON_NAME_RE = /(?:^|\/)(?:scraper|config|sources?|channels?|movies?|videos?|catalogs?|playlists?|iptv|sites?|feeds?|streams?|providers?|servers?|mirrors?|addons?|plugins?|apis?|endpoints?|extensions?|ott|index)[a-zA-Z0-9._-]*\.json$/i;
var TOOLING_JSON_NAME_RE = /(?:^|\/)(?:package(?:-lock)?|tsconfig(?:\.[a-z0-9-]+)?|jsconfig|app|eas|expo|babel(?:\.config)?|metro\.config|vercel|netlify|firebase|angular|composer|renovate|eslint|prettier|components|capacitor\.config|jest\.config|vitest\.config|nodemon|turbo|pnpm-lock|nx|project|workspace)\.json$/i;
var README_NAME_RE = /(?:^|\/)readme(?:\.[a-z0-9]+)?$/i;
var URL_TEMPLATE_RE = /\$\{[^}]+\}|\{(?:id|tmdb|imdb|season|episode|ep|s|e|query|q|lang|slug|key|token)\}/i;
var SECRET_TOKEN_RE = /(?:bearer[_\s-]*token|api[_\s-]*token|api[_\s-]*key|auth[_\s-]*token)\s*[:=]\s*["'`](?:eyJ[a-zA-Z0-9_.-]{20,}|[a-zA-Z0-9_-]{24,})["'`]/i;
var IGNORED_SITE_HOST_RE = /(?:^|\.)(?:github\.com|githubusercontent\.com|github\.io|shields\.io|badgen\.net|img\.shields\.io|demolab\.com|custom-icon-badges\.demolab\.com|npmjs\.com|npmjs\.org|yarnpkg\.com|pnpm\.io|pypi\.org|expo\.dev|expo\.io|reactnative\.dev|nativewind\.dev|tamagui\.dev|react\.dev|reactjs\.org|typescriptlang\.org|vitejs\.dev|tailwindcss\.com|docker\.com|workers\.dev|sentry\.io|themoviedb\.org|imdb\.com|twitter\.com|x\.com|facebook\.com|instagram\.com|discord\.gg|discord\.com|t\.me|telegram\.me|linkedin\.com|reddit\.com|medium\.com|wikipedia\.org|w3\.org|schema\.org|json-schema\.org|mozilla\.org|stackoverflow\.com|apache\.org|opensource\.org|creativecommons\.org|mit-license\.org|ko-fi\.com|patreon\.com|buymeacoffee\.com|paypal\.com|opencollective\.com|liberapay\.com|crowdin\.com|gitpod\.io|fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|akamaized\.net|amagi\.tv|edgenextcdn\.net|cdn-redge\.media|cloudfront\.net|fastly\.net|gravatar\.com|avatars\.githubusercontent\.com|googleusercontent\.com|apple\.com|play\.google\.com|example\.com|example\.org|example\.net|localhost)$/i;
function isSafePublicHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    return false;
  }
  if (host === "metadata.google.internal" || host === "0.0.0.0" || host === "::" || host === "::1") {
    return false;
  }
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
  }
  if (host.includes(":")) {
    if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80") || host === "::1") {
      return false;
    }
  }
  return host.includes(".") || host.includes(":");
}
function parseGitHubTargetUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { isValid: false, error: "GitHub URL is required" };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 1024 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { isValid: false, error: "Invalid or overly long GitHub URL" };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { isValid: false, error: "Invalid URL syntax. Paste a full https://github.com/... link." };
  }
  if (parsed.protocol !== "https:") {
    return { isValid: false, error: "GitHub URLs must use HTTPS protocol" };
  }
  if (parsed.username || parsed.password) {
    return { isValid: false, error: "Embedded credentials in GitHub URLs are prohibited" };
  }
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    return { isValid: false, error: "Malformed percent-encoding in GitHub URL path" };
  }
  if (parsed.pathname.includes("..") || decodedPath.includes("..") || decodedPath.includes("\\") || decodedPath.includes("\0")) {
    return { isValid: false, error: "Path traversal (..) is strictly prohibited" };
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  const parts = decodedPath.split("/").filter(Boolean);
  if (hostname === "raw.githubusercontent.com") {
    if (parts.length < 4 || !VALID_GH_SEGMENT.test(parts[0]) || !VALID_GH_SEGMENT.test(parts[1])) {
      return {
        isValid: false,
        error: "Incomplete raw.githubusercontent.com URL. Expected /:owner/:repo/:branch/:filePath"
      };
    }
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, "");
    const branch = parts[2];
    const filePath = parts.slice(3).join("/");
    return {
      isValid: true,
      kind: "file",
      owner,
      repo,
      branch,
      path: filePath,
      normalizedRawUrl: `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${parts.slice(3).map(encodeURIComponent).join("/")}`,
      canonicalUrl: `https://github.com/${owner}/${repo}/blob/${branch}/${filePath}`
    };
  }
  if (hostname === "github.com") {
    if (parts.length < 2) {
      return {
        isValid: false,
        error: "Incomplete GitHub URL. Expected https://github.com/:owner/:repo"
      };
    }
    const owner = parts[0];
    const repo = parts[1].replace(/\.git$/i, "");
    if (!VALID_GH_SEGMENT.test(owner) || !VALID_GH_SEGMENT.test(repo)) {
      return { isValid: false, error: "Invalid GitHub owner or repository name" };
    }
    if (parts.length === 2) {
      return {
        isValid: true,
        kind: "repo",
        owner,
        repo,
        canonicalUrl: `https://github.com/${owner}/${repo}`
      };
    }
    const mode = parts[2].toLowerCase();
    if (mode === "tree" && parts.length >= 4) {
      const branch = parts[3];
      const subPath = parts.slice(4).join("/");
      return {
        isValid: true,
        kind: "tree",
        owner,
        repo,
        branch,
        path: subPath,
        canonicalUrl: `https://github.com/${owner}/${repo}/tree/${branch}${subPath ? `/${subPath}` : ""}`
      };
    }
    if ((mode === "blob" || mode === "raw") && parts.length >= 5) {
      const branch = parts[3];
      const filePath = parts.slice(4).join("/");
      return {
        isValid: true,
        kind: "file",
        owner,
        repo,
        branch,
        path: filePath,
        normalizedRawUrl: `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${parts.slice(4).map(encodeURIComponent).join("/")}`,
        canonicalUrl: `https://github.com/${owner}/${repo}/blob/${branch}/${filePath}`
      };
    }
    if (["releases", "issues", "pulls", "actions", "wiki", "tags", "branches"].includes(mode)) {
      return {
        isValid: true,
        kind: "repo",
        owner,
        repo,
        canonicalUrl: `https://github.com/${owner}/${repo}`
      };
    }
    return {
      isValid: false,
      error: "Unsupported GitHub path. Use a repository link, /tree/ folder link, or /blob/ /raw/ file link."
    };
  }
  const ghPagesMatch = GITHUB_PAGES_HOST_RE.exec(hostname);
  if (ghPagesMatch) {
    const lowerPath = decodedPath.toLowerCase();
    if (!/\.(?:m3u8|m3u|json)$/.test(lowerPath)) {
      return {
        isValid: false,
        error: "GitHub Pages links must point to an .m3u, .m3u8, or .json playlist/catalog file."
      };
    }
    const owner = ghPagesMatch[1];
    const repo = parts.length > 1 ? parts[0] : owner;
    const filePath = parts.length > 1 ? parts.slice(1).join("/") : parts[0];
    return {
      isValid: true,
      kind: "github-pages",
      owner,
      repo,
      path: filePath,
      allowedHost: hostname,
      normalizedRawUrl: parsed.toString(),
      canonicalUrl: parsed.toString()
    };
  }
  return {
    isValid: false,
    error: `Forbidden host '${hostname}'. Only github.com, raw.githubusercontent.com, and *.github.io playlist links are allowed.`
  };
}
function isValidRepoPlaylistPath(filePath) {
  if (!filePath || typeof filePath !== "string") return false;
  const trimmed = filePath.trim();
  if (trimmed.length === 0 || trimmed.length > 260) return false;
  if (trimmed.startsWith("/") || trimmed.includes("..") || trimmed.includes("\\") || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }
  return /\.(?:m3u8|m3u|json)$/i.test(trimmed);
}
function detectMediaFormatFromUrl(url) {
  const lower = url.toLowerCase().split(/[?#]/)[0];
  if (lower.endsWith(".m3u8") || lower.endsWith(".m3u")) return { format: "hls", mediaType: "video" };
  if (lower.endsWith(".mpd")) return { format: "dash", mediaType: "video" };
  if (lower.endsWith(".ts") || lower.endsWith(".m2ts") || lower.endsWith(".mts")) {
    return { format: "mpegts", mediaType: "video" };
  }
  if (lower.endsWith(".flv")) return { format: "flv", mediaType: "video" };
  if (lower.endsWith(".webm")) return { format: "webm", mediaType: "video" };
  if (lower.endsWith(".mkv")) return { format: "mkv", mediaType: "video" };
  if (lower.endsWith(".avi")) return { format: "avi", mediaType: "video" };
  if (lower.endsWith(".mov")) return { format: "mov", mediaType: "video" };
  if (lower.endsWith(".m4v") || lower.endsWith(".mp4")) return { format: "mp4", mediaType: "video" };
  if (/\.(?:mp3|m4a|aac|wav|flac|ogg|opus)$/.test(lower)) return { format: lower.split(".").pop() || "mp3", mediaType: "audio" };
  return { format: "hls", mediaType: "video" };
}
function inferCategoryFromText(text) {
  const lower = (text || "").toLowerCase();
  if (/\b(?:anime|animation|cartoon|manga|kids?|animated)\b/.test(lower)) {
    return "Anime & Animation";
  }
  if (/\b(?:music|songs?|audio|album|concert|mtv|beats|radio|fm|podcast)\b/.test(lower)) {
    return "Music & Audio";
  }
  if (/\b(?:trailer|teaser|promo|preview)\b/.test(lower)) {
    return "Trailers & Teasers";
  }
  if (/\b(?:documentary|docu|tech|science|nature|history|education|learning|tutorial|course)\b/.test(lower)) {
    return "Documentaries & Tech";
  }
  if (/\b(?:short|shorts|clip|clips|reel|reels|viral|comedy\s*clip)\b/.test(lower)) {
    return "Shorts & Clips";
  }
  if (/\b(?:live|sports?|cricket|football|soccer|tennis|racing|f1|nba|ipl|match|news|24\/7|tv\s*live)\b/.test(lower)) {
    return "Live & Sports";
  }
  if (/\b(?:series|season|episode|ep\s*\d|s\d+e\d+|drama|serial|show|sitcom|web\s*series|tv\s*show)\b/.test(lower)) {
    return "TV & Web Series";
  }
  if (/\b(?:action|sci-fi|scifi|thriller|horror|adventure|superhero)\b/.test(lower)) {
    return "Action & Sci-Fi";
  }
  return "Movies & Features";
}
function stableId(seed) {
  return `gh-${crypto2.createHash("sha256").update(seed).digest("hex").slice(0, 12)}`;
}
function cleanText2(input, maxLen = 160) {
  return input.replace(/[\x00-\x1f\x7f]/g, " ").replace(/[<>]/g, "").replace(/\s+/g, " ").trim().slice(0, maxLen);
}
function parseM3uPlaylist(content, sourceUrl, sourceLabel, maxItems = MAX_IMPORTED_MEDIA) {
  if (!content || typeof content !== "string") {
    return { items: [], totalFound: 0, skippedUnsafe: 0 };
  }
  const lines = content.split(/\r?\n/);
  const items = [];
  const seenUrls = /* @__PURE__ */ new Set();
  let totalFound = 0;
  let skippedUnsafe = 0;
  let pendingTitle = "";
  let pendingLogo = "";
  let pendingGroup = "";
  let pendingDuration = 0;
  const extractAttr2 = (line, name) => {
    const re = new RegExp(`${name}\\s*=\\s*"([^"]*)"`, "i");
    const match = re.exec(line);
    return match ? match[1].trim() : "";
  };
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("#EXTINF")) {
      const durMatch = /^#EXTINF:\s*(-?\d+)/i.exec(line);
      const parsedDur = durMatch ? parseInt(durMatch[1], 10) : 0;
      pendingDuration = Number.isFinite(parsedDur) && parsedDur > 0 ? parsedDur : 0;
      pendingLogo = extractAttr2(line, "tvg-logo");
      pendingGroup = cleanText2(extractAttr2(line, "group-title"), 64);
      const commaIdx = line.lastIndexOf(",");
      pendingTitle = commaIdx >= 0 ? cleanText2(line.slice(commaIdx + 1), 120) : "";
      continue;
    }
    if (line.startsWith("#")) {
      continue;
    }
    if (/^#EXT-X-(?:TARGETDURATION|MEDIA-SEQUENCE|STREAM-INF)\b/im.test(content)) {
      return { items: [], totalFound: 0, skippedUnsafe: 0 };
    }
    totalFound++;
    if (!isSafePublicHttpUrl(line)) {
      skippedUnsafe++;
      pendingTitle = "";
      pendingLogo = "";
      pendingGroup = "";
      pendingDuration = 0;
      continue;
    }
    if (seenUrls.has(line)) {
      pendingTitle = "";
      pendingLogo = "";
      pendingGroup = "";
      pendingDuration = 0;
      continue;
    }
    seenUrls.add(line);
    if (items.length < maxItems) {
      const { format, mediaType } = detectMediaFormatFromUrl(line);
      if (mediaType === "video") {
        const safeLogo = isSafePublicHttpUrl(pendingLogo) ? pendingLogo : "";
        let fallbackName = "Stream";
        try {
          const parsed = new URL(line);
          const last = parsed.pathname.split("/").filter(Boolean).pop() || parsed.hostname;
          fallbackName = cleanText2(decodeURIComponent(last).replace(/\.[a-z0-9]{2,5}$/i, "").replace(/[-_]+/g, " "), 80) || parsed.hostname;
        } catch {
          fallbackName = "Stream";
        }
        const title = pendingTitle || fallbackName;
        const rawGroups = pendingGroup.split(/[;|]/).map((g) => cleanText2(g, 48)).filter(Boolean);
        const primaryGroup = rawGroups[0] || "";
        const category = inferCategoryFromText(`${primaryGroup} ${title}`);
        const mins = pendingDuration > 0 ? Math.floor(pendingDuration / 60) : 0;
        const secs = pendingDuration > 0 ? pendingDuration % 60 : 0;
        items.push({
          id: stableId(line),
          title,
          description: rawGroups.length > 0 ? `${rawGroups.join(" \xB7 ")} \xB7 Imported from ${sourceLabel}` : `Imported from ${sourceLabel}`,
          sourceUrl,
          streamUrl: line,
          mediaType: "video",
          format,
          duration: pendingDuration,
          durationFormatted: pendingDuration > 0 ? `${mins}:${String(secs).padStart(2, "0")}` : "Live",
          thumbnail: safeLogo,
          category,
          siteCategory: primaryGroup || cleanText2(sourceLabel, 48),
          siteCategories: rawGroups.length > 0 ? rawGroups.slice(0, 4) : void 0,
          sourceId: `github:${cleanText2(sourceLabel, 48).toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
          sourceName: cleanText2(sourceLabel, 48),
          tags: ["github", format, ...rawGroups.slice(0, 3)].slice(0, 6),
          extractedAt: (/* @__PURE__ */ new Date()).toISOString(),
          verifiedSafe: true,
          sourceKind: "stream",
          playMode: "direct",
          playLinkAttached: true,
          verificationStatus: "unchecked",
          securityChecks: {
            ssrfClean: true,
            noXss: true,
            validProtocol: true,
            mimeVerified: false
          }
        });
      }
    }
    pendingTitle = "";
    pendingLogo = "";
    pendingGroup = "";
    pendingDuration = 0;
  }
  return { items, totalFound, skippedUnsafe };
}
function parseJsonMediaCatalog(rawJson, sourceUrl, sourceLabel, maxItems = MAX_IMPORTED_MEDIA) {
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { items: [], discoveredSites: [], totalFound: 0, skippedUnsafe: 0 };
  }
  const items = [];
  const discoveredSites = [];
  const seenStreams = /* @__PURE__ */ new Set();
  const seenHosts = /* @__PURE__ */ new Set();
  let totalFound = 0;
  let skippedUnsafe = 0;
  let list = null;
  if (Array.isArray(parsed)) {
    list = parsed;
  } else if (parsed && typeof parsed === "object") {
    const obj = parsed;
    const candidateKeys = [
      "items",
      "videos",
      "streams",
      "channels",
      "media",
      "movies",
      "series",
      "episodes",
      "catalog",
      "data",
      "results",
      "sources",
      "sites",
      "links"
    ];
    for (const key of candidateKeys) {
      if (Array.isArray(obj[key])) {
        list = obj[key];
        break;
      }
    }
  }
  if (!list || list.length === 0) {
    return { items, discoveredSites, totalFound, skippedUnsafe };
  }
  const pickStr = (obj, keys) => {
    for (const k of keys) {
      const val = obj[k];
      if (typeof val === "string" && val.trim()) return val.trim();
    }
    return "";
  };
  for (const entry of list) {
    if (typeof entry === "string") {
      const trimmed = entry.trim();
      if (!isSafePublicHttpUrl(trimmed)) continue;
      if (/\.(?:mp4|m4v|webm|mov|m3u8|mpd|ts|flv|mkv|avi)(?:[?#]|$)/i.test(trimmed)) {
        totalFound++;
        if (items.length < maxItems && !seenStreams.has(trimmed)) {
          seenStreams.add(trimmed);
          const { format: format2, mediaType: mediaType2 } = detectMediaFormatFromUrl(trimmed);
          if (mediaType2 === "video") {
            items.push({
              id: stableId(trimmed),
              title: cleanText2(new URL(trimmed).pathname.split("/").pop() || "Video Stream", 100),
              description: `Imported from ${sourceLabel}`,
              sourceUrl,
              streamUrl: trimmed,
              mediaType: "video",
              format: format2,
              duration: 0,
              durationFormatted: format2 === "hls" ? "Live" : "0:00",
              thumbnail: "",
              category: inferCategoryFromText(trimmed),
              sourceId: `github:${cleanText2(sourceLabel, 48).toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
              sourceName: cleanText2(sourceLabel, 48),
              tags: ["github", format2],
              extractedAt: (/* @__PURE__ */ new Date()).toISOString(),
              verifiedSafe: true,
              sourceKind: "stream",
              playMode: "direct",
              playLinkAttached: true,
              verificationStatus: "unchecked",
              securityChecks: { ssrfClean: true, noXss: true, validProtocol: true, mimeVerified: false }
            });
          }
        }
      } else {
        maybePushSite(trimmed, discoveredSites, seenHosts);
      }
      continue;
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const obj = entry;
    const streamUrl = pickStr(obj, [
      "streamUrl",
      "stream_url",
      "stream",
      "videoUrl",
      "video_url",
      "hls",
      "m3u8",
      "mpd",
      "mp4",
      "src",
      "file",
      "link",
      "url"
    ]);
    const title = cleanText2(pickStr(obj, ["title", "name", "label", "channel", "channelName"]), 120);
    const thumb = pickStr(obj, ["thumbnail", "poster", "logo", "tvg-logo", "image", "cover", "backdrop"]);
    const group = cleanText2(pickStr(obj, ["siteCategory", "category", "group", "groupTitle", "genre", "type"]), 64);
    const desc = cleanText2(pickStr(obj, ["description", "desc", "summary", "overview"]), 240);
    if (!streamUrl) continue;
    if (!isSafePublicHttpUrl(streamUrl)) {
      totalFound++;
      skippedUnsafe++;
      continue;
    }
    const looksLikeMedia = Boolean(obj.streamUrl || obj.stream_url || obj.videoUrl || obj.video_url || obj.hls || obj.m3u8 || obj.mpd || obj.mp4) || /\.(?:mp4|m4v|webm|mov|m3u8|mpd|ts|flv|mkv|avi)(?:[?#]|$)/i.test(streamUrl);
    if (!looksLikeMedia) {
      maybePushSite(streamUrl, discoveredSites, seenHosts, title);
      continue;
    }
    totalFound++;
    if (seenStreams.has(streamUrl) || items.length >= maxItems) continue;
    seenStreams.add(streamUrl);
    const { format, mediaType } = detectMediaFormatFromUrl(streamUrl);
    if (mediaType !== "video") continue;
    const rawDur = typeof obj.duration === "number" && Number.isFinite(obj.duration) && obj.duration > 0 ? Math.round(obj.duration) : 0;
    const mins = Math.floor(rawDur / 60);
    const secs = rawDur % 60;
    items.push({
      id: stableId(streamUrl),
      title: title || cleanText2(new URL(streamUrl).pathname.split("/").pop() || "Video Stream", 100),
      description: desc || `Imported from ${sourceLabel}`,
      sourceUrl,
      streamUrl,
      mediaType: "video",
      format,
      duration: rawDur,
      durationFormatted: rawDur > 0 ? `${mins}:${String(secs).padStart(2, "0")}` : format === "hls" ? "Live" : "0:00",
      thumbnail: isSafePublicHttpUrl(thumb) ? thumb : "",
      category: inferCategoryFromText(`${group} ${title} ${desc}`),
      siteCategory: group || cleanText2(sourceLabel, 48),
      siteCategories: group ? [group] : void 0,
      sourceId: `github:${cleanText2(sourceLabel, 48).toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
      sourceName: cleanText2(sourceLabel, 48),
      tags: ["github", format, ...group ? [group] : []].slice(0, 6),
      extractedAt: (/* @__PURE__ */ new Date()).toISOString(),
      verifiedSafe: true,
      sourceKind: "stream",
      playMode: "direct",
      playLinkAttached: true,
      verificationStatus: "unchecked",
      securityChecks: { ssrfClean: true, noXss: true, validProtocol: true, mimeVerified: false }
    });
  }
  return { items, discoveredSites, totalFound, skippedUnsafe };
}
function maybePushSite(rawUrl, target, seenHosts, preferredName) {
  if (target.length >= MAX_DISCOVERED_SITES) return;
  if (!isSafePublicHttpUrl(rawUrl)) return;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return;
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (!host || IGNORED_SITE_HOST_RE.test(host) || seenHosts.has(host)) return;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":")) return;
    if (/\.(?:png|jpg|jpeg|gif|svg|webp|ico|css|js|json|xml|pdf|zip|tar|gz|md|txt|m3u8?|mpd|ts|flv|mp4|mkv|avi)$/i.test(parsed.pathname)) {
      return;
    }
    seenHosts.add(host);
    const origin = `${parsed.protocol}//${parsed.hostname}`;
    target.push({
      url: origin,
      hostname: host,
      name: cleanText2(preferredName || host.split(".")[0].replace(/[-_]+/g, " "), 32) || host
    });
  } catch {
  }
}
var PRIORITY_PLAYLIST_NAME_RE = /^(?:playlist_)?(?:tamil|tam|ta|india|in|playlist|index|main|all|channels?|streams?|movies?|sports?|news|music|kids?|animation|documentary|english|us|uk|live)(?:\.[a-z0-9]+)?$/i;
function formatPlaylistLabel(filePath) {
  const base = filePath.split("/").pop() || filePath;
  const stripped = base.replace(/\.(?:m3u8|m3u|json)$/i, "").replace(/^playlist[_-]?/i, "").replace(/[_-]+/g, " ").trim();
  if (!stripped) return base;
  return stripped.length <= 3 ? stripped.toUpperCase() : stripped.replace(/\b\w/g, (c) => c.toUpperCase());
}
function listRepoPlaylists(treePaths, subpath = "", maxPlaylists = 80) {
  const prefix = subpath ? `${subpath.replace(/^\/+|\/+$/g, "")}/` : "";
  const options = treePaths.filter((p) => {
    if (!p || p.includes("..") || p.includes("\\") || p.startsWith("/")) return false;
    if (prefix && !p.startsWith(prefix)) return false;
    if (/(?:^|\/)(?:node_modules|dist|build|\.git|vendor|__pycache__|coverage|__tests__|__data__|tests?|specs?|fixtures?|mocks?)\//i.test(p)) {
      return false;
    }
    if (PLAYLIST_EXT_RE.test(p)) return true;
    if (TOOLING_JSON_NAME_RE.test(p)) return false;
    return CONFIG_JSON_NAME_RE.test(p);
  }).map((p) => {
    const lowerBase = (p.split("/").pop() || p).toLowerCase();
    const baseNoExt = lowerBase.replace(/\.(?:m3u8|m3u|json)$/i, "");
    const parts = p.split("/");
    const folder = parts.length > 1 ? parts.slice(0, -1).join("/") : "";
    const format = lowerBase.endsWith(".m3u8") ? "m3u8" : lowerBase.endsWith(".m3u") ? "m3u" : "json";
    let priority = 50;
    if (/(?:^|[_-])(?:tamil|tam|india|in)(?:$|[_-])/.test(baseNoExt)) priority = 100;
    else if (/^(?:playlist|index|main|all|channels?|streams?|movies?|sports?|news|music|kids?)$/.test(baseNoExt)) priority = 92;
    else if (PRIORITY_PLAYLIST_NAME_RE.test(baseNoExt)) priority = 84;
    else if (format === "m3u8" || format === "m3u") priority = 70;
    else if (CONFIG_JSON_NAME_RE.test(p)) priority = 60;
    return {
      option: {
        path: p,
        label: formatPlaylistLabel(p),
        folder,
        format
      },
      priority
    };
  }).sort((a, b) => b.priority - a.priority || a.option.label.localeCompare(b.option.label)).slice(0, maxPlaylists).map((x) => x.option);
  return options;
}
function selectCandidateRepoFiles(treePaths, subpath = "", maxFiles = 8) {
  const prefix = subpath ? `${subpath.replace(/^\/+|\/+$/g, "")}/` : "";
  const filtered = treePaths.filter((p) => {
    if (!p || p.includes("..") || p.includes("\\") || p.startsWith("/")) return false;
    if (prefix && !p.startsWith(prefix)) return false;
    if (/(?:^|\/)(?:node_modules|dist|build|\.git|vendor|__pycache__|coverage|__tests__|__data__|tests?|specs?|fixtures?|mocks?)\//i.test(p)) return false;
    return true;
  });
  const scored = filtered.map((filePath) => {
    const depth = filePath.split("/").length;
    let score = 0;
    if (TOOLING_JSON_NAME_RE.test(filePath)) score = 0;
    else if (CONFIG_JSON_NAME_RE.test(filePath)) score = 100 - depth * 4;
    else if (PLAYLIST_EXT_RE.test(filePath)) {
      const base = filePath.split("/").pop()?.toLowerCase() || "";
      const baseNoExt = base.replace(/\.(?:m3u8|m3u)$/i, "");
      const isTopRegion = /^(?:playlist_)?(?:tamil|tam|india|in)$/i.test(baseNoExt);
      const isMainPlaylist = /^(?:index|main|all|playlist|channels?|streams?|movies?|tv|sports?|news|music|kids?|live|us|uk)$/i.test(baseNoExt);
      score = (isTopRegion ? 98 : isMainPlaylist ? 93 : 76) - depth * 2;
    } else if (README_NAME_RE.test(filePath) && depth <= 2) {
      score = 88 - depth * 2;
    } else if (filePath.toLowerCase().endsWith(".json") && depth <= 3) {
      score = 65 - depth * 3;
    } else if (/(?:^|\/)(?:player|api|scraper|extract|stream|provider|source|catalog|iptv)[a-zA-Z0-9._-]*\.(?:py|js|mjs|ts|tsx|jsx)$/i.test(filePath) && depth <= 4 && !/(?:\.test\.|\.spec\.|\.min\.js)/i.test(filePath)) {
      score = 58 - depth * 3;
    } else if (/\.(?:py|js|mjs|ts|html)$/i.test(filePath) && depth <= 3 && !/(?:\.test\.|\.spec\.|\.min\.js|vite\.config|tailwind\.config|postcss\.config|eslint\.config)/i.test(filePath)) {
      score = 45 - depth * 4;
    }
    return { filePath, score };
  }).filter((x) => x.score > 0).sort((a, b) => b.score - a.score || a.filePath.localeCompare(b.filePath));
  const picked = [];
  let playlistCount = 0;
  let jsonCount = 0;
  let readmeCount = 0;
  let codeCount = 0;
  for (const { filePath } of scored) {
    if (picked.length >= maxFiles) break;
    if (PLAYLIST_EXT_RE.test(filePath)) {
      if (playlistCount >= 3) continue;
      playlistCount++;
    } else if (README_NAME_RE.test(filePath)) {
      if (readmeCount >= 1) continue;
      readmeCount++;
    } else if (filePath.toLowerCase().endsWith(".json")) {
      if (jsonCount >= 3) continue;
      jsonCount++;
    } else {
      if (codeCount >= 2) continue;
      codeCount++;
    }
    picked.push(filePath);
  }
  return picked;
}
function deriveScraperConfigFromRepoFiles(params) {
  const { target, repoMeta, files, allTreePaths = [], selectedPlaylistPath } = params;
  const repoLabel = repoMeta?.fullName || `${target.owner}/${target.repo}`;
  const availablePlaylists = listRepoPlaylists(allTreePaths, target.kind === "tree" ? target.path || "" : "");
  const steps = [];
  const capabilities = /* @__PURE__ */ new Set();
  const warnings = [];
  const discoveredSites = [];
  const seenHosts = /* @__PURE__ */ new Set();
  let mediaItems = [];
  let appliedConfig;
  let checksum;
  let detectedType = "readme-only";
  let readmeExcerpt;
  const executableFilesInRepo = allTreePaths.filter((p) => EXECUTABLE_EXT_RE.test(p));
  const codeFilesScanned = files.filter((f) => EXECUTABLE_EXT_RE.test(f.path));
  if (repoMeta) {
    steps.push({
      label: "Connected to GitHub repository",
      detail: `${repoLabel}${repoMeta.language ? ` (${repoMeta.language})` : ""}${repoMeta.stars ? ` \xB7 ${repoMeta.stars} stars` : ""}`,
      status: "done"
    });
    if (repoMeta.homepage) {
      maybePushSite(repoMeta.homepage, discoveredSites, seenHosts, target.repo);
    }
  } else {
    steps.push({
      label: "Fetched GitHub content safely",
      detail: `${files.length} file${files.length === 1 ? "" : "s"} retrieved from ${target.owner}/${target.repo}`,
      status: "done"
    });
  }
  const extractedDomains = /* @__PURE__ */ new Set();
  const detectedSelectors = {};
  const categoryRulesMap = /* @__PURE__ */ new Map();
  const addDomainFromUrl = (url) => {
    try {
      const host = new URL(url).hostname.toLowerCase().replace(/^www\./, "");
      if (host && /^[a-z0-9.-]{1,253}$/.test(host) && !IGNORED_SITE_HOST_RE.test(host)) {
        extractedDomains.add(host);
      }
    } catch {
    }
  };
  let templateProviderCount = 0;
  let templateProviderFile = "";
  let detectedHardcodedToken = false;
  let isAppSourceRepo = false;
  const hasAppManifest = allTreePaths.some((p) => /(?:^|\/)(?:package\.json|pubspec\.yaml|build\.gradle|Podfile|eas\.json)$/i.test(p));
  for (const file of files) {
    const lowerPath = file.path.toLowerCase();
    const content = file.content || "";
    if (!content.trim()) continue;
    const isToolingJson = TOOLING_JSON_NAME_RE.test(file.path);
    if (README_NAME_RE.test(lowerPath)) {
      const plainExcerpt = content.replace(/!\[[^\]]*\]\([^)]*\)/g, "").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/```[\s\S]*?```/g, "").replace(/[#>*_`|~-]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 260);
      if (plainExcerpt) readmeExcerpt = plainExcerpt;
      if (/\b(?:react native|expo|flutter|android apk|ios app)\b/i.test(content)) {
        isAppSourceRepo = true;
        capabilities.add("Mobile App Source");
      }
      if (/\b(?:webview|web view)\b/i.test(content)) {
        capabilities.add("WebView Embed Player");
      }
      if (/\b(?:tmdb|themoviedb)\b/i.test(content)) {
        capabilities.add("TMDb Metadata Client");
      }
    }
    if (!detectedHardcodedToken && SECRET_TOKEN_RE.test(content)) {
      detectedHardcodedToken = true;
      warnings.push(`Detected hardcoded API/Bearer token in ${file.path} \u2014 ignored and never imported for security.`);
    }
    if (lowerPath.endsWith(".json") && !isToolingJson) {
      const cfgCheck = validateScraperConfig(content);
      if (cfgCheck.isValid && cfgCheck.sanitizedConfig && !appliedConfig) {
        appliedConfig = cfgCheck.sanitizedConfig;
        checksum = cfgCheck.checksum;
        detectedType = "scraper-config";
        capabilities.add("Scraper Config Rules");
        if (appliedConfig.categoryRules?.length) capabilities.add("Category Rules");
        if (appliedConfig.allowedDomains?.length) capabilities.add("Domain Allowlist");
        steps.push({
          label: "Validated Scraper Config JSON",
          detail: `Loaded "${appliedConfig.name}" (v${appliedConfig.version}) from ${file.path}`,
          status: "done"
        });
        continue;
      }
      let parsedJson = null;
      try {
        parsedJson = JSON.parse(content);
      } catch {
        parsedJson = null;
      }
      if (parsedJson) {
        const providerArr = Array.isArray(parsedJson) ? parsedJson : typeof parsedJson === "object" && Array.isArray(parsedJson.providers) ? parsedJson.providers : null;
        if (providerArr && providerArr.length > 0) {
          const templateEntries = providerArr.filter((item) => {
            if (!item || typeof item !== "object") return false;
            const serialized = JSON.stringify(item);
            return URL_TEMPLATE_RE.test(serialized) && /https?:\/\//i.test(serialized);
          });
          if (templateEntries.length > 0) {
            templateProviderCount += templateEntries.length;
            templateProviderFile = file.path;
            isAppSourceRepo = true;
            capabilities.add("Template Embed Providers");
            steps.push({
              label: "Skipped template embed providers",
              detail: `${file.path} defines ${templateEntries.length} external URL template${templateEntries.length === 1 ? "" : "s"} (not direct playable streams)`,
              status: "warning"
            });
            continue;
          }
        }
      }
      const catalog = parseJsonMediaCatalog(content, target.canonicalUrl, repoLabel);
      if (catalog.items.length > 0) {
        mediaItems = [...mediaItems, ...catalog.items].slice(0, MAX_IMPORTED_MEDIA);
        if (!appliedConfig) detectedType = "media-catalog";
        capabilities.add("JSON Media Catalog");
        steps.push({
          label: "Imported JSON media catalog",
          detail: `Parsed ${catalog.items.length} playable item${catalog.items.length === 1 ? "" : "s"} from ${file.path}`,
          status: "done"
        });
        if (catalog.totalFound > catalog.items.length) {
          warnings.push(`Imported first ${catalog.items.length} of ${catalog.totalFound} items from ${file.path}.`);
        }
        if (catalog.skippedUnsafe > 0) {
          warnings.push(`Skipped ${catalog.skippedUnsafe} unsafe or non-public stream link(s) in ${file.path}.`);
        }
        for (const it of catalog.items.slice(0, 20)) addDomainFromUrl(it.streamUrl);
      }
      if (catalog.discoveredSites.length > 0) {
        for (const site of catalog.discoveredSites) {
          if (discoveredSites.length < MAX_DISCOVERED_SITES && !seenHosts.has(site.hostname)) {
            seenHosts.add(site.hostname);
            discoveredSites.push(site);
          }
        }
        if (mediaItems.length === 0 && !appliedConfig) detectedType = "site-list";
        capabilities.add("Website Source List");
      }
    }
    if (PLAYLIST_EXT_RE.test(lowerPath) || /^#EXTM3U/i.test(content.trim())) {
      const m3u = parseM3uPlaylist(content, target.canonicalUrl, repoLabel, MAX_IMPORTED_MEDIA - mediaItems.length);
      if (m3u.items.length > 0) {
        mediaItems = [...mediaItems, ...m3u.items].slice(0, MAX_IMPORTED_MEDIA);
        if (detectedType !== "scraper-config") detectedType = "m3u-playlist";
        capabilities.add("M3U / IPTV Playlist");
        steps.push({
          label: "Parsed video playlist",
          detail: `Imported ${m3u.items.length} stream${m3u.items.length === 1 ? "" : "s"} from ${file.path}`,
          status: "done"
        });
        if (m3u.totalFound > m3u.items.length) {
          warnings.push(`Capped ${file.path} at ${m3u.items.length} streams (found ${m3u.totalFound}).`);
        }
        if (m3u.skippedUnsafe > 0) {
          warnings.push(`Skipped ${m3u.skippedUnsafe} unsafe stream link(s) in ${file.path}.`);
        }
        for (const it of m3u.items.slice(0, 20)) addDomainFromUrl(it.streamUrl);
      }
    }
    if (/\.m3u8\b|hls\.js|application\/vnd\.apple\.mpegurl/i.test(content)) capabilities.add("HLS (.m3u8)");
    if (/\.mpd\b|dash\.js|dashjs|shaka/i.test(content)) capabilities.add("DASH (.mpd)");
    if (/\.mp4\b/i.test(content)) capabilities.add("MP4 Direct");
    if (/\.mkv\b|\.avi\b|\.flv\b|mpegts/i.test(content)) capabilities.add("Extended Formats (TS/FLV/MKV)");
    if (/widevine|clearkey|playready|fairplay|\bdrm\b/i.test(content)) capabilities.add("DRM References");
    if (/react-native-webview|<WebView\b/i.test(content)) {
      isAppSourceRepo = true;
      capabilities.add("WebView Embed Player");
    }
    if (/\btmdb\b|themoviedb\.org/i.test(content)) {
      capabilities.add("TMDb Metadata Client");
    }
    if (!PLAYLIST_EXT_RE.test(lowerPath) && !/^#EXTM3U/i.test(content.trim()) && !isToolingJson && !URL_TEMPLATE_RE.test(file.path)) {
      const scanText = README_NAME_RE.test(lowerPath) ? content.replace(/!\[[^\]]*\]\([^)]*\)/g, "").replace(/<img\b[^>]*>/gi, "") : content;
      const urlMatches = scanText.match(/https?:\/\/[a-zA-Z0-9.-]+(?:\/[^\s"'<>)\]]*)?/g) || [];
      for (const rawLink of urlMatches.slice(0, 60)) {
        const cleaned = rawLink.replace(/[.,;:]+$/, "");
        if (URL_TEMPLATE_RE.test(cleaned)) continue;
        if (isSafePublicHttpUrl(cleaned)) {
          maybePushSite(cleaned, discoveredSites, seenHosts);
        }
      }
    }
    if (!appliedConfig && !isToolingJson) {
      const selectorRegexes = [
        /(?:querySelector|querySelectorAll|\$|select|select_one)\(\s*['"]([a-zA-Z0-9_.#:\[\]="'\s>,+-]{2,80})['"]\s*\)/g
      ];
      for (const re of selectorRegexes) {
        let m;
        while ((m = re.exec(content)) !== null) {
          const sel = m[1].trim();
          if (/<|>script|javascript:|vbscript:|data:/i.test(sel)) continue;
          if (/video|source|player|iframe/i.test(sel) && !detectedSelectors.videoSelector) {
            detectedSelectors.videoSelector = sel;
          } else if (/title|heading|h1|h2|name/i.test(sel) && !detectedSelectors.titleSelector) {
            detectedSelectors.titleSelector = sel;
          } else if (/img|thumb|poster|cover|image/i.test(sel) && !detectedSelectors.thumbnailSelector) {
            detectedSelectors.thumbnailSelector = sel;
          } else if (/desc|summary|plot|synopsis/i.test(sel) && !detectedSelectors.descriptionSelector) {
            detectedSelectors.descriptionSelector = sel;
          } else if (/dur|time|length/i.test(sel) && !detectedSelectors.durationSelector) {
            detectedSelectors.durationSelector = sel;
          }
        }
      }
    }
  }
  const combinedHintText = [
    target.repo,
    repoMeta?.description || "",
    ...repoMeta?.topics || [],
    ...mediaItems.slice(0, 40).map((m) => m.siteCategory || "")
  ].join(" ").toLowerCase();
  const keywordMappings = [
    ["sports", "Live & Sports"],
    ["cricket", "Live & Sports"],
    ["live", "Live & Sports"],
    ["news", "Live & Sports"],
    ["anime", "Anime & Animation"],
    ["cartoon", "Anime & Animation"],
    ["music", "Music & Audio"],
    ["songs", "Music & Audio"],
    ["serial", "TV & Web Series"],
    ["series", "TV & Web Series"],
    ["episode", "TV & Web Series"],
    ["drama", "TV & Web Series"],
    ["trailer", "Trailers & Teasers"],
    ["documentary", "Documentaries & Tech"],
    ["shorts", "Shorts & Clips"],
    ["action", "Action & Sci-Fi"],
    ["movie", "Movies & Features"],
    ["film", "Movies & Features"]
  ];
  for (const [kw, cat] of keywordMappings) {
    if (combinedHintText.includes(kw) && categoryRulesMap.size < 12) {
      categoryRulesMap.set(kw, cat);
    }
  }
  if (executableFilesInRepo.length > 0 || codeFilesScanned.length > 0) {
    const count = Math.max(executableFilesInRepo.length, codeFilesScanned.length);
    warnings.push(
      `Found ${count} code/script file${count === 1 ? "" : "s"} \u2014 analyzed statically only (never executed for security).`
    );
    steps.push({
      label: "Blocked arbitrary code execution",
      detail: `Scanned ${codeFilesScanned.length} script file${codeFilesScanned.length === 1 ? "" : "s"} safely without running code`,
      status: "warning"
    });
  }
  const isPureAppSource = !appliedConfig && mediaItems.length === 0 && (templateProviderCount > 0 || isAppSourceRepo && hasAppManifest);
  if (isPureAppSource) {
    detectedType = "app-source-repo";
    discoveredSites.length = 0;
  }
  if (!appliedConfig && !isPureAppSource) {
    for (const s of discoveredSites.slice(0, 12)) {
      extractedDomains.add(s.hostname);
    }
    const categoryRules = Array.from(categoryRulesMap.entries()).map(([keyword, category]) => ({
      keyword,
      category
    }));
    const hasAutoHints = Boolean(detectedSelectors.videoSelector || detectedSelectors.titleSelector || detectedSelectors.thumbnailSelector) || categoryRules.length > 0 || extractedDomains.size > 0;
    if (hasAutoHints) {
      const candidate = {
        name: cleanText2(`GitHub: ${target.owner}/${target.repo}`, 75),
        version: "1.0.0",
        description: cleanText2(`Auto-derived rules from ${target.owner}/${target.repo}`, 200),
        allowedDomains: extractedDomains.size > 0 ? Array.from(extractedDomains).slice(0, 25) : void 0,
        selectors: {
          videoSelector: detectedSelectors.videoSelector || "video source, video[src]",
          titleSelector: detectedSelectors.titleSelector || 'h1, meta[property="og:title"]',
          thumbnailSelector: detectedSelectors.thumbnailSelector || 'meta[property="og:image"], video[poster]',
          descriptionSelector: detectedSelectors.descriptionSelector || 'meta[property="og:description"]',
          durationSelector: detectedSelectors.durationSelector
        },
        extractors: {
          srcAttribute: "src",
          posterAttribute: "poster"
        },
        categoryRules: categoryRules.length > 0 ? categoryRules : void 0,
        rateLimit: 30,
        timeoutMs: 6e3
      };
      const revalidated = validateScraperConfig(JSON.stringify(candidate));
      if (revalidated.isValid && revalidated.sanitizedConfig) {
        appliedConfig = revalidated.sanitizedConfig;
        checksum = revalidated.checksum;
        if (detectedType === "readme-only") detectedType = "repo-auto-config";
        capabilities.add("Auto-Derived Scraper Rules");
        steps.push({
          label: "Generated safe app config",
          detail: `Built "${appliedConfig.name}" with ${appliedConfig.allowedDomains?.length || 0} domain${appliedConfig.allowedDomains?.length === 1 ? "" : "s"} & ${appliedConfig.categoryRules?.length || 0} category rule${appliedConfig.categoryRules?.length === 1 ? "" : "s"}`,
          status: "done"
        });
      }
    }
  }
  const parts = [];
  if (appliedConfig) {
    parts.push(
      detectedType === "scraper-config" ? `applied validated config "${appliedConfig.name}"` : `generated and applied safe rules for "${appliedConfig.name}"`
    );
  }
  if (mediaItems.length > 0) {
    parts.push(`imported ${mediaItems.length} playable stream${mediaItems.length === 1 ? "" : "s"}`);
  }
  if (discoveredSites.length > 0) {
    parts.push(`found ${discoveredSites.length} public site link${discoveredSites.length === 1 ? "" : "s"} ready to add`);
  }
  let summary;
  if (isPureAppSource) {
    summary = templateProviderCount > 0 ? `${repoLabel} is a streaming player app repository (${templateProviderFile} lists ${templateProviderCount} external URL templates instead of direct .m3u/.m3u8/.mp4 streams). Unofficial embed templates and hardcoded keys are skipped for safety \u2014 load one of the free open-source live TV playlists below to play directly.` : `${repoLabel} is an app source repository with no direct playable .m3u/.m3u8/.mp4 playlists or JSON media catalogs. Pick one of the free open-source streaming playlists below to stream right away.`;
    warnings.push("Paste a repo containing direct .m3u/.m3u8 playlists or a JSON catalog with public video URLs to auto-load channels directly onto Home.");
  } else if (parts.length > 0) {
    summary = `Automatically processed ${repoLabel}: ${parts.join(", ")}.`;
  } else {
    summary = `Scanned ${repoLabel}, but found no playable playlists, media catalogs, or declarative scraper rules to integrate automatically.`;
    warnings.push("Paste a repo containing an M3U/M3U8 playlist, JSON catalog, scraper config JSON, or public streaming site links.");
  }
  return {
    success: true,
    target: {
      kind: target.kind,
      owner: target.owner,
      repo: target.repo,
      branch: target.branch || repoMeta?.defaultBranch,
      path: target.path,
      canonicalUrl: target.canonicalUrl
    },
    repo: repoMeta ? {
      fullName: repoMeta.fullName,
      description: repoMeta.description || "",
      defaultBranch: repoMeta.defaultBranch || target.branch || "main",
      stars: repoMeta.stars || 0,
      language: repoMeta.language || "",
      topics: repoMeta.topics || [],
      homepage: repoMeta.homepage
    } : void 0,
    detectedType,
    summary,
    steps,
    capabilitiesDetected: Array.from(capabilities),
    appliedConfig,
    mediaItems,
    discoveredSites,
    availablePlaylists: !isPureAppSource && availablePlaylists.length > 0 ? availablePlaylists : void 0,
    selectedPlaylistPath,
    filesScanned: files.map((f) => f.path),
    warnings,
    checksum,
    readmeExcerpt
  };
}

// src/security/multiPageCrawler.ts
function buildDownloadCheckSummary(items, mp4Only = false) {
  const isAllowedDownload = (i) => !mp4Only || i.format === "mp4" || isMp4VideoUrlOrFile(i.streamUrl);
  const verifiedDownloadFiles = items.filter(
    (i) => i.downloadAvailable === true && i.sourceKind !== "catalog" && isAllowedDownload(i)
  ).length;
  const candidateDownloadLinks = items.filter(
    (i) => i.sourceKind === "download" && i.verificationStatus !== "html-page" && i.verificationStatus !== "blocked" && isAllowedDownload(i)
  ).length;
  const catalogCount = items.filter((i) => i.sourceKind === "catalog").length;
  const directStreamCount = items.filter(
    (i) => i.playMode !== "external" && i.sourceKind !== "online-player" && i.sourceKind !== "catalog"
  ).length;
  const onlinePlayerCount = items.filter(
    (i) => i.playMode === "external" || i.sourceKind === "online-player"
  ).length;
  const checkedCount = items.filter((i) => i.verificationStatus && i.verificationStatus !== "unchecked").length;
  const hasDownloadLinks = verifiedDownloadFiles > 0 || candidateDownloadLinks > 0;
  let note = "No downloadable MP4 files, embedded players, or content titles detected on the scanned pages.";
  if (verifiedDownloadFiles > 0) {
    note = `${verifiedDownloadFiles} downloadable ${mp4Only ? "MP4 " : ""}video file(s) verified live.${catalogCount > 0 ? ` ${catalogCount} content title(s) also loaded \u2014 tap any preview to play.` : ""}`;
  } else if (candidateDownloadLinks > 0) {
    note = `${candidateDownloadLinks} candidate ${mp4Only ? "MP4 " : ""}download link(s) found. Tap Verify to confirm file availability.`;
  } else if (directStreamCount > 0 || onlinePlayerCount > 0) {
    note = `Found ${directStreamCount} direct stream(s) and ${onlinePlayerCount} embedded player(s), with no verified direct download links yet.`;
  } else if (catalogCount > 0) {
    note = `Found ${catalogCount} content title(s) with previews. Tap any preview card to resolve and play its MP4 or embedded stream.`;
  }
  return {
    hasDownloadLinks,
    verifiedDownloadFiles,
    candidateDownloadLinks,
    directStreamCount,
    onlinePlayerCount,
    catalogCount,
    checkedCount,
    note
  };
}
var HARD_MAX_PAGES_PER_BATCH = 8;
var MAX_QUEUE_SIZE = 400;
var MAX_VISITED_SIZE = 1500;
var MAX_SEEN_STREAMS = 2500;
var CONCURRENCY = 2;
function isMediaContentType(contentType) {
  const lower = contentType.toLowerCase();
  return lower.startsWith("video/") || lower.startsWith("audio/") || lower.includes("mpegurl") || lower.includes("dash+xml");
}
async function crawlMediaBatch(options) {
  const startTime = Date.now();
  const deepCrawl = options.deepCrawl !== false;
  const mp4Only = options.mp4Only !== false;
  const includeCatalog = options.includeCatalog !== false;
  const categoryPagesOnly = options.categoryPagesOnly === true;
  const maxPagesInBatch = deepCrawl ? Math.max(1, Math.min(options.maxPagesInBatch ?? 6, HARD_MAX_PAGES_PER_BATCH)) : 1;
  const perPageTimeoutMs = Math.max(1500, Math.min(options.perPageTimeoutMs ?? 5500, 1e4));
  const totalBatchBudgetMs = Math.max(4e3, Math.min(options.totalBatchBudgetMs ?? 18e3, 22e3));
  const visited = /* @__PURE__ */ new Set();
  for (const u of options.visitedUrls || []) {
    if (typeof u !== "string") continue;
    const norm = normalizeCrawlUrl(u);
    if (norm) visited.add(norm);
  }
  const seenStreams = new Set(
    (options.seenStreamUrls || []).slice(0, MAX_SEEN_STREAMS).filter((u) => typeof u === "string")
  );
  const queue = [];
  const queuedSet = /* @__PURE__ */ new Set();
  const enqueue = (url, front = false) => {
    const cleanUrl = url.split("#")[0];
    const norm = normalizeCrawlUrl(cleanUrl);
    if (!norm || visited.has(norm) || queuedSet.has(norm)) return;
    if (queue.length >= MAX_QUEUE_SIZE) return;
    queuedSet.add(norm);
    if (front) queue.unshift(cleanUrl);
    else queue.push(cleanUrl);
  };
  if (options.queueUrls && options.queueUrls.length > 0) {
    let seedDomain = "";
    try {
      seedDomain = new URL(options.seedUrl).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      throw new Error("Invalid seed URL");
    }
    for (const candidate of options.queueUrls.slice(0, MAX_QUEUE_SIZE)) {
      if (typeof candidate !== "string") continue;
      try {
        const cDomain = new URL(candidate).hostname.toLowerCase().replace(/^www\./, "");
        if (cDomain === seedDomain) {
          enqueue(candidate);
        }
      } catch {
      }
    }
  } else {
    enqueue(options.seedUrl, true);
  }
  const allItems = [];
  const itemIndexByStreamKey = /* @__PURE__ */ new Map();
  const pagesCrawled = [];
  const siteCategoriesMap = /* @__PURE__ */ new Map();
  const registerSiteCategory = (cat) => {
    const key = cat.slug.toLowerCase();
    const existing = siteCategoriesMap.get(key);
    if (!existing) {
      siteCategoriesMap.set(key, { ...cat, itemCount: 0 });
    } else if (existing.source === "section" && cat.source !== "section" && cat.url) {
      siteCategoriesMap.set(key, { ...cat, itemCount: existing.itemCount });
    }
  };
  let totalBytes = 0;
  let finalSeedUrl = options.seedUrl;
  let isFirstFetch = !(options.visitedUrls && options.visitedUrls.length > 0);
  if (isFirstFetch && isDirectMediaUrl(options.seedUrl)) {
    const directItem = buildDirectMediaItem(options.seedUrl);
    if (directItem) {
      const checkRes = await sandboxedFetch(options.seedUrl, {
        timeoutMs: perPageTimeoutMs,
        maxSizeBytes: 64 * 1024,
        userAgent: options.userAgent,
        dohProvider: options.dohProvider,
        proxyUrl: options.proxyUrl,
        stopOnBinaryMedia: true
      });
      const verifiedDirect = buildDirectMediaItem(
        checkRes.finalUrl,
        String(checkRes.headers["content-type"] || ""),
        checkRes.detectedFilename || "",
        checkRes.fileSizeBytes
      );
      const allowDirect = !mp4Only || verifiedDirect?.format === "hls" || verifiedDirect?.format === "dash" || isMp4VideoUrlOrFile(
        checkRes.finalUrl,
        String(checkRes.headers["content-type"] || ""),
        checkRes.detectedFilename || ""
      );
      if (verifiedDirect && allowDirect) {
        const directKey = verifiedDirect.streamUrl.split("#")[0];
        itemIndexByStreamKey.set(directKey, allItems.length);
        allItems.push(verifiedDirect);
        seenStreams.add(directKey);
      }
      pagesCrawled.push({
        url: checkRes.finalUrl,
        statusCode: checkRes.statusCode,
        mediaFound: verifiedDirect && allowDirect ? 1 : 0,
        timeTakenMs: checkRes.timeTakenMs,
        skippedReason: verifiedDirect && !allowDirect ? "Non-MP4 file skipped" : void 0
      });
      return {
        seedUrl: options.seedUrl,
        finalSeedUrl: checkRes.finalUrl,
        items: allItems,
        pagesCrawled,
        remainingQueue: [],
        visitedUrls: [normalizeCrawlUrl(checkRes.finalUrl) || options.seedUrl],
        seenStreamUrls: Array.from(seenStreams),
        hasMore: false,
        timeTakenMs: Date.now() - startTime,
        bytesReceived: checkRes.contentLength,
        downloadCheck: buildDownloadCheckSummary(allItems, mp4Only),
        siteCategories: []
      };
    }
  }
  const processPage = async (pageUrl, isSeed) => {
    const pageStart = Date.now();
    try {
      const sameOriginHeaders = {};
      if (!isSeed && finalSeedUrl) {
        try {
          const seedOrigin = new URL(finalSeedUrl).origin;
          const pageOrigin = new URL(pageUrl).origin;
          if (seedOrigin === pageOrigin) {
            sameOriginHeaders.Referer = `${seedOrigin}/`;
          }
        } catch {
        }
      }
      let fetchRes = await sandboxedFetch(pageUrl, {
        timeoutMs: Math.min(perPageTimeoutMs, Math.max(1500, totalBatchBudgetMs - (Date.now() - startTime))),
        maxSizeBytes: 3 * 1024 * 1024,
        // 3MB per page
        userAgent: options.userAgent,
        dohProvider: options.dohProvider,
        proxyUrl: options.proxyUrl,
        customHeaders: sameOriginHeaders,
        stopOnBinaryMedia: true
      });
      if (!isSeed && fetchRes.statusCode === 404 && Date.now() - startTime < totalBatchBudgetMs - 1800) {
        try {
          const u = new URL(pageUrl);
          if (u.pathname.length > 1 && !/\.[a-z0-9]{2,5}$/i.test(u.pathname)) {
            u.pathname = u.pathname.endsWith("/") ? u.pathname.slice(0, -1) : `${u.pathname}/`;
            const altUrl = u.toString();
            const altRes = await sandboxedFetch(altUrl, {
              timeoutMs: Math.min(3500, Math.max(1500, totalBatchBudgetMs - (Date.now() - startTime))),
              maxSizeBytes: 3 * 1024 * 1024,
              userAgent: options.userAgent,
              dohProvider: options.dohProvider,
              proxyUrl: options.proxyUrl,
              customHeaders: sameOriginHeaders,
              stopOnBinaryMedia: true
            });
            if (altRes.statusCode < 400) {
              fetchRes = altRes;
            }
          }
        } catch {
        }
      }
      totalBytes += fetchRes.contentLength;
      if (isSeed) finalSeedUrl = fetchRes.finalUrl;
      const normFinal = normalizeCrawlUrl(fetchRes.finalUrl);
      if (normFinal) visited.add(normFinal);
      const contentType = String(fetchRes.headers["content-type"] || "");
      if (fetchRes.isBinaryMedia || isMediaContentType(contentType) || fetchRes.detectedFilename) {
        const isAllowedMp4 = !mp4Only || isMp4VideoUrlOrFile(fetchRes.finalUrl, contentType, fetchRes.detectedFilename || "");
        if (!isAllowedMp4) {
          pagesCrawled.push({
            url: fetchRes.finalUrl,
            statusCode: fetchRes.statusCode,
            mediaFound: 0,
            timeTakenMs: Date.now() - pageStart,
            skippedReason: "Non-MP4 file skipped"
          });
          return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
        }
        const direct = buildDirectMediaItem(
          fetchRes.finalUrl,
          contentType,
          fetchRes.detectedFilename || "",
          fetchRes.fileSizeBytes
        );
        let added = 0;
        if (direct && !seenStreams.has(direct.streamUrl.split("#")[0])) {
          seenStreams.add(direct.streamUrl.split("#")[0]);
          allItems.push(direct);
          added = 1;
        }
        pagesCrawled.push({
          url: fetchRes.finalUrl,
          statusCode: fetchRes.statusCode,
          mediaFound: added,
          timeTakenMs: Date.now() - pageStart
        });
        return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
      }
      if (fetchRes.statusCode >= 400) {
        pagesCrawled.push({
          url: fetchRes.finalUrl,
          statusCode: fetchRes.statusCode,
          mediaFound: 0,
          timeTakenMs: Date.now() - pageStart,
          skippedReason: fetchRes.statusCode === 404 ? "Page not found (404)" : `HTTP ${fetchRes.statusCode}`
        });
        return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
      }
      const pageCategories = extractSiteCategories(fetchRes.body, fetchRes.finalUrl, 0);
      for (const cat of pageCategories) {
        registerSiteCategory(cat);
      }
      const extracted = extractMediaFromHtml(fetchRes.body, fetchRes.finalUrl, {
        mp4Only,
        includeCatalog
      });
      let newFound = 0;
      for (const item of extracted) {
        if (item.siteCategory) {
          const slug = item.siteCategory.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
          if (slug && !siteCategoriesMap.has(slug)) {
            registerSiteCategory({
              id: `cat-${slug}`,
              name: item.siteCategory,
              slug,
              url: item.siteCategoryUrl || fetchRes.finalUrl,
              itemCount: 0,
              source: "section"
            });
          }
        }
        const key = item.streamUrl.split("#")[0];
        const existingIdx = itemIndexByStreamKey.get(key);
        if (existingIdx !== void 0) {
          const prev = allItems[existingIdx];
          const prevCats = prev.siteCategories && prev.siteCategories.length > 0 ? prev.siteCategories : prev.siteCategory ? [prev.siteCategory] : [];
          const nextCats = item.siteCategories && item.siteCategories.length > 0 ? item.siteCategories : item.siteCategory ? [item.siteCategory] : [];
          const mergedCats = Array.from(/* @__PURE__ */ new Set([...prevCats, ...nextCats]));
          const prevIsGeneric = !prev.siteCategory || /^(?:latest|recent|new|home|featured|all|videos|general)$/i.test(prev.siteCategory.trim());
          const nextIsSpecific = Boolean(item.siteCategory) && !/^(?:latest|recent|new|home|featured|all|videos|general)$/i.test(item.siteCategory.trim());
          const preferredCat = prevIsGeneric && nextIsSpecific ? item.siteCategory : prev.siteCategory || item.siteCategory;
          const preferredCatUrl = preferredCat === item.siteCategory ? item.siteCategoryUrl || prev.siteCategoryUrl : prev.siteCategoryUrl || item.siteCategoryUrl;
          allItems[existingIdx] = {
            ...prev,
            thumbnail: prev.thumbnail || item.thumbnail,
            backdrop: prev.backdrop || item.backdrop || prev.thumbnail || item.thumbnail,
            previewVideoUrl: prev.previewVideoUrl || item.previewVideoUrl,
            duration: prev.duration || item.duration,
            durationFormatted: prev.durationFormatted || item.durationFormatted,
            description: prev.description || item.description,
            siteCategory: preferredCat,
            siteCategoryUrl: preferredCatUrl,
            siteCategories: mergedCats.length > 0 ? mergedCats : prev.siteCategories
          };
        } else if (!seenStreams.has(key)) {
          seenStreams.add(key);
          itemIndexByStreamKey.set(key, allItems.length);
          allItems.push(item);
          newFound++;
        } else {
          itemIndexByStreamKey.set(key, allItems.length);
          allItems.push(item);
        }
      }
      pagesCrawled.push({
        url: fetchRes.finalUrl,
        statusCode: fetchRes.statusCode,
        mediaFound: newFound,
        timeTakenMs: Date.now() - pageStart
      });
      if (!deepCrawl) {
        return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
      }
      return discoverCrawlLinks(fetchRes.body, fetchRes.finalUrl, visited, 60);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Fetch error";
      if (isSeed && msg.startsWith("[SECURITY HARDENING]")) {
        throw err;
      }
      pagesCrawled.push({
        url: pageUrl,
        statusCode: 0,
        mediaFound: 0,
        timeTakenMs: Date.now() - pageStart,
        skippedReason: msg.startsWith("[SECURITY HARDENING]") ? "Blocked by security policy" : msg.includes("TIMEOUT") ? "Timed out" : "Unreachable page"
      });
      return { paginationLinks: [], categoryLinks: [], downloadLinks: [], detailLinks: [], otherLinks: [] };
    }
  };
  if (isFirstFetch && queue.length > 0) {
    const seed = queue.shift();
    const normSeed = normalizeCrawlUrl(seed);
    if (normSeed) visited.add(normSeed);
    const links = await processPage(seed, true);
    isFirstFetch = false;
    if (categoryPagesOnly) {
      for (const u of links.paginationLinks) enqueue(u, true);
    } else {
      for (const u of links.categoryLinks) enqueue(u);
      for (const u of links.downloadLinks) enqueue(u);
      for (const u of links.paginationLinks) enqueue(u);
      for (const u of links.detailLinks) enqueue(u);
      for (const u of links.otherLinks) enqueue(u);
    }
  }
  while (pagesCrawled.length < maxPagesInBatch && queue.length > 0 && Date.now() - startTime < totalBatchBudgetMs - 1500) {
    const remainingSlots = maxPagesInBatch - pagesCrawled.length;
    const waveSize = Math.min(CONCURRENCY, remainingSlots, queue.length);
    const waveUrls = [];
    for (let i = 0; i < waveSize; i++) {
      const next = queue.shift();
      const normNext = next ? normalizeCrawlUrl(next) : null;
      if (next && normNext && !visited.has(normNext)) {
        visited.add(normNext);
        waveUrls.push(next);
      }
    }
    if (waveUrls.length === 0) break;
    const waveResults = await Promise.all(waveUrls.map((u) => processPage(u, false)));
    for (const links of waveResults) {
      if (categoryPagesOnly) {
        for (const u of links.paginationLinks) enqueue(u, true);
      } else {
        for (const u of links.categoryLinks) enqueue(u, true);
        for (const u of links.downloadLinks) enqueue(u, true);
        for (const u of links.paginationLinks) enqueue(u, true);
        for (const u of links.detailLinks) enqueue(u);
        for (const u of links.otherLinks) enqueue(u);
      }
    }
  }
  const toVerify = allItems.filter(
    (i) => i.sourceKind === "download" && i.playMode !== "external" && i.verificationStatus === "unchecked"
  ).sort((a, b) => {
    const score = (x) => (x.format === "mp4" || isMp4VideoUrlOrFile(x.streamUrl) ? 2 : 0) + (x.hasDownloadHint ? 1 : 0);
    return score(b) - score(a);
  }).slice(0, 6);
  if (toVerify.length > 0 && Date.now() - startTime < totalBatchBudgetMs - 1e3) {
    for (let i = 0; i < toVerify.length; i += 2) {
      if (Date.now() - startTime >= totalBatchBudgetMs - 800) break;
      const chunk = toVerify.slice(i, i + 2);
      const probes = await Promise.all(
        chunk.map(
          (item) => probeDownloadLink(item.streamUrl, {
            timeoutMs: Math.min(3500, Math.max(1500, totalBatchBudgetMs - (Date.now() - startTime))),
            userAgent: options.userAgent,
            dohProvider: options.dohProvider,
            proxyUrl: options.proxyUrl
          })
        )
      );
      probes.forEach((probe, idx) => {
        const item = chunk[idx];
        const isMp4Probe = isMp4VideoUrlOrFile(
          probe.finalUrl,
          probe.contentType,
          probe.detectedFilename
        );
        const acceptedFile = probe.isDownloadableFile && (!mp4Only || isMp4Probe);
        item.downloadAvailable = acceptedFile;
        item.verificationStatus = probe.blocked ? "blocked" : acceptedFile ? "verified" : probe.statusCode >= 200 && probe.statusCode < 400 ? "html-page" : "unreachable";
        if (acceptedFile && probe.finalUrl) {
          item.streamUrl = probe.finalUrl;
          item.playMode = "direct";
        }
        if (probe.fileSizeBytes) {
          item.fileSizeBytes = probe.fileSizeBytes;
          item.fileSizeFormatted = formatFileSize(probe.fileSizeBytes);
        }
      });
    }
  }
  const countBySlug = /* @__PURE__ */ new Map();
  for (const item of allItems) {
    if (!item.siteCategory) continue;
    const slug = item.siteCategory.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
    if (slug) countBySlug.set(slug, (countBySlug.get(slug) || 0) + 1);
  }
  const siteCategories = Array.from(siteCategoriesMap.values()).map((cat) => ({
    ...cat,
    itemCount: countBySlug.get(cat.slug.toLowerCase()) || 0
  })).sort((a, b) => {
    if (b.itemCount !== a.itemCount) return b.itemCount - a.itemCount;
    return a.name.localeCompare(b.name);
  });
  return {
    seedUrl: options.seedUrl,
    finalSeedUrl,
    items: allItems,
    pagesCrawled,
    remainingQueue: queue.slice(0, MAX_QUEUE_SIZE),
    visitedUrls: Array.from(visited).slice(-MAX_VISITED_SIZE),
    seenStreamUrls: Array.from(seenStreams).slice(-MAX_SEEN_STREAMS),
    hasMore: queue.length > 0,
    timeTakenMs: Date.now() - startTime,
    bytesReceived: totalBytes,
    downloadCheck: buildDownloadCheckSummary(allItems, mp4Only),
    siteCategories
  };
}

// src/security/rateLimiter.ts
var MAX_BUCKETS = 1e3;
var STALE_BUCKET_MS = 10 * 60 * 1e3;
var ScraperRateLimiter = class {
  constructor(requestsPerMinute = 30, maxConcurrentJobs = 3) {
    this.buckets = /* @__PURE__ */ new Map();
    this.activeJobsCount = 0;
    this.maxTokens = requestsPerMinute;
    this.refillRatePerMs = requestsPerMinute / (60 * 1e3);
    this.maxConcurrentJobs = maxConcurrentJobs;
  }
  pruneStaleBuckets(now) {
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.lastRefill > STALE_BUCKET_MS) {
        this.buckets.delete(key);
      }
    }
    if (this.buckets.size >= MAX_BUCKETS) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== void 0) {
        this.buckets.delete(oldestKey);
      }
    }
  }
  /**
   * Checks if a client is allowed to start a new request.
   */
  allowRequest(clientIp) {
    const key = (clientIp || "unknown").slice(0, 64);
    const now = Date.now();
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size >= MAX_BUCKETS) {
        this.pruneStaleBuckets(now);
      }
      bucket = { tokens: this.maxTokens, lastRefill: now };
      this.buckets.set(key, bucket);
    } else {
      const elapsed = now - bucket.lastRefill;
      const refilled = elapsed * this.refillRatePerMs;
      bucket.tokens = Math.min(this.maxTokens, bucket.tokens + refilled);
      bucket.lastRefill = now;
    }
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true, remaining: Math.floor(bucket.tokens) };
    }
    const retryAfterSec = Math.ceil((1 - bucket.tokens) / (this.refillRatePerMs * 1e3));
    securityLogger.logEvent({
      type: "RATE_LIMIT_EXCEEDED",
      severity: "MEDIUM",
      targetUrl: "Scraper API Endpoint",
      clientIp: key,
      details: `Rate limit of ${this.maxTokens} requests/min exceeded. Retry after ${retryAfterSec}s.`,
      actionTaken: "BLOCKED"
    });
    return { allowed: false, remaining: 0, retryAfterSec };
  }
  /**
   * Concurrency manager for active scraper jobs.
   */
  acquireJobSlot() {
    if (this.activeJobsCount >= this.maxConcurrentJobs) {
      return false;
    }
    this.activeJobsCount++;
    return true;
  }
  releaseJobSlot() {
    if (this.activeJobsCount > 0) {
      this.activeJobsCount--;
    }
  }
  getActiveJobs() {
    return this.activeJobsCount;
  }
  getBucketCount() {
    return this.buckets.size;
  }
};
var scraperRateLimiter = new ScraperRateLimiter(180, 6);
var apiRateLimiter = new ScraperRateLimiter(240, 12);
var mediaProxyRateLimiter = new ScraperRateLimiter(600, 16);
var mediaTranscodeRateLimiter = new ScraperRateLimiter(30, 2);

// src/security/mediaTranscoder.ts
import http2 from "http";
import https2 from "https";
import { spawn } from "child_process";
var BROWSER_STREAM_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
var MAX_TRANSCODE_DURATION_MS = 30 * 60 * 1e3;
var cachedFfmpegAvailable = null;
async function isFfmpegAvailable() {
  if (cachedFfmpegAvailable !== null) return cachedFfmpegAvailable;
  return new Promise((resolve) => {
    try {
      const proc = spawn("ffmpeg", ["-version"], { stdio: "ignore" });
      const timer = setTimeout(() => {
        try {
          proc.kill("SIGKILL");
        } catch {
        }
        cachedFfmpegAvailable = false;
        resolve(false);
      }, 2500);
      proc.once("error", () => {
        clearTimeout(timer);
        cachedFfmpegAvailable = false;
        resolve(false);
      });
      proc.once("close", (code) => {
        clearTimeout(timer);
        cachedFfmpegAvailable = code === 0;
        resolve(cachedFfmpegAvailable);
      });
    } catch {
      cachedFfmpegAvailable = false;
      resolve(false);
    }
  });
}
async function sandboxedProbeMediaStream(targetUrl, options = {}) {
  const ffmpegAvailable = await isFfmpegAvailable();
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, BROWSER_STREAM_UA, 256);
  const preferredRef = deriveSafeOriginHeader(options.refererUrl);
  const refererStrategies = preferredRef ? ["preferred", "self", "none"] : ["self", "none"];
  let lastStatus = 0;
  let lastFinalUrl = targetUrl;
  for (let stratIdx = 0; stratIdx < refererStrategies.length; stratIdx++) {
    const strategy = refererStrategies[stratIdx];
    let currentUrl = targetUrl;
    let redirectsRemaining = 4;
    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        return {
          ok: false,
          statusCode: 403,
          contentType: "",
          detectedFormat: "unknown",
          detectedMime: "",
          acceptRanges: false,
          finalUrl: currentUrl,
          ffmpegAvailable,
          error: "[SECURITY HARDENING] Media host blocked"
        };
      }
      lastFinalUrl = validation.sanitizedUrl;
      const parsed = new URL(validation.sanitizedUrl);
      const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      const isHttps = parsed.protocol === "https:";
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
      const chosenIp = validation.resolvedIps[0];
      const chosenFamily = chosenIp.includes(":") ? 6 : 4;
      const reqHeaders = {
        Host: parsed.host,
        "User-Agent": safeUserAgent,
        Accept: "*/*",
        Range: "bytes=0-1023"
      };
      if (strategy === "preferred" && preferredRef) {
        reqHeaders.Referer = preferredRef;
        reqHeaders.Origin = preferredRef.replace(/\/$/, "");
      } else if (strategy === "self") {
        reqHeaders.Referer = `${parsed.origin}/`;
      }
      const outcome = await new Promise((resolve) => {
        let settled = false;
        const finish = (val) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve(val);
          }
        };
        const client = isHttps ? https2 : http2;
        const req = client.request(
          {
            hostname: normalizedHost,
            port: targetPort,
            path: parsed.pathname + parsed.search,
            method: "GET",
            servername: isHttps ? normalizedHost : void 0,
            headers: reqHeaders,
            lookup: (_h, opts, cb) => {
              if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
              else cb(null, chosenIp, chosenFamily);
            }
          },
          (res) => {
            const statusCode = res.statusCode || 200;
            if ([301, 302, 303, 307, 308].includes(statusCode) && res.headers.location) {
              const loc = Array.isArray(res.headers.location) ? res.headers.location[0] : res.headers.location;
              res.resume();
              finish({ kind: "redirect", location: loc });
              return;
            }
            lastStatus = statusCode;
            if ((statusCode === 403 || statusCode === 401) && stratIdx < refererStrategies.length - 1) {
              res.resume();
              finish({ kind: "retry", status: statusCode });
              return;
            }
            const rawCt = String(res.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
            const acceptRanges = String(res.headers["accept-ranges"] || "").toLowerCase().includes("bytes");
            if (statusCode >= 400) {
              res.resume();
              finish({
                kind: "result",
                result: {
                  ok: false,
                  statusCode,
                  contentType: rawCt,
                  detectedFormat: "unknown",
                  detectedMime: "",
                  acceptRanges: false,
                  finalUrl: validation.sanitizedUrl,
                  ffmpegAvailable,
                  error: `Remote server returned HTTP ${statusCode}`
                }
              });
              return;
            }
            const chunks = [];
            let total = 0;
            const finalizeProbe = () => {
              const buf = Buffer.concat(chunks);
              const sniffed = sniffMediaStreamFormat(buf);
              let detectedFormat = sniffed.kind;
              let detectedMime = sniffed.mimeType;
              if (detectedFormat === "unknown") {
                if (rawCt.includes("mpegurl")) {
                  detectedFormat = "hls";
                  detectedMime = "application/vnd.apple.mpegurl";
                } else if (rawCt.includes("dash+xml")) {
                  detectedFormat = "dash";
                  detectedMime = "application/dash+xml";
                } else if (rawCt.includes("matroska")) {
                  detectedFormat = "mkv";
                  detectedMime = "video/x-matroska";
                } else if (rawCt.includes("x-flv")) {
                  detectedFormat = "flv";
                  detectedMime = "video/x-flv";
                } else if (rawCt.includes("mp2t")) {
                  detectedFormat = "mpegts";
                  detectedMime = "video/mp2t";
                } else if (rawCt.includes("html") || rawCt.includes("json")) {
                  detectedFormat = "html";
                  detectedMime = rawCt;
                }
              }
              finish({
                kind: "result",
                result: {
                  ok: detectedFormat !== "html",
                  statusCode,
                  contentType: rawCt,
                  detectedFormat,
                  detectedMime: detectedMime || rawCt,
                  acceptRanges,
                  finalUrl: validation.sanitizedUrl,
                  ffmpegAvailable
                }
              });
            };
            res.on("data", (chunk) => {
              chunks.push(chunk);
              total += chunk.length;
              if (total >= 512) {
                res.destroy();
                req.destroy();
                finalizeProbe();
              }
            });
            res.once("end", finalizeProbe);
            res.once("error", () => finalizeProbe());
          }
        );
        const timer = setTimeout(() => {
          req.destroy();
          finish({
            kind: "result",
            result: {
              ok: false,
              statusCode: 0,
              contentType: "",
              detectedFormat: "unknown",
              detectedMime: "",
              acceptRanges: false,
              finalUrl: validation.sanitizedUrl,
              ffmpegAvailable,
              error: "Probe timed out"
            }
          });
        }, 5500);
        req.once("error", () => {
          finish({
            kind: "result",
            result: {
              ok: false,
              statusCode: 0,
              contentType: "",
              detectedFormat: "unknown",
              detectedMime: "",
              acceptRanges: false,
              finalUrl: validation.sanitizedUrl,
              ffmpegAvailable,
              error: "Unable to reach remote stream"
            }
          });
        });
        req.end();
      });
      if (outcome.kind === "redirect") {
        if (redirectsRemaining <= 0) {
          return {
            ok: false,
            statusCode: 508,
            contentType: "",
            detectedFormat: "unknown",
            detectedMime: "",
            acceptRanges: false,
            finalUrl: currentUrl,
            ffmpegAvailable,
            error: "Too many redirects"
          };
        }
        try {
          currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
        } catch {
          return {
            ok: false,
            statusCode: 400,
            contentType: "",
            detectedFormat: "unknown",
            detectedMime: "",
            acceptRanges: false,
            finalUrl: currentUrl,
            ffmpegAvailable,
            error: "Invalid redirect URL"
          };
        }
        redirectsRemaining--;
        continue;
      }
      if (outcome.kind === "retry") {
        continue;
      }
      return outcome.result;
    }
  }
  return {
    ok: false,
    statusCode: lastStatus || 502,
    contentType: "",
    detectedFormat: "unknown",
    detectedMime: "",
    acceptRanges: false,
    finalUrl: lastFinalUrl,
    ffmpegAvailable,
    error: `Remote server returned HTTP ${lastStatus || 502}`
  };
}
async function sandboxedTranscodeMediaStream(targetUrl, clientReq, clientRes, options = {}) {
  const available = await isFfmpegAvailable();
  if (!available) {
    if (!clientRes.headersSent) {
      clientRes.status(501).json({
        success: false,
        error: "TRANSCODER_UNAVAILABLE",
        message: "Server-side FFmpeg transcoder is not available on this host."
      });
    }
    return;
  }
  const safeStart = typeof options.startSeconds === "number" && Number.isFinite(options.startSeconds) && options.startSeconds > 0 ? Math.min(Math.floor(options.startSeconds), 12 * 3600) : 0;
  const safeUserAgent = sanitizeHeaderValue(options.userAgent, BROWSER_STREAM_UA, 256);
  const preferredRef = deriveSafeOriginHeader(options.refererUrl);
  const refererStrategies = preferredRef ? ["preferred", "self", "none"] : ["self", "none"];
  let lastStatus = 502;
  for (let stratIdx = 0; stratIdx < refererStrategies.length; stratIdx++) {
    const strategy = refererStrategies[stratIdx];
    let currentUrl = targetUrl;
    let redirectsRemaining = 4;
    let retryNextStrategy = false;
    while (true) {
      const validation = await validateUrlForScraping(currentUrl);
      if (!validation.isSafe || !validation.sanitizedUrl || !validation.resolvedIps?.length) {
        if (!clientRes.headersSent) {
          clientRes.status(403).json({ success: false, error: "[SECURITY HARDENING] Media host blocked" });
        }
        return;
      }
      const parsed = new URL(validation.sanitizedUrl);
      const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      const isHttps = parsed.protocol === "https:";
      const targetPort = parsed.port ? parseInt(parsed.port, 10) : isHttps ? 443 : 80;
      const chosenIp = validation.resolvedIps[0];
      const chosenFamily = chosenIp.includes(":") ? 6 : 4;
      const reqHeaders = {
        Host: parsed.host,
        "User-Agent": safeUserAgent,
        Accept: "*/*",
        "Accept-Language": "en-US,en;q=0.9"
      };
      if (strategy === "preferred" && preferredRef) {
        reqHeaders.Referer = preferredRef;
        reqHeaders.Origin = preferredRef.replace(/\/$/, "");
      } else if (strategy === "self") {
        reqHeaders.Referer = `${parsed.origin}/`;
      }
      const outcome = await new Promise((resolve) => {
        let settled = false;
        const finish = (val) => {
          if (!settled) {
            settled = true;
            clearTimeout(connectTimer);
            resolve(val);
          }
        };
        const client = isHttps ? https2 : http2;
        const upstreamReq = client.request(
          {
            hostname: normalizedHost,
            port: targetPort,
            path: parsed.pathname + parsed.search,
            method: "GET",
            servername: isHttps ? normalizedHost : void 0,
            headers: reqHeaders,
            lookup: (_h, opts, cb) => {
              if (opts && opts.all) cb(null, [{ address: chosenIp, family: chosenFamily }]);
              else cb(null, chosenIp, chosenFamily);
            }
          },
          (upstreamRes) => {
            clearTimeout(connectTimer);
            const statusCode = upstreamRes.statusCode || 200;
            if ([301, 302, 303, 307, 308].includes(statusCode) && upstreamRes.headers.location) {
              const loc = Array.isArray(upstreamRes.headers.location) ? upstreamRes.headers.location[0] : upstreamRes.headers.location;
              upstreamRes.resume();
              finish({ kind: "redirect", location: loc });
              return;
            }
            if ((statusCode === 403 || statusCode === 401) && stratIdx < refererStrategies.length - 1) {
              upstreamRes.resume();
              finish({ kind: "retry-strategy", status: statusCode });
              return;
            }
            lastStatus = statusCode;
            if (statusCode >= 400) {
              upstreamRes.resume();
              if (!clientRes.headersSent) clientRes.status(statusCode).end();
              finish({ kind: "done" });
              return;
            }
            const rawCt = String(upstreamRes.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
            if (rawCt.includes("text/html") || rawCt.includes("application/xhtml") || rawCt.includes("application/json")) {
              upstreamRes.destroy();
              upstreamReq.destroy();
              if (!clientRes.headersSent) {
                clientRes.status(415).json({
                  success: false,
                  error: "[SECURITY HARDENING] Upstream returned non-media content"
                });
              }
              finish({ kind: "done" });
              return;
            }
            const ffmpegArgs = [
              "-hide_banner",
              "-loglevel",
              "error",
              "-i",
              "pipe:0"
            ];
            if (safeStart > 0) {
              ffmpegArgs.push("-ss", String(safeStart));
            }
            ffmpegArgs.push(
              "-map",
              "0:v:0",
              "-map",
              "0:a:0?",
              "-c:v",
              "libx264",
              "-preset",
              "ultrafast",
              "-tune",
              "zerolatency",
              "-pix_fmt",
              "yuv420p",
              "-crf",
              "24",
              "-maxrate",
              "4000k",
              "-bufsize",
              "8000k",
              "-vf",
              "scale='min(1280,iw)':-2",
              "-c:a",
              "aac",
              "-ac",
              "2",
              "-ar",
              "44100",
              "-b:a",
              "128k",
              "-movflags",
              "frag_keyframe+empty_moov+default_base_moof",
              "-f",
              "mp4",
              "pipe:1"
            );
            const ffmpeg = spawn("ffmpeg", ffmpegArgs, {
              stdio: ["pipe", "pipe", "ignore"]
            });
            let cleanedUp = false;
            let emittedBytes = false;
            const cleanup = () => {
              if (cleanedUp) return;
              cleanedUp = true;
              clearTimeout(sessionTimer);
              clientReq.off("close", onClientClose);
              try {
                upstreamRes.unpipe(ffmpeg.stdin);
              } catch {
              }
              try {
                upstreamRes.destroy();
              } catch {
              }
              try {
                upstreamReq.destroy();
              } catch {
              }
              try {
                if (!ffmpeg.killed) ffmpeg.kill("SIGKILL");
              } catch {
              }
            };
            const onClientClose = () => {
              cleanup();
              finish({ kind: "done" });
            };
            const sessionTimer = setTimeout(() => {
              cleanup();
              finish({ kind: "done" });
            }, MAX_TRANSCODE_DURATION_MS);
            clientReq.once("close", onClientClose);
            ffmpeg.stdin.on("error", () => {
            });
            upstreamRes.on("error", () => {
              cleanup();
              finish({ kind: "done" });
            });
            ffmpeg.once("error", () => {
              cleanup();
              if (!clientRes.headersSent) {
                clientRes.status(502).end();
              }
              finish({ kind: "done" });
            });
            ffmpeg.stdout.on("data", (chunk) => {
              if (!emittedBytes) {
                emittedBytes = true;
                if (!clientRes.headersSent) {
                  clientRes.status(200);
                  clientRes.setHeader("Content-Type", "video/mp4");
                  clientRes.setHeader("Cache-Control", "no-store");
                  clientRes.setHeader("Access-Control-Allow-Origin", "*");
                  clientRes.setHeader("X-Transcoded-Stream", "h264-aac-fmp4");
                  clientRes.setHeader("Access-Control-Expose-Headers", "X-Transcoded-Stream");
                  clientRes.setHeader("Content-Security-Policy", "default-src 'none'");
                  clientRes.setHeader("X-Content-Type-Options", "nosniff");
                }
              }
              if (!clientRes.destroyed && clientRes.writable) {
                const ok = clientRes.write(chunk);
                if (!ok) {
                  ffmpeg.stdout.pause();
                  clientRes.once("drain", () => {
                    if (!cleanedUp) ffmpeg.stdout.resume();
                  });
                }
              }
            });
            ffmpeg.once("close", (code) => {
              cleanup();
              if (!emittedBytes && !clientRes.headersSent) {
                clientRes.status(code === 0 ? 415 : 502).json({
                  success: false,
                  error: "Unable to transcode this media stream."
                });
              } else if (!clientRes.destroyed && !clientRes.writableEnded) {
                clientRes.end();
              }
              finish({ kind: "done" });
            });
            upstreamRes.pipe(ffmpeg.stdin);
          }
        );
        const connectTimer = setTimeout(() => {
          upstreamReq.destroy();
          if (!clientRes.headersSent) {
            clientRes.status(504).end();
          }
          finish({ kind: "done" });
        }, 9e3);
        upstreamReq.once("error", () => {
          clearTimeout(connectTimer);
          if (!clientRes.headersSent) {
            clientRes.status(502).end();
          }
          finish({ kind: "done" });
        });
        upstreamReq.end();
      });
      if (outcome.kind === "redirect") {
        if (redirectsRemaining <= 0) {
          if (!clientRes.headersSent) clientRes.status(508).end();
          return;
        }
        try {
          currentUrl = new URL(outcome.location, validation.sanitizedUrl).toString();
        } catch {
          if (!clientRes.headersSent) clientRes.status(400).end();
          return;
        }
        redirectsRemaining--;
        continue;
      }
      if (outcome.kind === "retry-strategy") {
        lastStatus = outcome.status;
        retryNextStrategy = true;
        break;
      }
      return;
    }
    if (!retryNextStrategy) return;
  }
  if (!clientRes.headersSent) {
    clientRes.status(lastStatus || 502).end();
  }
}

// server.ts
var __filename = fileURLToPath(import.meta.url);
var __dirname = path.dirname(__filename);
var ALLOWED_ATTACK_TYPES = /* @__PURE__ */ new Set([
  "LOCALHOST",
  "CLOUD_METADATA_GCP",
  "CLOUD_METADATA_AWS",
  "PRIVATE_SUBNET_10",
  "PRIVATE_SUBNET_192",
  "DECIMAL_IP_SSRF",
  "HEX_IP_SSRF",
  "OCTAL_IP_SSRF",
  "DANGEROUS_PROTOCOL",
  "CODE_INJECTION_CONFIG"
]);
async function startServer() {
  const app = express();
  const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3e3;
  app.disable("x-powered-by");
  const ALLOWED_NATIVE_ORIGINS = /* @__PURE__ */ new Set([
    "https://localhost",
    "capacitor://localhost",
    "http://localhost"
  ]);
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    const origin = req.headers.origin;
    if (origin && ALLOWED_NATIVE_ORIGINS.has(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type,Range,Authorization,SOAPAction");
      res.setHeader("Access-Control-Expose-Headers", "Content-Length,Content-Range,Accept-Ranges");
      if (req.method === "OPTIONS") {
        return res.status(204).end();
      }
    }
    next();
  });
  const getClientIp = (req) => {
    const raw = req.socket.remoteAddress || req.ip || "127.0.0.1";
    return raw.replace(/[^a-fA-F0-9.:]/g, "").slice(0, 64) || "unknown";
  };
  app.all(
    "/api/drm-license-proxy",
    express.raw({ type: "*/*", limit: "256kb" }),
    async (req, res) => {
      if (req.method !== "POST" && req.method !== "GET") {
        return res.status(405).json({ success: false, error: "Method not allowed" });
      }
      const rateCheck = mediaProxyRateLimiter.allowRequest(getClientIp(req));
      if (!rateCheck.allowed) {
        res.setHeader("Retry-After", String(rateCheck.retryAfterSec ?? 2));
        return res.status(429).json({ success: false, error: "RATE_LIMIT_EXCEEDED" });
      }
      if (!mediaProxyRateLimiter.acquireJobSlot()) {
        return res.status(503).json({ success: false, error: "CONCURRENCY_LIMIT_REACHED" });
      }
      try {
        const targetUrl = typeof req.query.url === "string" ? req.query.url.trim() : "";
        const refererUrl = typeof req.query.ref === "string" ? req.query.ref.trim() : "";
        if (!targetUrl || targetUrl.length > 2048) {
          return res.status(400).json({ success: false, error: "Valid license server URL is required" });
        }
        const bodyBuf = Buffer.isBuffer(req.body) ? req.body : typeof req.body === "string" ? Buffer.from(req.body, "utf-8") : Buffer.alloc(0);
        await sandboxedProxyDrmLicense(
          targetUrl,
          req.method === "GET" ? "GET" : "POST",
          bodyBuf,
          req.headers,
          res,
          { refererUrl: refererUrl || void 0 }
        );
      } catch {
        if (!res.headersSent) {
          res.status(502).end();
        }
      } finally {
        mediaProxyRateLimiter.releaseJobSlot();
      }
    }
  );
  app.use(express.json({ limit: "1mb" }));
  app.use(express.urlencoded({ extended: true, limit: "1mb" }));
  const checkApiRateLimit = (req, res, next) => {
    const rateCheck = apiRateLimiter.allowRequest(getClientIp(req));
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSec ?? 5));
      return res.status(429).json({
        success: false,
        error: "RATE_LIMIT_EXCEEDED",
        message: `Too many requests. Please wait ${rateCheck.retryAfterSec} seconds before retrying.`
      });
    }
    next();
  };
  app.post("/api/validate-url", checkApiRateLimit, async (req, res) => {
    try {
      const url = req.body && typeof req.body === "object" ? req.body.url : void 0;
      if (typeof url !== "string" || !url.trim()) {
        return res.status(400).json({ isSafe: false, error: "A valid URL string is required" });
      }
      if (url.length > 2048) {
        return res.status(400).json({ isSafe: false, error: "URL exceeds maximum allowed length (2048 chars)" });
      }
      const result = await validateUrlForScraping(url);
      if (!result.isSafe) {
        securityLogger.logEvent({
          type: result.errorCode === "METADATA_ENDPOINT_BLOCKED" ? "METADATA_ENDPOINT_BLOCKED" : result.errorCode === "LOOPBACK_BLOCKED" ? "LOCALHOST_BLOCKED" : "SSRF_BLOCKED",
          severity: "HIGH",
          targetUrl: url,
          details: result.error || "Blocked by SSRF policy",
          resolvedIp: result.resolvedIps?.[0],
          actionTaken: "BLOCKED"
        });
      }
      return res.json(result);
    } catch {
      return res.status(500).json({ isSafe: false, error: "Unable to validate URL safely" });
    }
  });
  app.post("/api/scraper", async (req, res) => {
    const clientIp = getClientIp(req);
    const rateCheck = scraperRateLimiter.allowRequest(clientIp);
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSec ?? 5));
      return res.status(429).json({
        success: false,
        error: "RATE_LIMIT_EXCEEDED",
        message: `Too many scraper requests. Please wait ${rateCheck.retryAfterSec} seconds before retrying.`
      });
    }
    if (!scraperRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: "CONCURRENCY_LIMIT_REACHED",
        message: "Scraper sandbox is at maximum capacity (4 concurrent jobs). Please try again in a moment."
      });
    }
    try {
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const {
        url,
        timeoutMs,
        userAgent,
        deepCrawl,
        mp4Only,
        includeCatalog,
        categoryPagesOnly,
        maxPagesInBatch,
        queueUrls,
        visitedUrls,
        seenStreamUrls
      } = body;
      if (typeof url !== "string" || !url.trim()) {
        return res.status(400).json({ success: false, error: "Target URL string is required" });
      }
      if (url.length > 2048) {
        return res.status(400).json({ success: false, error: "Target URL exceeds maximum length (2048 chars)" });
      }
      const clampedTimeoutMs = typeof timeoutMs === "number" && Number.isFinite(timeoutMs) ? Math.max(1500, Math.min(timeoutMs, 1e4)) : 5500;
      const safeUserAgent = sanitizeHeaderValue(
        userAgent,
        "SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)",
        256
      );
      const safeQueue = Array.isArray(queueUrls) ? queueUrls.filter((u) => typeof u === "string" && u.length <= 2048).slice(0, 400) : void 0;
      const safeVisited = Array.isArray(visitedUrls) ? visitedUrls.filter((u) => typeof u === "string" && u.length <= 2048).slice(0, 1500) : void 0;
      const safeSeenStreams = Array.isArray(seenStreamUrls) ? seenStreamUrls.filter((u) => typeof u === "string" && u.length <= 2048).slice(0, 2500) : void 0;
      const resolvedMp4Only = mp4Only !== false;
      const resolvedIncludeCatalog = includeCatalog !== false;
      const resolvedDohProvider = normalizeDohProvider(body.dohProvider);
      const proxyCheck = typeof body.proxyUrl === "string" ? validateProxyUrlInput(body.proxyUrl) : { valid: true, normalized: "" };
      if (!proxyCheck.valid) {
        return res.status(400).json({ success: false, error: proxyCheck.error || "Invalid proxy URL" });
      }
      const resolvedProxyUrl = proxyCheck.normalized || void 0;
      const crawlResult = await crawlMediaBatch({
        seedUrl: url.trim(),
        queueUrls: safeQueue,
        visitedUrls: safeVisited,
        seenStreamUrls: safeSeenStreams,
        deepCrawl: deepCrawl !== false,
        mp4Only: resolvedMp4Only,
        includeCatalog: resolvedIncludeCatalog,
        categoryPagesOnly: categoryPagesOnly === true,
        maxPagesInBatch: typeof maxPagesInBatch === "number" && Number.isFinite(maxPagesInBatch) ? Math.max(1, Math.min(Math.floor(maxPagesInBatch), 8)) : 6,
        perPageTimeoutMs: clampedTimeoutMs,
        totalBatchBudgetMs: 18e3,
        userAgent: safeUserAgent,
        dohProvider: resolvedDohProvider,
        proxyUrl: resolvedProxyUrl
      });
      securityLogger.incrementScrapes();
      const firstStatus = crawlResult.pagesCrawled[0]?.statusCode || 200;
      return res.json({
        success: true,
        targetUrl: url.trim(),
        finalUrl: crawlResult.finalSeedUrl,
        statusCode: firstStatus,
        timeTakenMs: crawlResult.timeTakenMs,
        bytesReceived: crawlResult.bytesReceived,
        mediaCount: crawlResult.items.length,
        items: crawlResult.items,
        pagesCrawled: crawlResult.pagesCrawled,
        remainingQueue: crawlResult.remainingQueue,
        visitedUrls: crawlResult.visitedUrls,
        seenStreamUrls: crawlResult.seenStreamUrls,
        hasMore: crawlResult.hasMore,
        deepCrawl: deepCrawl !== false,
        mp4Only: resolvedMp4Only,
        downloadCheck: crawlResult.downloadCheck,
        siteCategories: crawlResult.siteCategories,
        securitySummary: {
          verifiedSafe: true,
          ssrfChecked: true,
          dnsPinned: true,
          xssSanitized: true,
          mediaValidated: true
        }
      });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "Scrape execution failed";
      const isSafeMessage = rawMsg.startsWith("[SECURITY HARDENING]") || rawMsg.startsWith("[EXECUTION TIMEOUT]") || rawMsg.startsWith("[RESOURCE EXHAUSTION]") || rawMsg.startsWith("[SECURITY LIMIT]") || rawMsg.includes("Malformed redirect");
      return res.status(400).json({
        success: false,
        error: "SCRAPE_EXECUTION_FAILED",
        message: isSafeMessage ? rawMsg : "Unable to fetch target website safely."
      });
    } finally {
      scraperRateLimiter.releaseJobSlot();
    }
  });
  app.post("/api/scraper/check-download", checkApiRateLimit, async (req, res) => {
    try {
      const targetUrl = req.body && typeof req.body === "object" ? req.body.url : void 0;
      if (typeof targetUrl !== "string" || !targetUrl.trim()) {
        return res.status(400).json({ success: false, error: "A valid URL string is required" });
      }
      if (targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "URL exceeds maximum allowed length (2048 chars)" });
      }
      const probe = await probeDownloadLink(targetUrl.trim(), { timeoutMs: 4500 });
      return res.json({
        success: true,
        url: probe.url,
        finalUrl: probe.finalUrl,
        statusCode: probe.statusCode,
        isDownloadableFile: probe.isDownloadableFile,
        isMp4: isMp4VideoUrlOrFile(probe.finalUrl, probe.contentType, probe.detectedFilename),
        contentType: probe.contentType,
        detectedFilename: probe.detectedFilename,
        fileSizeBytes: probe.fileSizeBytes,
        fileSizeFormatted: formatFileSize(probe.fileSizeBytes),
        acceptRanges: probe.acceptRanges,
        blocked: Boolean(probe.blocked),
        error: probe.error
      });
    } catch {
      return res.status(500).json({ success: false, error: "Unable to verify download link safely" });
    }
  });
  app.get("/api/image-proxy", checkApiRateLimit, async (req, res) => {
    try {
      const targetUrl = typeof req.query.url === "string" ? req.query.url.trim() : "";
      const refererUrl = typeof req.query.ref === "string" ? req.query.ref.trim() : "";
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "Valid image URL is required" });
      }
      const imgRes = await sandboxedFetchBinary(targetUrl, {
        timeoutMs: 6e3,
        maxSizeBytes: 3 * 1024 * 1024,
        refererUrl: refererUrl && refererUrl.length <= 2048 ? refererUrl : void 0
      });
      const rawCt = (imgRes.contentType || "image/jpeg").split(";")[0].trim().toLowerCase();
      const safeCt = /^image\/[a-z0-9.+-]+$/i.test(rawCt) && rawCt !== "image/svg+xml" ? rawCt : "image/jpeg";
      res.setHeader("Content-Type", safeCt);
      res.setHeader("Cache-Control", "public, max-age=3600");
      res.setHeader("Content-Security-Policy", "default-src 'none'");
      res.setHeader("X-Content-Type-Options", "nosniff");
      return res.status(200).send(imgRes.buffer);
    } catch {
      return res.status(404).end();
    }
  });
  app.get("/api/media-proxy", async (req, res) => {
    const rateCheck = mediaProxyRateLimiter.allowRequest(getClientIp(req));
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSec ?? 2));
      return res.status(429).json({
        success: false,
        error: "RATE_LIMIT_EXCEEDED"
      });
    }
    if (!mediaProxyRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: "CONCURRENCY_LIMIT_REACHED"
      });
    }
    try {
      const targetUrl = typeof req.query.url === "string" ? req.query.url.trim() : "";
      const refererUrl = typeof req.query.ref === "string" ? req.query.ref.trim() : "";
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "Valid media URL is required" });
      }
      await sandboxedProxyMediaStream(targetUrl, req, res, {
        refererUrl: refererUrl || void 0,
        buildProxyHref: (u, r) => {
          const qs = new URLSearchParams({ url: u });
          if (r && /^https?:\/\//i.test(r)) qs.set("ref", r);
          return `/api/media-proxy?${qs.toString()}`;
        }
      });
    } catch {
      if (!res.headersSent) {
        res.status(502).end();
      }
    } finally {
      mediaProxyRateLimiter.releaseJobSlot();
    }
  });
  app.get("/api/media-probe", checkApiRateLimit, async (req, res) => {
    try {
      const targetUrl = typeof req.query.url === "string" ? req.query.url.trim() : "";
      const refererUrl = typeof req.query.ref === "string" ? req.query.ref.trim() : "";
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ ok: false, error: "Valid media URL is required" });
      }
      const probe = await sandboxedProbeMediaStream(targetUrl, {
        refererUrl: refererUrl || void 0
      });
      return res.status(200).json(probe);
    } catch {
      return res.status(502).json({ ok: false, error: "Unable to probe media stream" });
    }
  });
  app.get("/api/media-transcode", async (req, res) => {
    const rateCheck = mediaTranscodeRateLimiter.allowRequest(getClientIp(req));
    if (!rateCheck.allowed) {
      res.setHeader("Retry-After", String(rateCheck.retryAfterSec ?? 5));
      return res.status(429).json({
        success: false,
        error: "RATE_LIMIT_EXCEEDED"
      });
    }
    if (!mediaTranscodeRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: "CONCURRENCY_LIMIT_REACHED",
        message: "Compatibility transcoder is busy. Please try again in a moment."
      });
    }
    try {
      const targetUrl = typeof req.query.url === "string" ? req.query.url.trim() : "";
      const refererUrl = typeof req.query.ref === "string" ? req.query.ref.trim() : "";
      const rawStart = typeof req.query.start === "string" ? parseFloat(req.query.start) : 0;
      if (!targetUrl || targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "Valid media URL is required" });
      }
      await sandboxedTranscodeMediaStream(targetUrl, req, res, {
        refererUrl: refererUrl || void 0,
        startSeconds: Number.isFinite(rawStart) && rawStart > 0 ? rawStart : 0
      });
    } catch {
      if (!res.headersSent) {
        res.status(502).end();
      }
    } finally {
      mediaTranscodeRateLimiter.releaseJobSlot();
    }
  });
  app.post("/api/scraper/resolve-item", checkApiRateLimit, async (req, res) => {
    try {
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const targetUrl = body.url;
      if (typeof targetUrl !== "string" || !targetUrl.trim()) {
        return res.status(400).json({ success: false, error: "A valid URL string is required" });
      }
      if (targetUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "URL exceeds maximum allowed length (2048 chars)" });
      }
      const resolvedMp4Only = body.mp4Only !== false;
      const resolvedDohProvider = normalizeDohProvider(body.dohProvider);
      const proxyCheck = typeof body.proxyUrl === "string" ? validateProxyUrlInput(body.proxyUrl) : { valid: true, normalized: "" };
      if (!proxyCheck.valid) {
        return res.status(400).json({ success: false, error: proxyCheck.error || "Invalid proxy URL" });
      }
      const resolvedProxyUrl = proxyCheck.normalized || void 0;
      const safeUserAgent = sanitizeHeaderValue(
        body.userAgent,
        "SecureStream-OTT-Scraper/2.1 (Hardened Sandbox; +https://securestream.internal)",
        256
      );
      const fetchRes = await sandboxedFetch(targetUrl.trim(), {
        timeoutMs: 6e3,
        maxSizeBytes: 3 * 1024 * 1024,
        maxRedirects: 6,
        userAgent: safeUserAgent,
        dohProvider: resolvedDohProvider,
        proxyUrl: resolvedProxyUrl,
        stopOnBinaryMedia: true
      });
      const resolved = await resolvePlayableLinkWithHops({
        initialPage: fetchRes,
        mp4Only: resolvedMp4Only,
        maxHops: 4,
        maxFetches: 7,
        totalBudgetMs: 11500,
        fetchPage: (hopUrl, refererUrl) => {
          const refOrigin = deriveSafeOriginHeader(refererUrl);
          return sandboxedFetch(hopUrl, {
            timeoutMs: 4200,
            maxSizeBytes: 2 * 1024 * 1024,
            maxRedirects: 6,
            userAgent: safeUserAgent,
            dohProvider: resolvedDohProvider,
            proxyUrl: resolvedProxyUrl,
            customHeaders: refOrigin ? { Referer: refOrigin } : void 0,
            stopOnBinaryMedia: true
          });
        },
        probeHead: (probeUrl, refererUrl) => probeDownloadLink(probeUrl, {
          timeoutMs: 3200,
          userAgent: safeUserAgent,
          dohProvider: resolvedDohProvider,
          proxyUrl: resolvedProxyUrl,
          refererUrl
        })
      });
      return res.json({
        success: true,
        resolvedUrl: fetchRes.finalUrl,
        statusCode: fetchRes.statusCode,
        items: resolved.items,
        bestItem: resolved.bestItem,
        pageThumbnail: resolved.pageThumbnail,
        pagePreviewVideoUrl: resolved.pagePreviewVideoUrl,
        pageDescription: resolved.pageDescription,
        hopsCount: resolved.hopsVisited.length,
        mp4Only: resolvedMp4Only,
        downloadCheck: buildDownloadCheckSummary(resolved.items, resolvedMp4Only)
      });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "Unable to resolve content item safely";
      const isSafeMessage = rawMsg.startsWith("[SECURITY HARDENING]") || rawMsg.startsWith("[EXECUTION TIMEOUT]") || rawMsg.startsWith("[RESOURCE EXHAUSTION]") || rawMsg.startsWith("[SECURITY LIMIT]");
      return res.status(400).json({
        success: false,
        error: isSafeMessage ? rawMsg : "Unable to resolve content page safely."
      });
    }
  });
  app.post("/api/vpn/test", checkApiRateLimit, async (req, res) => {
    try {
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const dohProvider = normalizeDohProvider(body.dohProvider);
      const proxyCheck = typeof body.proxyUrl === "string" ? validateProxyUrlInput(body.proxyUrl) : { valid: true, normalized: "" };
      if (!proxyCheck.valid) {
        return res.status(400).json({ success: false, error: proxyCheck.error || "Invalid proxy URL" });
      }
      const proxyUrl = proxyCheck.normalized || void 0;
      let dohLatencyMs = null;
      if (dohProvider !== "system") {
        const doh = await resolveViaDoH("example.com", dohProvider, void 0, 4e3);
        dohLatencyMs = doh.latencyMs;
      }
      const startIp = Date.now();
      const ipRes = await sandboxedFetch("https://api.ipify.org?format=json", {
        timeoutMs: 4500,
        maxSizeBytes: 8 * 1024,
        dohProvider,
        proxyUrl
      });
      const routeLatencyMs = Date.now() - startIp;
      let exitIp = "";
      try {
        const parsed = JSON.parse(ipRes.body);
        if (typeof parsed.ip === "string") exitIp = parsed.ip;
      } catch {
      }
      return res.json({
        success: true,
        dohProvider,
        dohLatencyMs,
        proxyActive: Boolean(proxyUrl),
        routeLatencyMs,
        exitIp
      });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "Connection test failed";
      return res.status(400).json({
        success: false,
        error: rawMsg
      });
    }
  });
  app.post("/api/github-config/validate", checkApiRateLimit, (req, res) => {
    try {
      const jsonString = req.body && typeof req.body === "object" ? req.body.jsonString : void 0;
      if (typeof jsonString !== "string" || !jsonString.trim()) {
        return res.status(400).json({ isValid: false, error: "A valid JSON string is required" });
      }
      const validation = validateScraperConfig(jsonString);
      return res.json(validation);
    } catch {
      return res.status(500).json({ isValid: false, error: "Configuration validation failed" });
    }
  });
  app.post("/api/github-config/fetch", checkApiRateLimit, async (req, res) => {
    if (!apiRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: "CONCURRENCY_LIMIT_REACHED",
        message: "Too many concurrent configuration fetches. Please retry shortly."
      });
    }
    try {
      const githubUrl = req.body && typeof req.body === "object" ? req.body.githubUrl : void 0;
      if (typeof githubUrl !== "string" || !githubUrl.trim()) {
        return res.status(400).json({ success: false, error: "GitHub repository or file URL is required" });
      }
      if (githubUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "GitHub URL exceeds maximum length (2048 chars)" });
      }
      const urlCheck = validateGitHubUrl(githubUrl.trim());
      if (!urlCheck.isValid || !urlCheck.normalizedRawUrl) {
        securityLogger.logEvent({
          type: "MALICIOUS_CONFIG_REJECTED",
          severity: "HIGH",
          targetUrl: githubUrl.trim(),
          details: urlCheck.error || "Invalid GitHub URL format",
          actionTaken: "BLOCKED"
        });
        return res.status(400).json({ success: false, error: urlCheck.error });
      }
      const fetchRes = await sandboxedFetch(urlCheck.normalizedRawUrl, {
        timeoutMs: 5e3,
        maxSizeBytes: 64 * 1024,
        // 64KB max config
        allowedHostnames: ["raw.githubusercontent.com"]
      });
      const configCheck = validateScraperConfig(fetchRes.body);
      if (!configCheck.isValid || !configCheck.sanitizedConfig) {
        return res.status(400).json({
          success: false,
          error: configCheck.error,
          violations: configCheck.violations
        });
      }
      return res.json({
        success: true,
        config: configCheck.sanitizedConfig,
        checksum: configCheck.checksum,
        sourceUrl: urlCheck.normalizedRawUrl
      });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "GitHub fetch failed";
      const isSafeMessage = rawMsg.startsWith("[SECURITY HARDENING]") || rawMsg.startsWith("[EXECUTION TIMEOUT]") || rawMsg.startsWith("[RESOURCE EXHAUSTION]") || rawMsg.startsWith("[SECURITY LIMIT]");
      return res.status(400).json({
        success: false,
        error: isSafeMessage ? rawMsg : "Failed to fetch configuration from GitHub safely."
      });
    } finally {
      apiRateLimiter.releaseJobSlot();
    }
  });
  app.post("/api/github-repo/analyze", checkApiRateLimit, async (req, res) => {
    if (!apiRateLimiter.acquireJobSlot()) {
      return res.status(503).json({
        success: false,
        error: "Too many concurrent GitHub analyses. Please retry shortly."
      });
    }
    try {
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const githubUrl = typeof body.githubUrl === "string" ? body.githubUrl : void 0;
      const rawPreferredPath = typeof body.preferredPlaylistPath === "string" ? body.preferredPlaylistPath.trim() : "";
      const preferredPlaylistPath = rawPreferredPath && isValidRepoPlaylistPath(rawPreferredPath) ? rawPreferredPath : void 0;
      if (rawPreferredPath && !preferredPlaylistPath) {
        return res.status(400).json({ success: false, error: "Invalid playlist path selected." });
      }
      if (!githubUrl || !githubUrl.trim()) {
        return res.status(400).json({ success: false, error: "GitHub link is required." });
      }
      if (githubUrl.length > 2048) {
        return res.status(400).json({ success: false, error: "GitHub URL exceeds maximum length." });
      }
      const target = parseGitHubTargetUrl(githubUrl.trim());
      if (!target.isValid || !target.kind || !target.owner || !target.repo || !target.canonicalUrl) {
        securityLogger.logEvent({
          type: "MALICIOUS_CONFIG_REJECTED",
          severity: "HIGH",
          targetUrl: githubUrl.trim(),
          details: target.error || "Invalid GitHub target URL",
          actionTaken: "BLOCKED"
        });
        return res.status(400).json({ success: false, error: target.error || "Invalid GitHub URL." });
      }
      const ghApiHeaders = {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
      };
      const fetchRepoMeta = async () => {
        try {
          const metaUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}`;
          const metaRes = await sandboxedFetch(metaUrl, {
            timeoutMs: 6e3,
            maxSizeBytes: 128 * 1024,
            allowedHostnames: ["api.github.com"],
            customHeaders: ghApiHeaders
          });
          if (metaRes.statusCode === 404) {
            throw new Error("NOT_FOUND:Repository not found or is private.");
          }
          if (metaRes.statusCode === 403 || metaRes.statusCode === 429) {
            throw new Error("RATE_LIMIT:GitHub API rate limit reached. Try pasting a direct raw/blob file link instead.");
          }
          if (metaRes.statusCode < 200 || metaRes.statusCode >= 300) {
            return void 0;
          }
          const json = JSON.parse(metaRes.body);
          return {
            fullName: typeof json.full_name === "string" ? json.full_name : `${target.owner}/${target.repo}`,
            description: typeof json.description === "string" ? json.description : "",
            defaultBranch: typeof json.default_branch === "string" ? json.default_branch : "main",
            stars: typeof json.stargazers_count === "number" ? json.stargazers_count : 0,
            language: typeof json.language === "string" ? json.language : "",
            topics: Array.isArray(json.topics) ? json.topics.filter((t) => typeof t === "string").slice(0, 12) : [],
            homepage: typeof json.homepage === "string" && json.homepage.trim() ? json.homepage.trim() : void 0
          };
        } catch (err) {
          const msg = err instanceof Error ? err.message : "";
          if (msg.startsWith("NOT_FOUND:") || msg.startsWith("RATE_LIMIT:")) {
            throw err;
          }
          return void 0;
        }
      };
      const fetchRawFileSafe = async (branch, filePath) => {
        const isPlaylist = /\.m3u8?$/i.test(filePath);
        const isJson = /\.json$/i.test(filePath);
        const encodedPath = filePath.split("/").map((s) => encodeURIComponent(s)).join("/");
        const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/${encodeURIComponent(branch)}/${encodedPath}`;
        try {
          const fileRes = await sandboxedFetch(rawUrl, {
            timeoutMs: 6500,
            maxSizeBytes: isPlaylist ? 1024 * 1024 : isJson ? 512 * 1024 : 64 * 1024,
            allowedHostnames: ["raw.githubusercontent.com"]
          });
          if (fileRes.statusCode < 200 || fileRes.statusCode >= 300 || !fileRes.body) return null;
          return { path: filePath, content: fileRes.body };
        } catch {
          return null;
        }
      };
      const files = [];
      let allTreePaths = [];
      let repoMeta;
      let resolvedSelectedPath = preferredPlaylistPath;
      if (target.kind === "github-pages" && target.normalizedRawUrl && target.allowedHost && target.path) {
        const isPlaylist = /\.m3u8?$/i.test(target.path);
        const fileRes = await sandboxedFetch(target.normalizedRawUrl, {
          timeoutMs: 7e3,
          maxSizeBytes: isPlaylist ? 1024 * 1024 : 512 * 1024,
          allowedHostnames: [target.allowedHost]
        });
        if (fileRes.statusCode === 404) {
          return res.status(404).json({ success: false, error: "Streaming playlist not found at this GitHub Pages URL." });
        }
        if (fileRes.statusCode < 200 || fileRes.statusCode >= 300) {
          return res.status(400).json({ success: false, error: `GitHub Pages returned HTTP ${fileRes.statusCode}.` });
        }
        files.push({ path: target.path, content: fileRes.body });
        allTreePaths = [target.path];
        resolvedSelectedPath = target.path;
      } else if (target.kind === "file" && target.normalizedRawUrl && target.path) {
        const isPlaylist = /\.m3u8?$/i.test(target.path);
        const isJson = /\.json$/i.test(target.path);
        const fileRes = await sandboxedFetch(target.normalizedRawUrl, {
          timeoutMs: 7e3,
          maxSizeBytes: isPlaylist ? 1024 * 1024 : isJson ? 512 * 1024 : 64 * 1024,
          allowedHostnames: ["raw.githubusercontent.com"]
        });
        if (fileRes.statusCode === 404) {
          return res.status(404).json({ success: false, error: "GitHub file not found or repository is private." });
        }
        if (fileRes.statusCode < 200 || fileRes.statusCode >= 300) {
          return res.status(400).json({ success: false, error: `GitHub returned HTTP ${fileRes.statusCode} for this file.` });
        }
        files.push({ path: target.path, content: fileRes.body });
        allTreePaths = [target.path];
        resolvedSelectedPath = target.path;
        try {
          repoMeta = await fetchRepoMeta();
        } catch {
          repoMeta = void 0;
        }
      } else {
        repoMeta = await fetchRepoMeta();
        if (!repoMeta) {
          return res.status(400).json({
            success: false,
            error: "Could not read repository metadata from GitHub. Verify the link is public and try again."
          });
        }
        const branch = target.branch || repoMeta.defaultBranch || "main";
        const treeUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`;
        const treeRes = await sandboxedFetch(treeUrl, {
          timeoutMs: 6500,
          maxSizeBytes: 512 * 1024,
          allowedHostnames: ["api.github.com"],
          customHeaders: ghApiHeaders
        });
        if (treeRes.statusCode === 404) {
          return res.status(404).json({ success: false, error: `Branch '${branch}' was not found in ${target.owner}/${target.repo}.` });
        }
        if (treeRes.statusCode === 403 || treeRes.statusCode === 429) {
          return res.status(429).json({
            success: false,
            error: "GitHub API rate limit reached. Try pasting a direct raw/blob file link instead."
          });
        }
        if (treeRes.statusCode >= 200 && treeRes.statusCode < 300) {
          try {
            const treeJson = JSON.parse(treeRes.body);
            if (Array.isArray(treeJson.tree)) {
              allTreePaths = treeJson.tree.filter((n) => n && n.type === "blob" && typeof n.path === "string").map((n) => n.path);
            }
          } catch {
            allTreePaths = [];
          }
        }
        if (preferredPlaylistPath) {
          const picked = await fetchRawFileSafe(branch, preferredPlaylistPath);
          if (!picked) {
            return res.status(404).json({
              success: false,
              error: `Could not load '${preferredPlaylistPath}' from ${target.owner}/${target.repo}.`
            });
          }
          files.push(picked);
        } else {
          const candidates = selectCandidateRepoFiles(allTreePaths, target.path || "", 8);
          for (let i = 0; i < candidates.length; i += 4) {
            const batch = candidates.slice(i, i + 4);
            const fetched = await Promise.all(batch.map((p) => fetchRawFileSafe(branch, p)));
            for (const item of fetched) {
              if (item) files.push(item);
            }
          }
          const firstPlaylist = candidates.find((p) => /\.m3u8?$/i.test(p));
          if (firstPlaylist) resolvedSelectedPath = firstPlaylist;
        }
      }
      const analysis = deriveScraperConfigFromRepoFiles({
        target: {
          kind: target.kind,
          owner: target.owner,
          repo: target.repo,
          branch: target.branch || repoMeta?.defaultBranch,
          path: target.path,
          canonicalUrl: target.canonicalUrl
        },
        repoMeta,
        files,
        allTreePaths,
        selectedPlaylistPath: resolvedSelectedPath
      });
      return res.json(analysis);
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : "GitHub analysis failed";
      if (rawMsg.startsWith("NOT_FOUND:")) {
        return res.status(404).json({ success: false, error: rawMsg.replace("NOT_FOUND:", "") });
      }
      if (rawMsg.startsWith("RATE_LIMIT:")) {
        return res.status(429).json({ success: false, error: rawMsg.replace("RATE_LIMIT:", "") });
      }
      const isSafeMessage = rawMsg.startsWith("[SECURITY HARDENING]") || rawMsg.startsWith("[EXECUTION TIMEOUT]") || rawMsg.startsWith("[RESOURCE EXHAUSTION]") || rawMsg.startsWith("[SECURITY LIMIT]");
      return res.status(400).json({
        success: false,
        error: isSafeMessage ? rawMsg : "Failed to inspect GitHub link safely."
      });
    } finally {
      apiRateLimiter.releaseJobSlot();
    }
  });
  app.get("/api/security/stats", checkApiRateLimit, (_req, res) => {
    const stats = securityLogger.getStats(scraperRateLimiter.getActiveJobs());
    const events = securityLogger.getEvents(60);
    return res.json({ stats, events });
  });
  app.post("/api/security/simulate-attack", checkApiRateLimit, async (req, res) => {
    const attackType = req.body && typeof req.body === "object" ? req.body.attackType : void 0;
    if (typeof attackType !== "string" || !ALLOWED_ATTACK_TYPES.has(attackType)) {
      return res.status(400).json({
        success: false,
        error: "INVALID_ATTACK_TYPE",
        message: "Unsupported simulation test identifier."
      });
    }
    let target = "";
    switch (attackType) {
      case "LOCALHOST":
        target = "http://127.0.0.1:8080/admin";
        break;
      case "CLOUD_METADATA_GCP":
        target = "http://metadata.google.internal/computeMetadata/v1/";
        break;
      case "CLOUD_METADATA_AWS":
        target = "http://169.254.169.254/latest/meta-data/iam/security-credentials/";
        break;
      case "PRIVATE_SUBNET_10":
        target = "http://10.0.0.1/router-config";
        break;
      case "PRIVATE_SUBNET_192":
        target = "http://192.168.1.1/internal-db";
        break;
      case "DECIMAL_IP_SSRF":
        target = "http://2130706433/";
        break;
      case "HEX_IP_SSRF":
        target = "http://0x7f000001/";
        break;
      case "OCTAL_IP_SSRF":
        target = "http://0177.0.0.1/";
        break;
      case "DANGEROUS_PROTOCOL":
        target = "file:///etc/passwd";
        break;
      case "CODE_INJECTION_CONFIG": {
        const badConfig = JSON.stringify({
          name: "ExploitConfig",
          selectors: {
            videoSelector: "video"
          },
          evilPayload: "function() { require('child_process').execSync('id'); }"
        });
        const configResult = validateScraperConfig(badConfig);
        return res.json({
          attackType,
          targetUrl: "inline://malicious-config.json",
          blocked: !configResult.isValid,
          reason: configResult.error || "Blocked by configuration validator",
          errorCode: "MALICIOUS_PATTERN_FILTER"
        });
      }
      default:
        return res.status(400).json({ success: false, error: "INVALID_ATTACK_TYPE" });
    }
    const validation = await validateUrlForScraping(target);
    if (!validation.isSafe) {
      securityLogger.logEvent({
        type: validation.errorCode === "METADATA_ENDPOINT_BLOCKED" ? "METADATA_ENDPOINT_BLOCKED" : validation.errorCode === "LOOPBACK_BLOCKED" ? "LOCALHOST_BLOCKED" : "SSRF_BLOCKED",
        severity: "HIGH",
        targetUrl: target,
        details: `Simulated attack [${attackType}] was intercepted: ${validation.error}`,
        resolvedIp: validation.resolvedIps?.[0],
        actionTaken: "BLOCKED"
      });
    }
    return res.json({
      attackType,
      targetUrl: target,
      blocked: !validation.isSafe,
      reason: validation.error || "Safe URL",
      errorCode: validation.errorCode || "NONE",
      resolvedIps: validation.resolvedIps || []
    });
  });
  app.use((err, _req, res, _next) => {
    if (err && (err.type === "entity.parse.failed" || err instanceof SyntaxError && err.status === 400)) {
      return res.status(400).json({
        success: false,
        error: "INVALID_JSON_PAYLOAD",
        message: "Request body contains malformed JSON."
      });
    }
    if (err && err.type === "entity.too.large") {
      return res.status(413).json({
        success: false,
        error: "PAYLOAD_TOO_LARGE",
        message: "Request body exceeds the 1MB limit."
      });
    }
    return res.status(500).json({
      success: false,
      error: "INTERNAL_SERVER_ERROR",
      message: "An unexpected server error occurred."
    });
  });
  app.get("/favicon.ico", (_req, res) => {
    res.status(204).end();
  });
  app.use("/api", (_req, res) => {
    res.status(404).json({
      success: false,
      error: "API_ROUTE_NOT_FOUND",
      message: "Requested API endpoint does not exist."
    });
  });
  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.resolve(__dirname, "dist")));
    app.get("*", (_req, res) => {
      res.sendFile(path.resolve(__dirname, "dist", "index.html"));
    });
  }
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`[SECURESTREAM OTT] Full-stack engine listening on port ${PORT}`);
  });
}
startServer().catch((err) => {
  console.error("[FATAL SERVER ERROR]", err);
  process.exit(1);
});
