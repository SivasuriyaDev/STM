import dns from 'dns';
import net from 'net';
import { resolveViaDoH } from './dohResolver.ts';
import type { DohProvider } from '../types/index.ts';

export interface UrlValidationResult {
  isSafe: boolean;
  sanitizedUrl?: string;
  error?: string;
  errorCode?:
    | 'INVALID_PROTOCOL'
    | 'LOOPBACK_BLOCKED'
    | 'PRIVATE_IP_BLOCKED'
    | 'METADATA_ENDPOINT_BLOCKED'
    | 'MALFORMED_URL'
    | 'DNS_RESOLUTION_FAILED'
    | 'RESERVED_IP_BLOCKED';
  resolvedIps?: string[];
  hostname?: string;
}

/**
 * Strips trailing DNS dots and IPv6 brackets for consistent checks.
 */
function normalizeHostname(host: string): string {
  return host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

/**
 * Parses a numeric IPv4 octet that may be decimal, octal (0-prefix), or hex (0x-prefix).
 */
function parseFlexiblePart(part: string): number | null {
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

/**
 * Normalizes decimal, octal, hex, and shorthand IPv4 representations (inet_aton style).
 * Examples:
 * 2130706433 -> 127.0.0.1
 * 0x7f000001 -> 127.0.0.1
 * 0177.0.0.1 -> 127.0.0.1
 * 127.1      -> 127.0.0.1
 * 127.0.1    -> 127.0.0.1
 */
export function normalizeIpAddress(host: string): string | null {
  const cleanHost = normalizeHostname(host);

  if (net.isIPv4(cleanHost) || net.isIPv6(cleanHost)) {
    return cleanHost;
  }

  const parts = cleanHost.split('.');
  if (parts.length < 1 || parts.length > 4) {
    return null;
  }

  const values: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    const val = parseFlexiblePart(part);
    if (val === null || val < 0) return null;
    values.push(val);
  }

  let num = 0;
  if (values.length === 1) {
    if (values[0] > 0xffffffff) return null;
    num = values[0];
  } else if (values.length === 2) {
    if (values[0] > 0xff || values[1] > 0xffffff) return null;
    num = (values[0] << 24) | values[1];
  } else if (values.length === 3) {
    if (values[0] > 0xff || values[1] > 0xff || values[2] > 0xffff) return null;
    num = (values[0] << 24) | (values[1] << 16) | values[2];
  } else {
    if (values.some((v) => v > 0xff)) return null;
    return values.join('.');
  }

  // Convert unsigned 32-bit integer to dotted quad
  const u = num >>> 0;
  return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
}

/**
 * Expands an IPv6 address into 8 lowercase 16-bit hextets.
 * Handles compressed `::` and dotted-quad IPv4 suffixes (e.g. `::ffff:127.0.0.1`).
 */
function expandIpv6(ip: string): number[] | null {
  let addr = ip.toLowerCase().replace(/^\[|\]$/g, '');
  // Strip IPv6 zone ID if present (e.g. fe80::1%eth0)
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }

  if (!net.isIPv6(addr)) {
    return null;
  }

  // Handle trailing dotted IPv4 segment
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.') && net.isIPv4(tail)) {
    const [a, b, c, d] = tail.split('.').map(Number);
    const high = ((a << 8) | b).toString(16);
    const low = ((c << 8) | d).toString(16);
    addr = `${addr.slice(0, lastColon)}:${high}:${low}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (missing < 0) return null;

  const full = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (full.length !== 8) return null;

  const hextets = full.map((h) => parseInt(h, 16));
  if (hextets.some((n) => !Number.isFinite(n) || n < 0 || n > 0xffff)) return null;
  return hextets;
}

function hextetsToIpv4(high: number, low: number): string {
  return `${(high >>> 8) & 255}.${high & 255}.${(low >>> 8) & 255}.${low & 255}`;
}

/**
 * Checks if an IPv4 address is in a disallowed (private/reserved/loopback/cloud metadata) range.
 */
function checkIpv4(targetIp: string): { blocked: boolean; code?: UrlValidationResult['errorCode']; reason?: string } {
  const [a, b, c] = targetIp.split('.').map(Number);

  // Loopback 127.0.0.0/8
  if (a === 127) {
    return { blocked: true, code: 'LOOPBACK_BLOCKED', reason: `Loopback address ${targetIp} is blocked` };
  }

  // Current network / unspecified 0.0.0.0/8
  if (a === 0) {
    return { blocked: true, code: 'LOOPBACK_BLOCKED', reason: `Zero-address ${targetIp} is blocked` };
  }

  // Link-local & Cloud Metadata Endpoints: 169.254.0.0/16 (AWS/GCP/Azure)
  if (a === 169 && b === 254) {
    return { blocked: true, code: 'METADATA_ENDPOINT_BLOCKED', reason: `Cloud metadata endpoint ${targetIp} is blocked` };
  }

  // Private IPv4 (RFC 1918)
  if (a === 10) {
    return { blocked: true, code: 'PRIVATE_IP_BLOCKED', reason: `Private RFC 1918 address ${targetIp} is blocked` };
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return { blocked: true, code: 'PRIVATE_IP_BLOCKED', reason: `Private RFC 1918 address ${targetIp} is blocked` };
  }
  if (a === 192 && b === 168) {
    return { blocked: true, code: 'PRIVATE_IP_BLOCKED', reason: `Private RFC 1918 address ${targetIp} is blocked` };
  }

  // Carrier Grade NAT 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
  if (a === 100 && b >= 64 && b <= 127) {
    return { blocked: true, code: 'PRIVATE_IP_BLOCKED', reason: `Carrier-grade NAT address ${targetIp} is blocked` };
  }

  // IETF Protocol Assignments 192.0.0.0/24
  if (a === 192 && b === 0 && c === 0) {
    return { blocked: true, code: 'RESERVED_IP_BLOCKED', reason: `Reserved IP ${targetIp} is blocked` };
  }

  // Benchmarking 198.18.0.0/15
  if (a === 198 && (b === 18 || b === 19)) {
    return { blocked: true, code: 'RESERVED_IP_BLOCKED', reason: `Benchmarking IP ${targetIp} is blocked` };
  }

  // Documentation TEST-NET ranges
  if (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  ) {
    return { blocked: true, code: 'RESERVED_IP_BLOCKED', reason: `Reserved documentation IP ${targetIp} is blocked` };
  }

  // Multicast & Reserved 224.0.0.0/4 & 240.0.0.0/4
  if (a >= 224) {
    return { blocked: true, code: 'RESERVED_IP_BLOCKED', reason: `Multicast or reserved IP ${targetIp} is blocked` };
  }

  return { blocked: false };
}

/**
 * Checks if an IPv4 or IPv6 is in a disallowed (private/reserved/loopback/cloud metadata) range.
 */
export function isDisallowedIp(ip: string): { blocked: boolean; code?: UrlValidationResult['errorCode']; reason?: string } {
  const cleanIp = normalizeHostname(ip);

  if (net.isIPv4(cleanIp)) {
    return checkIpv4(cleanIp);
  }

  if (net.isIPv6(cleanIp)) {
    const h = expandIpv6(cleanIp);
    if (!h) {
      return { blocked: true, code: 'MALFORMED_URL', reason: `Unrecognized IPv6 address format: ${ip}` };
    }

    const isZeroPrefix = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;

    // Unspecified ::
    if (isZeroPrefix && h[5] === 0 && h[6] === 0 && h[7] === 0) {
      return { blocked: true, code: 'LOOPBACK_BLOCKED', reason: `IPv6 unspecified address ${cleanIp} is blocked` };
    }

    // Loopback ::1
    if (isZeroPrefix && h[5] === 0 && h[6] === 0 && h[7] === 1) {
      return { blocked: true, code: 'LOOPBACK_BLOCKED', reason: `IPv6 loopback ${cleanIp} is blocked` };
    }

    // IPv4-mapped IPv6 ::ffff:0:0/96 (catches BOTH ::ffff:127.0.0.1 AND ::ffff:7f00:1!)
    if (isZeroPrefix && h[5] === 0xffff) {
      const embeddedIpv4 = hextetsToIpv4(h[6], h[7]);
      return checkIpv4(embeddedIpv4);
    }

    // Deprecated IPv4-compatible IPv6 ::0:0/96
    if (isZeroPrefix && h[5] === 0) {
      const embeddedIpv4 = hextetsToIpv4(h[6], h[7]);
      return checkIpv4(embeddedIpv4);
    }

    // NAT64 well-known prefix 64:ff9b::/96 & local-use 64:ff9b:1::/48
    if (h[0] === 0x0064 && h[1] === 0xff9b) {
      const embeddedIpv4 = hextetsToIpv4(h[6], h[7]);
      return checkIpv4(embeddedIpv4);
    }

    // 6to4 prefix 2002::/16 (embeds IPv4 in h[1], h[2])
    if (h[0] === 0x2002) {
      const embeddedIpv4 = hextetsToIpv4(h[1], h[2]);
      return checkIpv4(embeddedIpv4);
    }

    // Teredo 2001:0000::/32 & Documentation 2001:0db8::/32
    if (h[0] === 0x2001 && (h[1] === 0x0000 || h[1] === 0x0db8)) {
      return { blocked: true, code: 'RESERVED_IP_BLOCKED', reason: `Reserved IPv6 range ${cleanIp} is blocked` };
    }

    // Unique Local fc00::/7
    if ((h[0] & 0xfe00) === 0xfc00) {
      return { blocked: true, code: 'PRIVATE_IP_BLOCKED', reason: `IPv6 Unique Local address ${cleanIp} is blocked` };
    }

    // Link-local fe80::/10
    if ((h[0] & 0xffc0) === 0xfe80) {
      return { blocked: true, code: 'PRIVATE_IP_BLOCKED', reason: `IPv6 Link-local address ${cleanIp} is blocked` };
    }

    // Multicast ff00::/8
    if ((h[0] & 0xff00) === 0xff00) {
      return { blocked: true, code: 'RESERVED_IP_BLOCKED', reason: `IPv6 Multicast address ${cleanIp} is blocked` };
    }

    return { blocked: false };
  }

  return { blocked: true, code: 'MALFORMED_URL', reason: `Unrecognized IP address format: ${ip}` };
}

/**
 * Validates a target URL against SSRF, DNS rebinding, and cloud metadata access.
 */
export async function validateUrlForScraping(
  rawUrl: string,
  options?: { dohProvider?: DohProvider }
): Promise<UrlValidationResult> {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { isSafe: false, error: 'URL must be a non-empty string', errorCode: 'MALFORMED_URL' };
  }

  const trimmed = rawUrl.trim();

  if (trimmed.length > 2048) {
    return { isSafe: false, error: 'URL exceeds maximum length of 2048 characters', errorCode: 'MALFORMED_URL' };
  }

  // Reject control characters / null bytes
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    return { isSafe: false, error: 'URL contains forbidden control characters', errorCode: 'MALFORMED_URL' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { isSafe: false, error: 'Invalid URL syntax', errorCode: 'MALFORMED_URL' };
  }

  // 1. Protocol check: Allow ONLY http: and https:
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      isSafe: false,
      error: `Protocol '${parsed.protocol}' is forbidden. Only HTTP and HTTPS are permitted.`,
      errorCode: 'INVALID_PROTOCOL',
    };
  }

  // Disallow user credentials embedded in URL (e.g. http://admin:pass@host)
  if (parsed.username || parsed.password) {
    return {
      isSafe: false,
      error: 'Embedded user authentication credentials in URL are prohibited',
      errorCode: 'MALFORMED_URL',
    };
  }

  const hostname = normalizeHostname(parsed.hostname);
  if (!hostname) {
    return { isSafe: false, error: 'URL is missing a valid hostname', errorCode: 'MALFORMED_URL' };
  }

  // 2. Disallow common dangerous hostnames
  const forbiddenHostnames = [
    'localhost',
    'localhost.localdomain',
    'broadcasthost',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    'metadata.internal',
    'metadata',
    'instance-data',
    'metadata.azure.com',
  ];

  if (
    forbiddenHostnames.includes(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    return {
      isSafe: false,
      hostname,
      error: `Access to internal host '${hostname}' is prohibited.`,
      errorCode: hostname.includes('metadata') ? 'METADATA_ENDPOINT_BLOCKED' : 'LOOPBACK_BLOCKED',
    };
  }

  // 3. Check for literal IP representation (decimal, hex, octal, shorthand, IPv6)
  const normalizedLiteralIp = normalizeIpAddress(hostname);
  if (normalizedLiteralIp) {
    const check = isDisallowedIp(normalizedLiteralIp);
    if (check.blocked) {
      return {
        isSafe: false,
        hostname,
        resolvedIps: [normalizedLiteralIp],
        error: check.reason,
        errorCode: check.code,
      };
    }
    return {
      isSafe: true,
      sanitizedUrl: parsed.toString(),
      hostname,
      resolvedIps: [normalizedLiteralIp],
    };
  }

  // 4. DNS Pre-Resolution: Resolve via selected encrypted DoH provider or system DNS
  try {
    let resolvedIps: string[] = [];
    if (options?.dohProvider && options.dohProvider !== 'system') {
      try {
        const doh = await resolveViaDoH(hostname, options.dohProvider);
        resolvedIps = doh.ips;
      } catch {
        // Fallback cleanly to OS DNS if DoH endpoint is unreachable, still strictly SSRF-checked below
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
        errorCode: 'DNS_RESOLUTION_FAILED',
      };
    }

    // Verify EVERY resolved IP
    for (const addr of resolvedIps) {
      const check = isDisallowedIp(addr);
      if (check.blocked) {
        return {
          isSafe: false,
          hostname,
          resolvedIps,
          error: `DNS resolution for '${hostname}' returned blocked IP ${addr}: ${check.reason}`,
          errorCode: check.code,
        };
      }
    }

    return {
      isSafe: true,
      sanitizedUrl: parsed.toString(),
      hostname,
      resolvedIps,
    };
  } catch (err: unknown) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    return {
      isSafe: false,
      hostname,
      error: `DNS lookup failed for '${hostname}': ${errorMsg}`,
      errorCode: 'DNS_RESOLUTION_FAILED',
    };
  }
}
