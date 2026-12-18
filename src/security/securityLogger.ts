import { SecurityEvent, SecurityStats } from '../types/index.ts';

const SENSITIVE_QUERY_KEYS = /^(token|access_token|api_?key|key|secret|password|pass|pwd|auth|authorization|sig|signature|session|cookie)$/i;

/**
 * Strips CR/LF and control characters and redacts sensitive URL query parameters.
 */
export function sanitizeLogText(value: string, maxLen = 300): string {
  if (typeof value !== 'string') return '';
  let cleaned = value.replace(/[\r\n\x00-\x1f\x7f]/g, ' ').trim();
  // Redact query secrets if text looks like or contains a URL query string
  cleaned = cleaned.replace(/([?&])([a-zA-Z0-9_-]+)=([^&#\s]*)/g, (match, sep: string, key: string) => {
    return SENSITIVE_QUERY_KEYS.test(key) ? `${sep}${key}=[REDACTED]` : match;
  });
  return cleaned.slice(0, maxLen);
}

class SecurityAuditLogger {
  private events: SecurityEvent[] = [];
  private maxEvents = 200;
  private totalScrapesCount = 0;
  private blockedAttacksCount = 0;
  private lastThreatTimestamp?: string;

  constructor() {
    // Start with a clean, truthful audit log (no seeded dummy entries)
  }

  logEvent(event: Omit<SecurityEvent, 'id' | 'timestamp'>): SecurityEvent {
    const newEvent: SecurityEvent = {
      id: 'sec-' + Math.random().toString(36).substring(2, 9),
      timestamp: new Date().toISOString(),
      ...event,
      targetUrl: sanitizeLogText(event.targetUrl, 240),
      details: sanitizeLogText(event.details, 320),
      clientIp: event.clientIp ? sanitizeLogText(event.clientIp, 64) : undefined,
      resolvedIp: event.resolvedIp ? sanitizeLogText(event.resolvedIp, 64) : undefined,
    };

    if (event.actionTaken === 'BLOCKED') {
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

  getEvents(limit = 50, filterType?: string): SecurityEvent[] {
    if (!filterType || filterType === 'ALL') {
      return this.events.slice(0, limit);
    }
    return this.events.filter((e) => e.type === filterType || e.severity === filterType).slice(0, limit);
  }

  getStats(activeJobs = 0): SecurityStats {
    return {
      totalScrapes: this.totalScrapesCount,
      blockedAttacks: this.blockedAttacksCount,
      activeJobs,
      lastThreatAt: this.lastThreatTimestamp,
      sandboxHealth: 'Optimal',
      dnsRebindingProtected: true,
      privateIpFilterActive: true,
    };
  }

  clear() {
    this.events = [];
    this.blockedAttacksCount = 0;
    this.totalScrapesCount = 0;
  }
}

export const securityLogger = new SecurityAuditLogger();
