import { securityLogger } from './securityLogger.ts';

interface ClientBucket {
  tokens: number;
  lastRefill: number;
}

const MAX_BUCKETS = 1000;
const STALE_BUCKET_MS = 10 * 60 * 1000; // 10 minutes

export class ScraperRateLimiter {
  private buckets = new Map<string, ClientBucket>();
  private activeJobsCount = 0;
  private readonly maxTokens: number;
  private readonly refillRatePerMs: number;
  private readonly maxConcurrentJobs: number;

  constructor(requestsPerMinute = 30, maxConcurrentJobs = 3) {
    this.maxTokens = requestsPerMinute;
    this.refillRatePerMs = requestsPerMinute / (60 * 1000);
    this.maxConcurrentJobs = maxConcurrentJobs;
  }

  private pruneStaleBuckets(now: number): void {
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.lastRefill > STALE_BUCKET_MS) {
        this.buckets.delete(key);
      }
    }
    // Hard cap to prevent memory exhaustion from spoofed source keys
    if (this.buckets.size >= MAX_BUCKETS) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) {
        this.buckets.delete(oldestKey);
      }
    }
  }

  /**
   * Checks if a client is allowed to start a new request.
   */
  allowRequest(clientIp: string): { allowed: boolean; remaining: number; retryAfterSec?: number } {
    const key = (clientIp || 'unknown').slice(0, 64);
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

    const retryAfterSec = Math.ceil((1 - bucket.tokens) / (this.refillRatePerMs * 1000));
    securityLogger.logEvent({
      type: 'RATE_LIMIT_EXCEEDED',
      severity: 'MEDIUM',
      targetUrl: 'Scraper API Endpoint',
      clientIp: key,
      details: `Rate limit of ${this.maxTokens} requests/min exceeded. Retry after ${retryAfterSec}s.`,
      actionTaken: 'BLOCKED',
    });

    return { allowed: false, remaining: 0, retryAfterSec };
  }

  /**
   * Concurrency manager for active scraper jobs.
   */
  acquireJobSlot(): boolean {
    if (this.activeJobsCount >= this.maxConcurrentJobs) {
      return false;
    }
    this.activeJobsCount++;
    return true;
  }

  releaseJobSlot(): void {
    if (this.activeJobsCount > 0) {
      this.activeJobsCount--;
    }
  }

  getActiveJobs(): number {
    return this.activeJobsCount;
  }

  getBucketCount(): number {
    return this.buckets.size;
  }
}

export const scraperRateLimiter = new ScraperRateLimiter(180, 6);
export const apiRateLimiter = new ScraperRateLimiter(240, 12);
export const mediaProxyRateLimiter = new ScraperRateLimiter(600, 16);
export const mediaTranscodeRateLimiter = new ScraperRateLimiter(30, 2);

