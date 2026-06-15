// lib/rateLimit.ts — In-memory per-IP rate limiting (no external package needed)
// Uses a sliding window approach. Resets are per window, not rolling.

interface RateLimitEntry {
  count:     number;
  windowStart: number;
}

const store = new Map<string, RateLimitEntry>();

// Clean up old entries every 10 minutes to prevent memory leaks
setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of store.entries()) {
    if (now - entry.windowStart > 60 * 60 * 1000) store.delete(key);
  }
}, 10 * 60 * 1000);

export interface RateLimitResult {
  allowed:    boolean;
  remaining:  number;
  resetInMs:  number;
}

/**
 * @param ip        — The requester's IP address
 * @param limit     — Max requests allowed per window
 * @param windowMs  — Window duration in milliseconds
 */
export function checkRateLimit(ip: string, limit: number, windowMs: number): RateLimitResult {
  const now   = Date.now();
  const entry = store.get(ip);

  if (!entry || now - entry.windowStart >= windowMs) {
    // New window
    store.set(ip, { count: 1, windowStart: now });
    return { allowed: true, remaining: limit - 1, resetInMs: windowMs };
  }

  if (entry.count >= limit) {
    const resetInMs = windowMs - (now - entry.windowStart);
    return { allowed: false, remaining: 0, resetInMs };
  }

  entry.count++;
  return { allowed: true, remaining: limit - entry.count, resetInMs: windowMs - (now - entry.windowStart) };
}

/**
 * Get the real IP from Next.js request headers (handles proxies/Vercel/Cloudflare).
 */
export function getIp(request: Request): string {
  const headers = (request as any).headers;
  return (
    headers.get?.('cf-connecting-ip') ||
    headers.get?.('x-real-ip') ||
    headers.get?.('x-forwarded-for')?.split(',')[0]?.trim() ||
    '127.0.0.1'
  );
}
