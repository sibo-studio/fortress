/**
 * Límite de solicitudes por clave (POL-04, FTR-WEB-004).
 * La tienda en memoria sirve para una sola instancia. En serverless cada instancia tiene su propia
 * memoria: en producción usa una tienda compartida que implemente RateLimitStore (por ejemplo
 * Redis), aprobada como proveedor en vendors.yaml.
 */

export type RateLimitResult = { allowed: boolean; remaining: number; retryAfterMs: number };

export interface RateLimitStore {
  hit(key: string, windowMs: number, now: number): Promise<{ count: number; resetAt: number }>;
}

export class MemoryStore implements RateLimitStore {
  private readonly buckets = new Map<string, { count: number; resetAt: number }>();
  private readonly maxKeys: number;
  constructor(maxKeys = 10_000) {
    this.maxKeys = maxKeys;
  }
  async hit(key: string, windowMs: number, now: number) {
    let b = this.buckets.get(key);
    if (!b || b.resetAt <= now) {
      if (this.buckets.size >= this.maxKeys) this.evict(now);
      b = { count: 0, resetAt: now + windowMs };
      this.buckets.set(key, b);
    }
    b.count += 1;
    return { count: b.count, resetAt: b.resetAt };
  }
  private evict(now: number) {
    for (const [k, v] of this.buckets) if (v.resetAt <= now) this.buckets.delete(k);
    if (this.buckets.size >= this.maxKeys) {
      const first = this.buckets.keys().next();
      if (!first.done) this.buckets.delete(first.value);
    }
  }
}

export function createRateLimiter(opts: {
  limit: number;
  windowMs: number;
  store?: RateLimitStore;
  now?: () => number;
}) {
  if (!Number.isInteger(opts.limit) || opts.limit < 1) throw new Error("limit inválido");
  const store = opts.store ?? new MemoryStore();
  const now = opts.now ?? Date.now;
  return async function check(key: string): Promise<RateLimitResult> {
    const t = now();
    let r: { count: number; resetAt: number };
    try {
      r = await store.hit(key, opts.windowMs, t);
    } catch {
      // Falla cerrada: si la tienda no responde, se rechaza.
      return { allowed: false, remaining: 0, retryAfterMs: opts.windowMs };
    }
    const allowed = r.count <= opts.limit;
    return { allowed, remaining: Math.max(0, opts.limit - r.count), retryAfterMs: allowed ? 0 : r.resetAt - t };
  };
}

/** Clave a partir de la IP del cliente según la cabecera del proveedor de hosting. */
export function clientKey(headers: { get(name: string): string | null }, scope: string): string {
  const fwd = headers.get("x-forwarded-for") ?? "";
  const ip = fwd.split(",")[0]?.trim() || headers.get("x-real-ip") || "desconocida";
  return `${scope}:${ip}`;
}
