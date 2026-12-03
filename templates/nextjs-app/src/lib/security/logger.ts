/**
 * Registro JSON estructurado con redacción automática (POL-09, FTR-LOG-001/002).
 */

export type Level = "debug" | "info" | "warn" | "error";
export type SecurityEvent =
  | "auth.login.success"
  | "auth.login.failure"
  | "auth.logout"
  | "authz.denied"
  | "ratelimit.blocked"
  | "input.rejected"
  | "admin.action"
  | "permission.changed";

const SENSITIVE_KEY = /pass(word)?|secret|token|authorization|cookie|api[-_]?key|session|credential|card|cvv|ssn/i;
const EMAIL = /([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
const LONG_DIGITS = /\b\d[\d -]{6,}\d\b/g;
const BEARER = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi;

export function redact(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[profundidad]";
  if (typeof value === "string") {
    return value.replace(BEARER, "$1 [REDACTED]").replace(EMAIL, "$1***@$2").replace(LONG_DIGITS, "[NUM]");
  }
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
  if (value && typeof value === "object") {
    if (value instanceof Error) return { name: value.name };
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SENSITIVE_KEY.test(k) ? "[REDACTED]" : redact(v, depth + 1);
    }
    return out;
  }
  return value;
}

export type Logger = {
  debug(msg: string, fields?: Record<string, unknown>): void;
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
  security(event: SecurityEvent, fields?: Record<string, unknown>): void;
  child(fields: Record<string, unknown>): Logger;
};

export function createLogger(opts: {
  sink?: (line: string) => void;
  now?: () => Date;
  base?: Record<string, unknown>;
} = {}): Logger {
  const sink = opts.sink ?? ((line: string) => process.stdout.write(line + "\n"));
  const now = opts.now ?? (() => new Date());
  const base = opts.base ?? {};
  const emit = (level: Level, msg: string, fields: Record<string, unknown> = {}, event?: SecurityEvent) => {
    const entry = {
      ts: now().toISOString(),
      level,
      msg: redact(msg),
      ...(event ? { event, category: "security" } : {}),
      ...(redact({ ...base, ...fields }) as Record<string, unknown>),
    };
    sink(JSON.stringify(entry));
  };
  return {
    debug: (m, f) => emit("debug", m, f),
    info: (m, f) => emit("info", m, f),
    warn: (m, f) => emit("warn", m, f),
    error: (m, f) => emit("error", m, f),
    security: (e, f) => emit(e === "authz.denied" || e === "auth.login.failure" ? "warn" : "info", e, f, e),
    child: (fields) => createLogger({ sink, now, base: { ...base, ...fields } }),
  };
}

export function newRequestId(): string {
  return crypto.randomUUID();
}
