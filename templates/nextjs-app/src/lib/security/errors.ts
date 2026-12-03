/**
 * Errores seguros: el usuario nunca ve trazas ni detalles internos y, ante la duda, se niega
 * (POL-03, POL-07, FTR-API-002, FTR-ERR-001).
 */
import { AuthorizationError } from "./authorize.ts";

export class ValidationError extends Error {
  readonly status = 400;
  constructor(message = "Datos inválidos") {
    super(message);
    this.name = "ValidationError";
  }
}

export class RateLimitError extends Error {
  readonly status = 429;
  readonly retryAfterMs: number;
  constructor(retryAfterMs: number) {
    super("Demasiadas solicitudes");
    this.name = "RateLimitError";
    this.retryAfterMs = retryAfterMs;
  }
}

const PUBLIC_MESSAGES: Record<number, string> = {
  400: "Los datos enviados no son válidos.",
  401: "Necesitas iniciar sesión.",
  403: "No tienes permiso para esta acción.",
  404: "No encontrado.",
  429: "Demasiadas solicitudes. Intenta de nuevo más tarde.",
  500: "Ocurrió un error. Intenta de nuevo más tarde.",
};

export type SafeError = { status: number; body: { error: string; requestId: string }; headers: Record<string, string> };

export function toSafeError(err: unknown, requestId: string): SafeError {
  let status = 500;
  const headers: Record<string, string> = {};
  if (err instanceof AuthorizationError) status = err.status;
  else if (err instanceof ValidationError) status = 400;
  else if (err instanceof RateLimitError) {
    status = 429;
    headers["Retry-After"] = String(Math.ceil(err.retryAfterMs / 1000));
  }
  return { status, body: { error: PUBLIC_MESSAGES[status] ?? PUBLIC_MESSAGES[500]!, requestId }, headers };
}

/** Ejecuta una verificación; si lanza cualquier error, el resultado es "denegado". */
export async function failClosed(check: () => boolean | Promise<boolean>): Promise<boolean> {
  try {
    return (await check()) === true;
  } catch {
    return false;
  }
}
