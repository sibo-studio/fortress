/**
 * Llamadas salientes del servidor solo a hosts permitidos (POL-04, FTR-WEB-005, SSRF).
 */

const IP_LITERAL = /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\])$/i;

export class OutboundBlockedError extends Error {
  constructor(reason: string) {
    super(`Llamada saliente bloqueada: ${reason}`);
    this.name = "OutboundBlockedError";
  }
}

export function checkOutboundUrl(raw: string, allowedHosts: readonly string[]): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new OutboundBlockedError("URL inválida");
  }
  if (url.protocol !== "https:") throw new OutboundBlockedError("solo https");
  if (url.username || url.password) throw new OutboundBlockedError("credenciales en la URL");
  const host = url.hostname.toLowerCase();
  if (IP_LITERAL.test(host) || host === "localhost") throw new OutboundBlockedError("IP o host local");
  if (!allowedHosts.includes(host)) throw new OutboundBlockedError(`host no permitido (${host})`);
  if (url.port && url.port !== "443") throw new OutboundBlockedError("puerto no permitido");
  return url;
}

export function createSafeFetch(allowedHosts: readonly string[], fetchImpl: typeof fetch = fetch) {
  return async function safeFetch(raw: string, init: RequestInit = {}): Promise<Response> {
    const url = checkOutboundUrl(raw, allowedHosts);
    // redirect: "error" evita que un host permitido redirija a uno interno.
    return fetchImpl(url, { ...init, redirect: "error", signal: init.signal ?? AbortSignal.timeout(10_000) });
  };
}
