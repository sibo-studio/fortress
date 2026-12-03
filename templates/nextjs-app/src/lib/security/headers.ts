/**
 * Cabeceras de seguridad y CSP con nonce (POL-04, controles FTR-WEB-001 y FTR-WEB-002).
 * Ruta protegida: solo una persona la modifica, por PR.
 */

export type CspOptions = {
  nonce: string;
  isDev?: boolean;
  /** Orígenes extra permitidos por directiva. Cada uno debe estar justificado en el modelo de amenazas. */
  connectSrc?: readonly string[];
  imgSrc?: readonly string[];
  scriptSrc?: readonly string[];
  frameSrc?: readonly string[];
  reportUri?: string;
};

const ORIGIN = /^https:\/\/[a-z0-9.-]+(:\d+)?$/i;

function origins(list: readonly string[] | undefined, directive: string): string {
  for (const o of list ?? []) {
    if (!ORIGIN.test(o)) {
      throw new Error(`Origen inválido en ${directive}: ${o}. Solo https://host`);
    }
  }
  return (list ?? []).join(" ");
}

export function generateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function buildCsp(o: CspOptions): string {
  if (!/^[A-Za-z0-9+/=]{16,}$/.test(o.nonce)) {
    throw new Error("Nonce inválido");
  }
  const n = `'nonce-${o.nonce}'`;
  const directives: Array<[string, string]> = [
    ["default-src", "'self'"],
    ["script-src", `'self' ${n} 'strict-dynamic' ${origins(o.scriptSrc, "script-src")}${o.isDev ? " 'unsafe-eval'" : ""}`],
    ["style-src", o.isDev ? "'self' 'unsafe-inline'" : `'self' ${n}`],
    ["img-src", `'self' blob: data: ${origins(o.imgSrc, "img-src")}`],
    ["font-src", "'self'"],
    ["connect-src", `'self' ${origins(o.connectSrc, "connect-src")}`],
    ["frame-src", o.frameSrc?.length ? origins(o.frameSrc, "frame-src") : "'none'"],
    ["object-src", "'none'"],
    ["base-uri", "'self'"],
    ["form-action", "'self'"],
    ["frame-ancestors", "'none'"],
    ["upgrade-insecure-requests", ""],
  ];
  if (o.reportUri) directives.push(["report-uri", o.reportUri]);
  return directives
    .map(([k, v]) => `${k} ${v}`.replace(/\s+/g, " ").trim())
    .join("; ");
}

/** Revisa una CSP de producción. Devuelve la lista de problemas (vacía si cumple POL-04). */
export function auditCsp(csp: string): string[] {
  const problems: string[] = [];
  const map = new Map<string, string>();
  for (const part of csp.split(";")) {
    const [name, ...rest] = part.trim().split(/\s+/);
    if (name) map.set(name.toLowerCase(), rest.join(" "));
  }
  const script = map.get("script-src") ?? map.get("default-src") ?? "";
  if (script.includes("'unsafe-inline'")) problems.push("script-src contiene 'unsafe-inline'");
  if (script.includes("'unsafe-eval'")) problems.push("script-src contiene 'unsafe-eval'");
  if (!/'nonce-[^']+'/.test(script)) problems.push("script-src sin nonce");
  if (/(^|\s)\*(\s|$)|https:(\s|$)/.test(script)) problems.push("script-src con comodín");
  if (map.get("frame-ancestors") !== "'none'") problems.push("frame-ancestors debe ser 'none'");
  if (map.get("object-src") !== "'none'") problems.push("object-src debe ser 'none'");
  if (!map.has("base-uri")) problems.push("falta base-uri");
  if (!map.has("form-action")) problems.push("falta form-action");
  return problems;
}

/** Cabeceras fijas para next.config.ts (la CSP va en proxy.ts porque lleva nonce). */
export const STATIC_SECURITY_HEADERS: ReadonlyArray<{ key: string; value: string }> = [
  { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()",
  },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-site" },
];

export const REQUIRED_HEADERS = [
  "content-security-policy",
  ...STATIC_SECURITY_HEADERS.map((h) => h.key.toLowerCase()),
] as const;
