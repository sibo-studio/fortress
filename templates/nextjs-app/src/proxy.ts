import { NextResponse, type NextRequest } from "next/server";
import { buildCsp, generateNonce } from "./lib/security/headers.ts";

/**
 * CSP con nonce por solicitud (POL-04, FTR-WEB-001). El proxy NO es la barrera de autorización:
 * esa vive en src/server (POL-02). Ver la lección de CVE-2025-29927.
 */
export function proxy(request: NextRequest) {
  const nonce = generateNonce();
  const csp = buildCsp({ nonce, isDev: process.env.NODE_ENV === "development" });
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
