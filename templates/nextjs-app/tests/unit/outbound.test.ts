// Control FTR-WEB-005 (SSRF).
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkOutboundUrl, createSafeFetch, OutboundBlockedError } from "../../src/lib/security/outbound.ts";

const ALLOWED = ["api.resend.com"];

test("permite solo https a hosts de la lista", () => {
  assert.equal(checkOutboundUrl("https://api.resend.com/emails", ALLOWED).hostname, "api.resend.com");
});

for (const bad of [
  "http://api.resend.com/emails",
  "https://evil.example/x",
  "https://169.254.169.254/latest/meta-data",
  "https://127.0.0.1/",
  "https://localhost/",
  "https://user:pass@api.resend.com/",
  "https://api.resend.com:8443/",
  "https://api.resend.com.evil.example/",
  "file:///etc/passwd",
  "no-es-url",
]) {
  test(`bloquea ${bad}`, () => {
    assert.throws(() => checkOutboundUrl(bad, ALLOWED), OutboundBlockedError);
  });
}

test("safeFetch no sigue redirecciones y no llama si el host no está permitido", async () => {
  const calls: RequestInit[] = [];
  const fake = (async (_u: URL, init: RequestInit) => { calls.push(init); return new Response("ok"); }) as unknown as typeof fetch;
  const safeFetch = createSafeFetch(ALLOWED, fake);
  await safeFetch("https://api.resend.com/emails", { method: "POST" });
  assert.equal(calls[0]!.redirect, "error");
  await assert.rejects(() => safeFetch("https://evil.example/"), OutboundBlockedError);
  assert.equal(calls.length, 1);
});
