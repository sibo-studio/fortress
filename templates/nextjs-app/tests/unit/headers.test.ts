// Controles FTR-WEB-001 y FTR-WEB-002.
import { test } from "node:test";
import assert from "node:assert/strict";
import { auditCsp, buildCsp, generateNonce, REQUIRED_HEADERS, STATIC_SECURITY_HEADERS } from "../../src/lib/security/headers.ts";

test("la CSP de producción cumple POL-04", () => {
  const csp = buildCsp({ nonce: generateNonce() });
  assert.deepEqual(auditCsp(csp), []);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
});

test("cada solicitud recibe un nonce distinto y no predecible", () => {
  const set = new Set(Array.from({ length: 200 }, () => generateNonce()));
  assert.equal(set.size, 200);
  for (const n of set) assert.ok(n.length >= 22);
});

test("en desarrollo se permite unsafe-eval y la auditoría lo detecta", () => {
  const csp = buildCsp({ nonce: generateNonce(), isDev: true });
  assert.ok(auditCsp(csp).includes("script-src contiene 'unsafe-eval'"));
});

test("orígenes extra solo https y sin comodines", () => {
  assert.throws(() => buildCsp({ nonce: generateNonce(), connectSrc: ["http://api.example.com"] }));
  assert.throws(() => buildCsp({ nonce: generateNonce(), scriptSrc: ["https://*.example.com"] }));
  const ok = buildCsp({ nonce: generateNonce(), connectSrc: ["https://api.example.com"] });
  assert.match(ok, /connect-src 'self' https:\/\/api\.example\.com/);
});

test("un nonce manipulado se rechaza", () => {
  assert.throws(() => buildCsp({ nonce: "abc' 'unsafe-inline" }));
});

test("la auditoría detecta CSP débiles", () => {
  const weak = "default-src *; script-src 'self' 'unsafe-inline' https:";
  const problems = auditCsp(weak);
  assert.ok(problems.length >= 4, problems.join(", "));
});

test("cabeceras fijas obligatorias presentes", () => {
  const keys = STATIC_SECURITY_HEADERS.map((h) => h.key.toLowerCase());
  for (const k of ["strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy"]) {
    assert.ok(keys.includes(k), k);
  }
  assert.ok(REQUIRED_HEADERS.includes("content-security-policy"));
  const hsts = STATIC_SECURITY_HEADERS.find((h) => h.key === "Strict-Transport-Security")!;
  assert.match(hsts.value, /max-age=(\d+)/);
  assert.ok(Number(/max-age=(\d+)/.exec(hsts.value)![1]) >= 31536000);
});
