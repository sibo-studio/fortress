// Control FTR-WEB-004.
import { test } from "node:test";
import assert from "node:assert/strict";
import { clientKey, createRateLimiter, type RateLimitStore } from "../../src/lib/security/rate-limit.ts";

test("bloquea la solicitud número limit+1 dentro de la ventana", async () => {
  let t = 0;
  const check = createRateLimiter({ limit: 10, windowMs: 60_000, now: () => t });
  for (let i = 0; i < 10; i++) assert.equal((await check("contact:1.2.3.4")).allowed, true);
  const blocked = await check("contact:1.2.3.4");
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterMs > 0);
  t = 60_001;
  assert.equal((await check("contact:1.2.3.4")).allowed, true);
});

test("las claves son independientes", async () => {
  const check = createRateLimiter({ limit: 1, windowMs: 1000, now: () => 0 });
  assert.equal((await check("a")).allowed, true);
  assert.equal((await check("b")).allowed, true);
  assert.equal((await check("a")).allowed, false);
});

test("si la tienda falla, se rechaza (falla cerrada)", async () => {
  const broken: RateLimitStore = { hit: async () => { throw new Error("redis caído"); } };
  const check = createRateLimiter({ limit: 100, windowMs: 1000, store: broken });
  assert.equal((await check("x")).allowed, false);
});

test("la clave usa la primera IP de x-forwarded-for", () => {
  const h = new Headers({ "x-forwarded-for": "203.0.113.7, 10.0.0.1" });
  assert.equal(clientKey(h, "contact"), "contact:203.0.113.7");
});
