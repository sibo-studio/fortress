// Controles FTR-API-002 y FTR-ERR-001.
import { test } from "node:test";
import assert from "node:assert/strict";
import { failClosed, RateLimitError, toSafeError, ValidationError } from "../../src/lib/security/errors.ts";
import { AuthorizationError } from "../../src/lib/security/authorize.ts";

test("un error desconocido se convierte en 500 genérico sin detalles", () => {
  const e = toSafeError(new Error("SELECT * FROM users falló en db-prod-1"), "req-9");
  assert.equal(e.status, 500);
  assert.ok(!JSON.stringify(e.body).includes("db-prod"));
  assert.equal(e.body.requestId, "req-9");
});

test("errores conocidos conservan su estado HTTP con mensaje público", () => {
  assert.equal(toSafeError(new ValidationError("campo x"), "r").status, 400);
  assert.equal(toSafeError(new AuthorizationError(401), "r").status, 401);
  assert.equal(toSafeError(new AuthorizationError(403), "r").status, 403);
  const rl = toSafeError(new RateLimitError(30_000), "r");
  assert.equal(rl.status, 429);
  assert.equal(rl.headers["Retry-After"], "30");
});

test("lanzar algo que no es Error tampoco filtra información", () => {
  const e = toSafeError({ secret: "x" }, "r");
  assert.equal(e.status, 500);
  assert.ok(!JSON.stringify(e).includes("secret"));
});

test("failClosed niega si la verificación lanza o no devuelve true", async () => {
  assert.equal(await failClosed(() => { throw new Error("x"); }), false);
  assert.equal(await failClosed(async () => "true" as unknown as boolean), false);
  assert.equal(await failClosed(() => true), true);
});
