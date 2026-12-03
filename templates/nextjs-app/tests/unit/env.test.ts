// Control FTR-VAL-004.
import { test } from "node:test";
import assert from "node:assert/strict";
import { BASE_ENV, EnvError, parseEnv } from "../../src/lib/security/env.ts";

test("acepta una configuración válida", () => {
  const env = parseEnv(BASE_ENV, { APP_URL: "https://sibo.cr" });
  assert.equal(env.APP_URL, "https://sibo.cr");
});

test("falla si falta una variable obligatoria o tiene formato inválido", () => {
  assert.throws(() => parseEnv(BASE_ENV, {}), EnvError);
  assert.throws(() => parseEnv(BASE_ENV, { APP_URL: "http://sibo.cr" }), EnvError);
});

test("el mensaje de error nunca incluye el valor (podría ser un secreto)", () => {
  try {
    parseEnv({ API_TOKEN: { required: true, pattern: /^tok_/, secret: true } }, { API_TOKEN: "super-secreto" });
    assert.fail("debió lanzar");
  } catch (e) {
    assert.ok(!String((e as Error).message).includes("super-secreto"));
  }
});

test("un secreto no puede llamarse NEXT_PUBLIC_*", () => {
  assert.throws(() => parseEnv({ NEXT_PUBLIC_API_KEY: { required: true, secret: true } }, { NEXT_PUBLIC_API_KEY: "x" }));
});
