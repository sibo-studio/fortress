// Controles FTR-LOG-001 y FTR-LOG-002.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createLogger, redact } from "../../src/lib/security/logger.ts";

function capture() {
  const lines: string[] = [];
  const log = createLogger({ sink: (l) => lines.push(l), now: () => new Date("2026-12-03T12:00:00Z") });
  return { lines, log };
}

test("emite JSON con nivel, hora y correlación", () => {
  const { lines, log } = capture();
  log.child({ requestId: "req-1" }).info("pedido recibido", { items: 2 });
  const e = JSON.parse(lines[0]!);
  assert.equal(e.level, "info");
  assert.equal(e.requestId, "req-1");
  assert.equal(e.ts, "2026-12-03T12:00:00.000Z");
});

test("redacta claves sensibles a cualquier profundidad", () => {
  const { lines, log } = capture();
  log.info("login", { user: { password: "x", apiKey: "y", nested: { sessionToken: "z" } }, cookie: "c" });
  const raw = lines[0]!;
  for (const secret of ['"x"', '"y"', '"z"', '"c"']) assert.ok(!raw.includes(secret), raw);
  assert.ok(raw.includes("[REDACTED]"));
});

test("enmascara correos, números largos y tokens Bearer en textos", () => {
  const out = redact("de juan.perez@example.com tel 8888-1234 auth Bearer abc.def.ghi") as string;
  assert.ok(!out.includes("juan.perez"));
  assert.ok(out.includes("j***@example.com"));
  assert.ok(!out.includes("8888-1234"));
  assert.ok(!out.includes("abc.def.ghi"));
});

test("los errores solo registran el nombre, no el mensaje ni la traza", () => {
  const out = redact({ err: new Error("conexión a postgres://user:pass@db") }) as { err: unknown };
  assert.deepEqual(out.err, { name: "Error" });
});

test("los eventos de seguridad llevan categoría y nivel adecuado", () => {
  const { lines, log } = capture();
  log.security("authz.denied", { action: "admin:settings" });
  const e = JSON.parse(lines[0]!);
  assert.equal(e.category, "security");
  assert.equal(e.event, "authz.denied");
  assert.equal(e.level, "warn");
});
