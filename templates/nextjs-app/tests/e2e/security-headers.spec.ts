// Controles FTR-WEB-001, FTR-WEB-002, FTR-WEB-003 contra la app corriendo (preview o local).
import { expect, test } from "@playwright/test";

const REQUIRED = [
  "content-security-policy",
  "strict-transport-security",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
];

test("la página principal envía las cabeceras de seguridad", async ({ request }) => {
  const res = await request.get("/");
  expect(res.ok()).toBeTruthy();
  const h = res.headers();
  for (const name of REQUIRED) expect(h[name], name).toBeTruthy();
  expect(h["x-powered-by"]).toBeUndefined();
  expect(h["content-security-policy"]).not.toContain("unsafe-inline");
  expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
});

test("cada respuesta trae un nonce distinto", async ({ request }) => {
  const a = (await request.get("/")).headers()["content-security-policy"];
  const b = (await request.get("/")).headers()["content-security-policy"];
  expect(a).not.toEqual(b);
});

test("el chequeo de salud no expone datos", async ({ request }) => {
  const res = await request.get("/api/health");
  expect(await res.json()).toEqual({ status: "ok" });
});
