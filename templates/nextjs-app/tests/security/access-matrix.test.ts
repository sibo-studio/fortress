// Control FTR-AUTHZ-001: matriz de acceso generada desde la tabla de permisos.
import { test } from "node:test";
import assert from "node:assert/strict";
import { AuthorizationError, can, createAuthorize, type Role, type Session } from "../../src/lib/security/authorize.ts";
import { POLICY, PUBLIC_ACTIONS } from "../../src/server/policy.ts";

const ROLES: Role[] = ["anonymous", "client", "editor", "admin"];
const session = (role: Role, mfa = true): Session => (role === "anonymous" ? null : { userId: `u-${role}`, role, mfa });

for (const [action, rule] of Object.entries(POLICY)) {
  for (const role of ROLES) {
    const expected = (rule.roles as readonly Role[]).includes(role);
    test(`${role} ${expected ? "puede" : "NO puede"} ${action}`, () => {
      assert.equal(can(POLICY, session(role), action), expected);
    });
  }
}

test("una acción que no está en la tabla se niega a todos (denegar por defecto)", () => {
  for (const role of ROLES) assert.equal(can(POLICY, session(role), "users:delete-all"), false);
  assert.equal(can(POLICY, session("admin"), "__proto__"), false);
  assert.equal(can(POLICY, session("admin"), "constructor"), false);
});

test("las acciones con MFA obligatorio se niegan sin MFA", () => {
  for (const [action, rule] of Object.entries(POLICY)) {
    if ("requireMfa" in rule && rule.requireMfa) {
      assert.equal(can(POLICY, session("admin", false), action), false, action);
      assert.equal(can(POLICY, session("admin", true), action), true, action);
    }
  }
});

test("el anónimo solo accede a las acciones públicas declaradas", () => {
  const anon = Object.keys(POLICY).filter((a) => can(POLICY, null, a)).sort();
  assert.deepEqual(anon, [...PUBLIC_ACTIONS].sort());
});

test("authorize responde 401 al anónimo y 403 al autenticado sin permiso", async () => {
  const anon = createAuthorize(POLICY, async () => null);
  await assert.rejects(() => anon("content:edit"), (e: unknown) => e instanceof AuthorizationError && e.status === 401);
  const client = createAuthorize(POLICY, async () => session("client"));
  await assert.rejects(() => client("content:edit"), (e: unknown) => e instanceof AuthorizationError && e.status === 403);
});

test("authorize verifica la pertenencia del recurso", async () => {
  const editor = createAuthorize(POLICY, async () => session("editor"));
  await assert.rejects(() => editor("content:edit", (s) => s?.userId === "otro"), AuthorizationError);
  const ok = await editor("content:edit", (s) => s?.userId === "u-editor");
  assert.equal(ok?.role, "editor");
});

test("si leer la sesión falla, se trata como anónimo (falla cerrada)", async () => {
  const broken = createAuthorize(POLICY, async () => { throw new Error("cookie corrupta"); });
  await assert.rejects(() => broken("content:edit"), (e: unknown) => e instanceof AuthorizationError && e.status === 401);
  assert.ok(await broken("contact:send") === null);
});
