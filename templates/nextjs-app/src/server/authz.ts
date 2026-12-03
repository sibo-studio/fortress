import { createAuthorize, type Session } from "../lib/security/authorize.ts";
import { POLICY } from "./policy.ts";

/**
 * Fuente de la sesión. La plantilla no trae login (perfil "sitio comercial"): todo visitante es
 * anónimo. Al agregar autenticación (POL-01) se reemplaza por el proveedor aprobado.
 */
async function getSession(): Promise<Session> {
  return null;
}

export const authorize = createAuthorize(POLICY, getSession);
export { assertPublic } from "../lib/security/authorize.ts";
