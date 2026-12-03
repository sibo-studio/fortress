/**
 * Autorización con denegación por defecto (POL-02, FTR-AUTHZ-001/002).
 * La tabla de permisos del proyecto vive en src/server/policy.ts.
 */

export type Role = "anonymous" | "client" | "editor" | "admin";
export type Session = { userId: string; role: Exclude<Role, "anonymous">; mfa: boolean } | null;
export type Rule = { roles: readonly Role[]; requireMfa?: boolean };
export type Policy = Readonly<Record<string, Rule>>;

export class AuthorizationError extends Error {
  readonly status: 401 | 403;
  constructor(status: 401 | 403, message = status === 401 ? "No autenticado" : "No autorizado") {
    super(message);
    this.name = "AuthorizationError";
    this.status = status;
  }
}

export function roleOf(session: Session): Role {
  return session ? session.role : "anonymous";
}

/** true solo si la acción existe en la tabla y el rol figura en ella. Acción desconocida: false. */
export function can(policy: Policy, session: Session, action: string): boolean {
  if (!Object.prototype.hasOwnProperty.call(policy, action)) return false;
  const rule = policy[action];
  if (!rule || !rule.roles.includes(roleOf(session))) return false;
  if (rule.requireMfa && !(session && session.mfa)) return false;
  return true;
}

/**
 * Crea la función authorize() del proyecto.
 * `ownership` permite verificar la pertenencia del recurso (por ejemplo, que el pedido sea del usuario).
 */
export function createAuthorize(policy: Policy, getSession: () => Promise<Session>) {
  return async function authorize(
    action: string,
    ownership?: (session: Session) => boolean | Promise<boolean>,
  ): Promise<Session> {
    let session: Session;
    try {
      session = await getSession();
    } catch {
      // Falla cerrada: si no se puede leer la sesión, se trata como anónima.
      session = null;
    }
    if (!can(policy, session, action)) {
      throw new AuthorizationError(session ? 403 : 401);
    }
    if (ownership && !(await ownership(session))) {
      throw new AuthorizationError(403);
    }
    return session;
  };
}

const publicReasons = new Set<string>();

/** Declara que un endpoint es público a propósito. El motivo queda auditable. */
export function assertPublic(reason: string): void {
  if (typeof reason !== "string" || reason.trim().length < 10) {
    throw new Error("assertPublic necesita un motivo de al menos 10 caracteres");
  }
  publicReasons.add(reason.trim());
}

export function declaredPublicReasons(): string[] {
  return [...publicReasons];
}
