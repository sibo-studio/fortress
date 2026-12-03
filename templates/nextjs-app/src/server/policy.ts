import type { Policy } from "../lib/security/authorize.ts";

/**
 * Tabla de permisos del proyecto (POL-02). Toda acción que no esté aquí queda denegada.
 * Cada cambio en este archivo requiere revisión (CODEOWNERS) y actualiza la matriz de pruebas
 * en tests/security/access-matrix.test.ts automáticamente.
 */
export const POLICY = {
  "contact:send": { roles: ["anonymous", "client", "editor", "admin"] },
  "health:read": { roles: ["anonymous", "client", "editor", "admin"] },
  "content:edit": { roles: ["editor", "admin"] },
  "admin:settings": { roles: ["admin"], requireMfa: true },
} as const satisfies Policy;

export type Action = keyof typeof POLICY;

/** Acciones que un visitante anónimo puede ejecutar. La prueba de la matriz las fija explícitamente. */
export const PUBLIC_ACTIONS: readonly Action[] = ["contact:send", "health:read"];
