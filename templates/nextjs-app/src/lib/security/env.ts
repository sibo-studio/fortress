/**
 * Validación de variables de entorno al arrancar (POL-03, FTR-VAL-004).
 * Una variable marcada secret nunca puede empezar con NEXT_PUBLIC_ (se enviaría al navegador).
 */

export type EnvSpec = Readonly<Record<string, { required: boolean; pattern?: RegExp; secret?: boolean }>>;

export class EnvError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`Configuración inválida: ${problems.join("; ")}`);
    this.name = "EnvError";
    this.problems = problems;
  }
}

export function parseEnv<S extends EnvSpec>(spec: S, source: Record<string, string | undefined>) {
  const problems: string[] = [];
  const out: Record<string, string | undefined> = {};
  for (const [name, rule] of Object.entries(spec)) {
    if (rule.secret && name.startsWith("NEXT_PUBLIC_")) {
      problems.push(`${name}: un secreto no puede ser NEXT_PUBLIC_`);
      continue;
    }
    const value = source[name];
    if (value === undefined || value === "") {
      if (rule.required) problems.push(`${name}: falta`);
      continue;
    }
    if (rule.pattern && !rule.pattern.test(value)) {
      // Nunca se incluye el valor en el mensaje: podría ser un secreto.
      problems.push(`${name}: formato inválido`);
      continue;
    }
    out[name] = value;
  }
  if (problems.length) throw new EnvError(problems);
  return out as { [K in keyof S]: S[K]["required"] extends true ? string : string | undefined };
}

/** Especificación base de la plantilla. Cada proyecto la amplía en src/server/env.ts. */
export const BASE_ENV = {
  APP_URL: { required: true, pattern: /^https:\/\/[a-z0-9.-]+(:\d+)?$/i },
  RATE_LIMIT_PER_MINUTE: { required: false, pattern: /^\d{1,4}$/ },
} as const satisfies EnvSpec;
