import { BASE_ENV, parseEnv } from "../lib/security/env.ts";

/** Variables del proyecto. Agrega aquí las nuevas, marcando secret: true las que lo sean. */
const SPEC = {
  ...BASE_ENV,
  CONTACT_INBOX: { required: false, pattern: /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i },
} as const;

export const env = parseEnv(SPEC, process.env);
