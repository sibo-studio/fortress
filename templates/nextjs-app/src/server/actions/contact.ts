"use server";

import { headers } from "next/headers";
import { assertPublic } from "../authz.ts";
import { contactSchema } from "../../lib/validation/contact.ts";
import { createLogger, newRequestId } from "../../lib/security/logger.ts";
import { clientKey, createRateLimiter } from "../../lib/security/rate-limit.ts";

const logger = createLogger({ base: { component: "contact" } });
const limiter = createRateLimiter({ limit: 10, windowMs: 60_000 });

export type ContactState = { ok: boolean; message: string };

/**
 * Formulario de contacto público (FTR-AUTHZ-002, FTR-VAL-003, FTR-WEB-004).
 * La entrega del mensaje (correo) se conecta después de aprobar el proveedor en vendors.yaml (POL-16).
 */
export async function sendContactMessage(_prev: ContactState, form: FormData): Promise<ContactState> {
  assertPublic("Formulario de contacto público, con límite de solicitudes y campo trampa");
  const requestId = newRequestId();
  const log = logger.child({ requestId });
  const h = await headers();

  const rate = await limiter(clientKey(h, "contact"));
  if (!rate.allowed) {
    log.security("ratelimit.blocked", { scope: "contact" });
    return { ok: false, message: "Demasiados intentos. Intenta de nuevo en un minuto." };
  }

  const parsed = contactSchema.safeParse(Object.fromEntries(form));
  if (!parsed.success) {
    log.security("input.rejected", { scope: "contact", issues: parsed.error.issues.length });
    return { ok: false, message: "Revisa los datos del formulario." };
  }
  if (parsed.data.website) {
    // Bot: se responde igual que a un humano para no darle señales.
    log.security("input.rejected", { scope: "contact", reason: "honeypot" });
    return { ok: true, message: "¡Gracias! Te responderemos pronto." };
  }

  // TODO(FORTRESS POL-16): entregar el mensaje con el proveedor de correo aprobado.
  log.info("contact.received", { length: parsed.data.message.length });
  return { ok: true, message: "¡Gracias! Te responderemos pronto." };
}
