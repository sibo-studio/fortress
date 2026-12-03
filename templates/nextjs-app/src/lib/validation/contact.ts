import { z } from "zod";

/** Esquema del formulario de contacto (POL-03). Datos CONFIDENTIAL según POL-15. */
export const contactSchema = z
  .object({
    name: z.string().trim().min(2).max(100),
    email: z.string().trim().toLowerCase().email().max(254),
    phone: z
      .string()
      .trim()
      .regex(/^\+?[0-9 ()-]{7,20}$/)
      .optional()
      .or(z.literal("")),
    message: z.string().trim().min(10).max(2000),
    // Campo trampa: los humanos lo dejan vacío; los bots lo llenan.
    website: z.string().max(0).optional().or(z.literal("")),
    consent: z.literal("on"),
  })
  .strict();

export type ContactInput = z.infer<typeof contactSchema>;
