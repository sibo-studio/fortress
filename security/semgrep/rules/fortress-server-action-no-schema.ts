"use server";

declare const contactSchema: {
  parse(v: unknown): { email: string };
  safeParse(v: unknown): { success: boolean };
};
declare function assertPublic(reason: string): void;

// ruleid: fortress-server-action-no-schema
export async function subscribe(form: FormData) {
  assertPublic("Boletín");
  return String(form.get("email"));
}

// ok: fortress-server-action-no-schema
export async function subscribeValidated(form: FormData) {
  assertPublic("Boletín");
  const data = contactSchema.safeParse(Object.fromEntries(form));
  return data.success;
}

// ok: fortress-server-action-no-schema
export async function ping() {
  assertPublic("Sin entrada");
  return "pong";
}
