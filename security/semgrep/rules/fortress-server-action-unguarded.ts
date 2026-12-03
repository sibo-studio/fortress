"use server";

declare function authorize(action: string, resource?: unknown): Promise<{ userId: string }>;
declare function assertPublic(reason: string): void;
declare const db: { delete(id: string): Promise<void> };

// ruleid: fortress-server-action-unguarded
export async function deleteProject(id: string) {
  await db.delete(id);
}

// ok: fortress-server-action-unguarded
export async function deleteProjectSafely(id: string) {
  const session = await authorize("project:delete", { id });
  await db.delete(id);
  return session.userId;
}

// ok: fortress-server-action-unguarded
export async function sendContactMessage(form: FormData) {
  assertPublic("Formulario de contacto público con límite de solicitudes");
  return form.get("email");
}
