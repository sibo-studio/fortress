/**
 * Sanitización mínima (POL-03, FTR-VAL-002). sanitizeHtml escapa TODO el HTML: el resultado es
 * texto seguro. Si un proyecto necesita HTML enriquecido (por ejemplo desde un CMS), debe agregar
 * un sanitizador probado (como DOMPurify) tras revisión de dependencia y actualizar esta función.
 */

const MAP: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function escapeHtml(input: string): string {
  return input.replace(/[&<>"']/g, (c) => MAP[c] ?? "");
}

export function sanitizeHtml(input: string): string {
  return escapeHtml(input);
}
