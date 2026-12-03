import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: "Proyecto FORTRESS",
  description: "Proyecto creado con la plantilla segura de FORTRESS",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // La CSP con nonce exige renderizado dinámico: cada solicitud recibe un nonce nuevo.
  await connection();
  return (
    <html lang="es">
      <body>{children}</body>
    </html>
  );
}
