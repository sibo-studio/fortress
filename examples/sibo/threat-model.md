# Modelo de amenazas — SIBÖ v1

PENDIENTE-APROBACION

Versión 1 (borrador) · Elaborado por: security-architect · Aprobado por: —

## 1. Alcance y activos

| Activo | Clasificación (POL-15) | Dónde vive |
| --- | --- | --- |
| Contenido del sitio | PUBLIC | Repositorio y Vercel |
| Datos del formulario (nombre, correo, teléfono, mensaje) | CONFIDENTIAL | En tránsito: Vercel → proveedor de correo; en reposo: buzón de SIBÖ |
| Claves del proveedor de correo y de Vercel | RESTRICTED | Ambiente `production` de GitHub y Vercel |
| Dominio y DNS | INTERNAL | Registrador y Cloudflare (si se adopta) |
| Cuentas de GitHub y Vercel | RESTRICTED | Proveedores |

## 2. Flujo de datos y límites de confianza

Visitante (navegador) → [límite 1: internet] → Vercel (Next.js, proxy con CSP, Server Action de
contacto) → [límite 2: proveedor] → proveedor de correo → buzón de SIBÖ.
CI (GitHub Actions) → [límite 3: publicación] → Vercel producción, solo desde etiqueta `v*`.

## 3. Amenazas (STRIDE)

| ID | Cat. | Amenaza | Componente | Control o riesgo aceptado | Estado |
| --- | --- | --- | --- | --- | --- |
| T-01 | D | Abuso del formulario (spam, inundación de correo) | Server Action de contacto | FTR-WEB-004 límite de 10/min por IP, campo trampa; evaluar desafío anti-bots | Mitigado parcialmente |
| T-02 | T | Inyección de cabeceras o contenido en el correo enviado | Entrega del mensaje | FTR-VAL-003 esquema estricto; el correo se arma como texto plano | Pendiente de implementar entrega |
| T-03 | I | Fuga de la clave del proveedor de correo | Servidor y CI | FTR-SEC-001/002, secreto solo en servidor, nunca `NEXT_PUBLIC_` (FTR-VAL-004) | Mitigado |
| T-04 | I | Datos del formulario en registros | Logger | FTR-LOG-002 redacción de correo y números | Mitigado |
| T-05 | T | XSS que altere el sitio o robe datos del formulario | Páginas | FTR-WEB-001 CSP con nonce, FTR-VAL-002 | Mitigado |
| T-06 | S | Suplantación de la marca por correo (phishing) | DNS | SPF, DKIM y DMARC en el dominio | Pendiente (Etapa 0) |
| T-07 | T | Publicación maliciosa por cuenta tomada | GitHub / Vercel | POL-13, etiquetas protegidas, evidencias fuera de GitHub | Mitigado parcialmente (falta segundo propietario) |
| T-08 | T | Dependencia comprometida | Build | POL-06: minimumReleaseAge, allowBuilds, OSV, SHA fijados | Mitigado |
| T-09 | E | Server Action futura sin autorización | Código | FTR-AUTHZ-002 (Semgrep), matriz de acceso | Mitigado |
| T-10 | R | No poder demostrar qué versión se publicó | Publicación | FTR-REL-001 evidencias con sha256 | Mitigado |

## 4. Riesgos aceptados

| ID | Riesgo | Por qué se acepta | Responsable | Revisión |
| --- | --- | --- | --- | --- |
| R-01 | El límite de solicitudes en memoria no es global entre instancias de Vercel | Tráfico bajo en v1; el campo trampa y el proveedor de correo agregan límites | Justin | Al superar 1000 visitas diarias |

## 5. Pendientes y supuestos

- Elegir y revisar el proveedor de correo (POL-16) antes de conectar la entrega.
- Aviso de privacidad del formulario, con revisión legal (Ley 8968).
- Confirmar si se usará Cloudflare delante de Vercel (cambia T-01 y T-06).
