# POL-08 — Protección de bases de datos

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que la base de datos no sea alcanzable ni abusable más allá de lo necesario.

**Aplica cuando.** El proyecto tiene base de datos (feature database).

## Reglas

1. Solo consultas parametrizadas u ORM; prohibido SQL armado con texto.
2. Un usuario de base de datos por ambiente con mínimo privilegio; las migraciones usan otro rol.
3. Sin acceso público a la base de datos; TLS obligatorio; cifrado en reposo.
4. Si se usa Supabase o similar, Row Level Security activado en toda tabla expuesta.
5. Datos reales nunca fuera de producción.

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-DB-001 | Sin SQL armado con texto | `semgrep:fortress-sql-string-building` | 2 | V1 |
| FTR-DB-002 | Row Level Security en toda tabla expuesta (Supabase) | `fortress:check-rls` | 5 | V8, V14 |
| FTR-DB-003 | Usuarios de base de datos por ambiente con mínimo privilegio | `evidence:db-roles` | 10 | V14, V13 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
