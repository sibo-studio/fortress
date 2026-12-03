# POL-02 — Autorización

> Archivo generado desde `core/policies/policies.yaml`. No lo edites a mano.

**Propósito.** Que cada acción se permita solo a quien corresponde, verificado en el servidor.

**Aplica cuando.** Siempre.

## Reglas

1. Denegar por defecto; todo permiso se declara en la tabla de políticas del proyecto.
2. Verificar permisos en la capa de acceso a datos (src/server/), no solo en el middleware o proxy.
3. Toda Server Action y todo Route Handler llama a authorize() o declara explícitamente assertPublic() con motivo.
4. Verificar la pertenencia del recurso (que el registro pertenece al usuario o a su organización).

## Controles que la hacen cumplir

| Control | Qué verifica | Cómo | Puerta | ASVS 5.0 |
| --- | --- | --- | --- | --- |
| FTR-AUTHZ-001 | Matriz ruta por rol probada en CI con denegación por defecto | `test:security/access-matrix` | 5 | V8 |
| FTR-AUTHZ-002 | Toda Server Action llama a authorize() o assertPublic() | `semgrep:fortress-server-action-unguarded` | 2 | V8 |
| FTR-AUTHZ-002B | Todo Route Handler llama a authorize() o assertPublic() | `semgrep:fortress-route-handler-unguarded` | 2 | V8, V4 |

## Excepciones

Solo mediante `.fortress/exceptions.yaml`: con responsable, motivo, riesgo aceptado, vencimiento de 90 días como máximo y dos renovaciones como máximo, cada una aprobada de nuevo.
