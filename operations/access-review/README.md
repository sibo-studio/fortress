# Revisión trimestral de accesos (POL-13)

1. Ejecuta `python3 operations/access-review/access_review.py <organizacion> --out docs/evidence/access-review-AAAA-QN.md`
   con un token de solo lectura de miembros.
2. Completa la lista de revisión manual del informe (llaves FIDO2, tokens, apps, otros proveedores).
3. Guarda el informe firmado como evidencia (controles FTR-IAM-002 y FTR-IAM-003).

El script sale con error si hay menos de dos propietarios o miembros sin 2FA. No cambia nada.
Para automatizarlo, un workflow trimestral puede ejecutarlo con un secreto `ORG_AUDIT_TOKEN`
de solo lectura y abrir un issue con el resultado.
