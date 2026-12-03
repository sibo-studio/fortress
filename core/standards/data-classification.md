# Clasificación de datos (POL-15)

| Nivel | Ejemplos | Controles mínimos |
| --- | --- | --- |
| PUBLIC | Textos del sitio, precios publicados, imágenes de marketing | Integridad: solo cambia por PR revisado |
| INTERNAL | Documentación interna, configuración no secreta, métricas agregadas | Acceso de miembros; no se comparte con proveedores sin revisión (POL-16) |
| CONFIDENTIAL | Datos personales: nombre, correo, teléfono, mensajes, datos de clientes | Cifrado en tránsito y reposo; mínimo necesario; retención definida; nunca en registros ni fuera de producción; Ley 8968 de Costa Rica |
| RESTRICTED | Secretos, credenciales, datos de pago, salud, documentos de identidad | Nunca en repositorio ni registros; gestor de secretos; acceso nominal auditado; pagos solo vía proveedor certificado; revisión externa antes de publicar |

## Cómo se declara

En `.fortress/profile.yaml`:

```yaml
data:
  - name: correo de contacto
    class: CONFIDENTIAL
    retention: 12 meses
```

`fortress check-project` falla si un dato no tiene una clase válida, si un dato CONFIDENTIAL
o RESTRICTED no tiene retención (advertencia) o si hay datos RESTRICTED sin
`external_review: required`.

## Qué cambia según el nivel más alto del proyecto

| Nivel más alto | Exigencias adicionales |
| --- | --- |
| PUBLIC o INTERNAL | Línea base de FORTRESS |
| CONFIDENTIAL | Redacción en registros probada; retención aplicada; aviso de privacidad |
| RESTRICTED | Lo anterior, capítulos ASVS correspondientes completos y auditoría externa antes de publicar |
