## Qué cambia

<!-- Una o dos frases. -->

## Seguridad (FORTRESS)

- Controles FTR-… y capítulos ASVS que toca:
- [ ] Toda Server Action / Route Handler nueva usa `authorize()` o `assertPublic("motivo")`
- [ ] Toda entrada nueva se valida con un esquema Zod
- [ ] Pruebas agregadas, incluidas las de autorización si aplica
- [ ] Sin secretos, sin `console.log` de datos sensibles
- [ ] ¿Agrega login, pagos, datos CONFIDENTIAL/RESTRICTED, un proveedor o una API pública?
      Si es así: etiqueta `riesgo-nuevo` y `docs/threat-model.md` actualizado
- [ ] ¿Agrega una dependencia? Explica por qué no basta lo existente

## Revisión

- [ ] Revisado por el agente security-reviewer (adjunta el resumen)
