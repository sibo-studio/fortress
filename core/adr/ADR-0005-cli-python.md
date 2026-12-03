# ADR-0005 — Comprobaciones propias en Python con solo PyYAML

- Estado: aceptada · Fecha: 2026-12-03
- Contexto: varias puertas (excepciones, proveedores, perfil, workflows, evidencias) no las cubre ninguna herramienta existente.
- Decisión: un CLI propio (`tools/fortress`) en Python, sin más dependencia que PyYAML (preinstalado en los runners de GitHub), con pruebas pytest.
- Consecuencias: las reglas de negocio de seguridad son código revisable y probado, no instrucciones a la IA.
