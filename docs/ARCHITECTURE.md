# Arquitectura de Transferencia Segura (`v0.2.0`)

## Pipeline Zero-Trust con Envolvente Anti-Replay

```mermaid
flowchart LR
    A["Nota cruda / Dictado (en memoria)"] --> B["sanitizer.py --stdin --wrap (Local)"]
    B -->|"NFKC + PHI/PII redactada + Gate fail-closed"| C["Revisión humana visual"]
    C -->|"<nota_desidentificada>"| D["LLM + SKILL.md"]
    D -->|"Resumen Flash + ATMIST / SBAR / SCI"| E["validator.py (Local)"]
    E -->|"Schema estricto + vitals_history + PCR"| F["envelope-seal (SHA-256 / HMAC)"]
    F --> G["Canal institucional cifrado (TLS 1.3 / E2EE)"]
    G --> H["envelope-verify + Read-back receptor"]
```

## Mejoras clave en `v0.2.0` (derivadas de auditoría)

1. **Sanitizador `rules_version=2.0.0`:**
   - Normalización Unicode `NFKC` previa (evita evasiones por dígitos de ancho completo).
   - Soporte de `Apellido, Nombre`, edades `>89 → 90+`, fechas en español, teléfonos de 7 dígitos, GPS y `@handles`.
   - Protección contra falsos positivos clínicos (`Paciente: consciente y orientado`, `Responsable: Médico de turno`, `DNI original`).
   - Auditoría `v2` con `sanitized_sha256` (nunca guarda texto crudo ni hash sin sal de PHI cruda).
2. **Validador estricto (`validator.py`):**
   - Paridad completa con `schemas/handover.schema.json` sin dependencias externas (`additionalProperties=false`, tipos estrictos, `math.isfinite` contra `NaN`/`Infinity`).
   - Escaneo de PHI en **valores string, valores numéricos no clínicos y nombres de claves JSON**.
   - Manejo explícito de contexto **PCR (`0/0`)** y soporte de **`vitals_history[]`** para tendencias.
3. **Envolvente de transferencia (`handover-guard-envelope/v1`):**
   - Serialización JSON canónica (`sort_keys=True`) vinculando `case_id`, `report_type`, roles, `issued_at_utc`, `rules_version` y `report_sha256`.
   - Firma `HMAC-SHA256` opcional (obligatoria con `--require-hmac`) y ventana anti-replay (`--max-age-seconds`).
4. **CLI segura (`--stdin`, `--wrap`, sin tracebacks):**
   - Permite procesar notas sin escribir PHI cruda en disco y aplica permisos `0600` en POSIX.

## Fase 2 completada (`v0.3.0`) — Servidor MCP local (`handover-guard-mcp`)

- Implementación pura en stdlib Python (**JSON-RPC 2.0 sobre `stdio`**, protocolo `2024-11-05`), sin puertos abiertos ni dependencias externas.
- Herramientas de privacidad/integridad (`sanitize_note`, `validate_handover`, `envelope_seal`, `envelope_verify`) + 5 calculadoras deterministas (`calc_gcs`, `calc_news2`, `calc_iv_drip`, `calc_weight_based_dose`, `calc_parkland_burn`).
- `HANDOVER_HMAC_KEY` nunca se expone como argumento de herramienta MCP (solo desde entorno del proceso local).

## Fase 3 y 4 completadas (`v0.4.0`) — HL7 FHIR R4, Plugin y Perfiles

- **Exportador HL7 FHIR R4 (`fhir_export.py`):** convierte reportes validados en `Bundle` (`collection`) con `Patient` pseudonimizado (`PSEUDED`, solo `case_id`), `Observation[]` (LOINC/UCUM, panel PA `85354-9` con sistólica `8480-6` y diastólica `8462-4`), `AllergyIntolerance` solo si está confirmada y `Communication`.
- **Bloqueo Fail-Closed:** `export_fhir_r4_bundle()` ejecuta primero `validate_handover_payload()` y rechaza exportar cualquier payload inválido o con PHI sin redactar.
- **Distribución Plugin (`.plugin/plugin.json`) y perfiles (`profiles/latam_es.json`):** empaqueta Skill, plantillas, esquema, perfiles regionales y servidor MCP (`handover-guard-mcp`, 10 herramientas).
