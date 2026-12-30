# Secure Clinical & Emergency Handover (`secure-clinical-handover` v0.4.0)

Estándar abierto, **Skill de IA** y **gate determinista de privacidad e integridad** para generar y transferir reportes clínicos y de emergencias (**ATMIST/MIST**, **SBAR** y **Post-Incidente Bomberos/EMS**) con altos estándares de seguridad de datos.

> **Aviso de seguridad y uso clínico:** Apoya únicamente la **estructuración documental y la desidentificación** de la *copia* enviada a un asistente de IA. **No es un dispositivo médico**, no sustituye el expediente clínico legal ni el juicio profesional, y requiere siempre revisión humana (*human-in-the-loop*) y canales institucionales cifrados.

---

## Novedades `v0.4.0` (Fase 3 & 4 — HL7 FHIR R4 + Plugin + Perfiles Regionales)

- **Exportador HL7 FHIR R4 (`export-fhir` y herramienta MCP `export_fhir_r4`):** genera un `Bundle` desidentificado (`Patient` con etiqueta `PSEUDED`, `Observation[]` con códigos **LOINC/UCUM** y panel PA `85354-9`, `AllergyIntolerance` solo si la alergia está confirmada —nunca inventada si es `[PENDIENTE]`—, y `Communication`). **Bloquea la exportación** si el validador detecta PHI o valores inválidos.
- **Empaquetado Plugin (`.plugin/plugin.json`):** manifiesto listo para distribuir `SKILL.md` + `templates/` + `schemas/` + `profiles/` + servidor `handover-guard-mcp`.
- **Perfiles regionales ([`profiles/latam_es.json`](profiles/latam_es.json)):** referencia de etiquetas de ID y marcos normativos para Perú, Colombia, México, Chile, Argentina y España.

```bash
PYTHONPATH=src python -m handover_guard.cli export-fhir --input examples/atmist_handover_synthetic.json
```

---

## Novedades `v0.3.0` (Fase 2 — Servidor MCP local + Calculadoras exactas)

- **Servidor MCP local sin dependencias (`handover-guard-mcp`, JSON-RPC 2.0 sobre `stdio`):** listo para conectar con clientes MCP usando [`mcp.example.json`](mcp.example.json).
- **10 herramientas deterministas expuestas:**
  - Privacidad, integridad e interoperabilidad: `sanitize_note`, `validate_handover`, `envelope_seal`, `envelope_verify`, `export_fhir_r4` *(clave HMAC solo desde `HANDOVER_HMAC_KEY` en entorno, nunca como argumento del chat)*.
  - Calculadoras clínicas exactas (sin alucinaciones matemáticas): `calc_gcs` (incluye notación `T` para intubados), `calc_news2` (Escala 1 y 2 + ACVPU), `calc_iv_drip` (macro/microgotero), `calc_weight_based_dose` (con alerta de dosis máxima sin recortar silenciosamente) y `calc_parkland_burn` (fórmula de Parkland en quemaduras).

> **Frontera de privacidad con MCP:** en IAs en la nube ejecuta primero `handover-guard sanitize --stdin --wrap` en local; usa `sanitize_note` vía MCP solo con modelos locales o pipelines previos al envío.

---

## Novedades `v0.2.0` (tras auditoría multidisciplinaria)

- **Sanitizador `rules_version=2.0.0`:** normalización `NFKC`, nombres `Apellido, Nombre`, edades `>89 → 90+`, fechas en español, teléfonos de 7 dígitos, coordenadas GPS, `@handles`, IDs cortos con dígito (`HC: 1234`), y cero falsos positivos sobre estados clínicos (`Paciente: consciente y orientado`), roles (`Responsable: Médico de turno`) o prosa (`DNI original`).
- **Validador estricto con paridad de esquema JSON:** rechaza `NaN`/`Infinity`, claves extra (`additionalProperties: false`), tipos incorrectos, PHI en claves o números enteros no clínicos; soporta `vitals_history[]` (tendencia), `allergies`, `weight_kg`, `glucose_mg_dl`, `spo2_context` y contexto de **PCR (`0/0`)**.
- **Envolvente de transferencia firmada (`handover-guard-envelope/v1`):** JSON canónico vinculando `case_id`, `report_type`, roles, `issued_at_utc`, `rules_version` y `report_sha256` con `HMAC-SHA256` opcional y ventana anti-replay (`--max-age-seconds`).
- **CLI sin huella en disco:** nuevo soporte `--stdin` / `--wrap` (`<nota_desidentificada>`), permisos `0600` en POSIX y manejo limpio de errores sin tracebacks.
- **Plantillas de 30 segundos:** Resumen Flash de 3 líneas arriba + campos operativos reales (alergias, peso, HGT, FiO2, No RCP/aislamiento, ONU/GRE, PAR, RIT, meteorología y cadena de custodia).

---

## Inicio rápido (sin dependencias externas)

Requiere **Python 3.11+**. Todo corre **100% en local**, sin enviar datos a internet.

### 1. Instalar o ejecutar pruebas
```bash
python -m unittest discover -s tests -v
# Opcional: instalar CLI globalmente
pip install .
```

### 2. Sanitizar sin escribir PHI cruda en disco (`--stdin --wrap`)
PowerShell:
```powershell
$env:PYTHONPATH="src"
Get-Content -Raw examples/raw_note_synthetic.txt | python -m handover_guard.cli sanitize --stdin --wrap --print-audit
```
Bash:
```bash
PYTHONPATH=src python -m handover_guard.cli sanitize --stdin --wrap --print-audit < examples/raw_note_synthetic.txt
```

### 3. Validar JSON estructurado
```bash
PYTHONPATH=src python -m handover_guard.cli validate --input examples/atmist_handover_synthetic.json
```

### 4. Sellar y verificar una envolvente anti-replay (recomendado)
```bash
# Definir clave compartida fuera de banda (opcional para SHA-256, obligatoria con --require-hmac)
export HANDOVER_HMAC_KEY="clave-rotada-fuera-de-banda"

PYTHONPATH=src python -m handover_guard.cli envelope-seal \
  --input examples/atmist_handover_synthetic.md \
  --case-id CASO-2026-0001 \
  --report-type atmist_mist \
  --sender-role EMS \
  --receiver-role URGENCIAS \
  --require-hmac \
  --output /tmp/envelope.json

PYTHONPATH=src python -m handover_guard.cli envelope-verify \
  --input examples/atmist_handover_synthetic.md \
  --envelope /tmp/envelope.json \
  --expected-case-id CASO-2026-0001 \
  --max-age-seconds 3600 \
  --require-hmac
```

---

## Límite honesto de seguridad

El sanitizador determinista es una **defensa en profundidad**: no puede detectar con 100% de certeza nombres propios sin etiqueta en texto libre ni combinaciones raras de metadatos que permitan reidentificación indirecta. **Siempre revisa visualmente la salida sanitizada antes de enviarla a un LLM en la nube.**

Consulta [`docs/PRIVACY_AND_COMPLIANCE.md`](docs/PRIVACY_AND_COMPLIANCE.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) y [`SECURITY.md`](SECURITY.md).

---

## Roadmap

- [x] **Fase 1 (`v0.1.0`):** `SKILL.md`, plantillas, sanitizador, validador, SHA-256/HMAC, tests y CI.
- [x] **Fase 1.5 (`v0.2.0`):** Remediación integral de auditoría multidisciplinaria (NFKC, `90+`, GPS/handles, paridad JSON Schema, `vitals_history[]`, `--stdin`, `--wrap`, envolvente firmada anti-replay, matriz CI Linux+Windows).
- [x] **Fase 2 (`v0.3.0`):** Servidor **MCP local** (`handover-guard-mcp`) + 5 calculadoras deterministas (`GCS`, `NEWS2`, `IV Drip`, `Weight-based dose`, `Parkland burn`).
- [x] **Fase 3 (`v0.4.0`):** Exportador **HL7 FHIR R4** (`Bundle` / `Communication` / `Observation[]` LOINC-UCUM / `AllergyIntolerance`).
- [x] **Fase 4 (`v0.4.0`):** Manifiesto de **Plugin** (`.plugin/plugin.json`) + perfiles regionales (`profiles/latam_es.json`).

## Licencia

[MIT](LICENSE)
