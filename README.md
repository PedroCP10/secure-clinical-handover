# Secure Clinical & Emergency Handover (`secure-clinical-handover`)

Estándar abierto, **Skill de IA** y **gate determinista de privacidad e integridad** para generar y transferir reportes clínicos y de emergencias (**ATMIST/MIST**, **SBAR** y **Post-Incidente Bomberos/EMS**) con altos estándares de seguridad de datos.

> **Aviso de seguridad y uso clínico:** Esta herramienta apoya la **estructuración documental y la desidentificación** de reportes. **No es un dispositivo médico**, no realiza diagnósticos ni sustituye el juicio clínico ni los protocolos institucionales. Toda transferencia clínica real requiere revisión y confirmación humana (*human-in-the-loop*) y canales institucionales cifrados.

---

## ¿Qué problema resuelve?

Al usar IAs generales (**Gemini, Claude, ChatGPT**) en enfermería, prehospitalario o bomberos, el mayor riesgo **no es solo el formato**, sino:

1. **Fuga de datos del paciente (PHI/PII):** pegar nombres, DNI/NHC, teléfonos, direcciones o fechas exactas en un chat en la nube.
2. **Alucinación clínica:** inventar signos vitales, dosis, alergias o tiempos que no estaban en la nota original.
3. **Omisión silenciosa o alteración en tránsito:** perder un dato crítico o enviar un reporte truncado sin verificación de integridad.

Este repositorio aplica un pipeline **Zero-Trust / Privacy-by-Design**:

```text
[Nota/Dictado crudo]
        │
        ▼
1. sanitizer.py (LOCAL, sin red) ──► Redacta PHI/PII + genera auditoría sin valores crudos
        │
        ▼
2. SKILL.md (Gemini/Claude/ChatGPT) ─► Estructura en ATMIST/MIST, SBAR o SCI ([PENDIENTE] si falta)
        │
        ▼
3. validator.py (LOCAL, determinista) ► Valida campos, rangos fisiológicos y sella con SHA-256/HMAC
        │
        ▼
4. Transferencia segura + Read-back ──► Canal institucional cifrado (TLS 1.3 / E2EE) + confirmación humana
```

---

## Estructura del repositorio

```text
secure-clinical-handover/
├── SKILL.md                         # Skill portable (Gemini, Claude, ChatGPT)
├── SECURITY.md                      # Política de seguridad y reporte de vulnerabilidades
├── README.md
├── LICENSE                          # MIT
├── pyproject.toml                   # Paquete Python sin dependencias externas en runtime
├── .gitignore                       # Bloquea datos reales, .env y carpetas privadas
├── .github/
│   └── workflows/
│       └── ci.yml                   # CI automático (unittest en Python 3.11 y 3.12)
├── docs/
│   ├── ARCHITECTURE.md              # Arquitectura, modelo de amenazas y roadmap (MCP/FHIR)
│   └── PRIVACY_AND_COMPLIANCE.md    # Mapeo a HIPAA Safe Harbor, GDPR, ISO 27799, OWASP LLM
├── schemas/
│   └── handover.schema.json         # Esquema JSON estructurado (alineado conceptualmente a FHIR R4)
├── templates/
│   ├── atmist_mist.md               # Entrega prehospitalaria trauma / médico (ATMIST/MIST)
│   ├── sbar.md                      # Pase de guardia clínico / enfermería (SBAR)
│   └── post_incident_fire_ems.md    # Informe post-incidente Bomberos / EMS (SCI)
├── examples/
│   ├── raw_note_synthetic.txt       # Nota 100% ficticia con PII sintética para pruebas
│   └── atmist_handover_synthetic.md # Ejemplo limpio de salida (datos ficticios)
├── src/
│   └── handover_guard/
│       ├── __init__.py
│       ├── sanitizer.py             # Detección y redacción determinista de PHI/PII (fail-closed)
│       ├── validator.py             # Validación estructural, rangos vitales, SHA-256 / HMAC-SHA256
│       └── cli.py                   # CLI local: sanitize, validate, seal, verify
└── tests/
    ├── test_sanitizer.py
    └── test_validator.py
```

---

## Inicio rápido (sin dependencias externas)

Requiere **Python 3.11+**. Todo corre **100% en local**, sin enviar datos a internet.

### 1. Ejecutar las pruebas
```bash
python -m unittest discover -s tests -v
```

### 2. Sanitizar una nota antes de pasarla a tu IA
```bash
# Modo prueba con nota 100% sintética incluida
PYTHONPATH=src python -m handover_guard.cli sanitize \
  --input examples/raw_note_synthetic.txt \
  --output /tmp/nota_limpia.txt \
  --audit /tmp/auditoria.json
```

En Windows PowerShell:
```powershell
$env:PYTHONPATH="src"
python -m handover_guard.cli sanitize --input examples/raw_note_synthetic.txt --output nota_limpia.local.txt --audit auditoria.local.json
```

> El archivo de auditoría registra **solo conteos y categorías redactadas** (nunca los datos originales).

### 3. Sellar y verificar integridad antes/después de transferir un reporte
```bash
# Generar sello SHA-256 (o HMAC-SHA256 si defines HANDOVER_HMAC_KEY)
PYTHONPATH=src python -m handover_guard.cli seal --input examples/atmist_handover_synthetic.md

# Verificar que el reporte no fue alterado en tránsito
PYTHONPATH=src python -m handover_guard.cli verify \
  --input examples/atmist_handover_synthetic.md \
  --digest <SHA256_O_HMAC_HEX>
```

### 4. Validar un reporte JSON estructurado
```bash
PYTHONPATH=src python -m handover_guard.cli validate --input reporte.json
```

---

## Cómo usar la Skill en Gemini, Claude o ChatGPT

1. Abre [`SKILL.md`](SKILL.md).
2. Cárgala como **Skill / Instrucciones personalizadas / Proyecto / Gem** en tu asistente.
3. Ejecuta **siempre primero** `sanitizer.py` en local si la nota contiene cualquier identificador real.
4. Pega únicamente la salida sanitizada.
5. Revisa los campos marcados como `[PENDIENTE]` y realiza verificación verbal (*read-back*) antes de cerrar la entrega.

---

## Principios de seguridad (resumen)

- **Fail-closed:** si tras la redacción persiste un patrón de alto riesgo (por defecto, modo estricto), la CLI retorna código de salida distinto de `0` y bloquea el flujo.
- **Mínimo privilegio y minimización de datos:** se recomienda usar un identificador efímero de caso (`CASO-YYYY-XXXX`), rango etario en lugar de fecha de nacimiento exacta y sexo clínico solo cuando sea relevante.
- **Cero retención de datos reales en Git:** el `.gitignore` bloquea archivos `.local.*`, `private/`, `audit_logs/` y `.env`.
- **Integridad criptográfica:** `SHA-256` detecta alteraciones accidentales; `HMAC-SHA256` con clave compartida fuera de banda (`HANDOVER_HMAC_KEY`) verifica autenticidad e integridad.
- **Sin fórmulas ni dosis inventadas:** todo dato ausente se etiqueta como `[PENDIENTE]` o `[NO EVALUADO]`.

Consulta [`docs/PRIVACY_AND_COMPLIANCE.md`](docs/PRIVACY_AND_COMPLIANCE.md) y [`SECURITY.md`](SECURITY.md) para el detalle técnico y legal.

---

## Roadmap

- [x] **Fase 1:** `SKILL.md`, plantillas ATMIST/MIST, SBAR y SCI, sanitizador determinista local, validador de signos vitales, sellado SHA-256/HMAC, esquema JSON, tests y CI.
- [ ] **Fase 2:** Servidor **MCP local** (`handover-guard-mcp`) que exponga `sanitize_note`, `validate_handover`, `seal_report` y calculadoras clínicas deterministas (Glasgow, NEWS2, goteo/diluciones).
- [ ] **Fase 3:** Mapeo exportable a **HL7 FHIR R4** (`Bundle` / `Communication` / `Observation`) para interoperabilidad con sistemas EHR/ePCR como OpenEMR o OpenTriage.
- [ ] **Fase 4:** Empaquetado como **Plugin** instalable en un clic + perfiles de idioma/país (identificadores locales configurables).

---

## Contribuir

Nunca subas notas clínicas reales, datos identificables ni ejemplos parcialmente anonimizados en issues o Pull Requests. Usa exclusivamente datos **100% sintéticos**.

## Licencia

[MIT](LICENSE)
