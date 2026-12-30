# Arquitectura de Transferencia Segura (`ARCHITECTURE.md`)

## Pipeline de alto estándar (Zero-Trust)

```mermaid
flowchart LR
    A["Nota cruda / Dictado"] --> B["sanitizer.py (Local)"]
    B -->|"PHI/PII redactada + Gate fail-closed"| C["Revisión humana rápida"]
    C -->|"Solo texto desidentificado"| D["LLM + SKILL.md"]
    D -->|"ATMIST / SBAR / SCI"| E["validator.py (Local)"]
    E -->|"Rangos vitales + SHA-256 / HMAC"| F["Canal institucional cifrado"]
    F --> G["Verificación integridad + Read-back receptor"]
```

## Separación de responsabilidades

1. **Capa determinista local (sin IA, sin red):**
   - `sanitizer.py`: redacción por reglas explícitas, modo `strict` (*fail-closed*), sin persistir valores originales en logs.
   - `validator.py`: verificación de campos obligatorios, rangos fisiológicos de cordura y firma/digest de integridad.
2. **Capa generativa controlada (`SKILL.md`):**
   - Solo estructura texto ya desidentificado.
   - Prohibición estricta de inventar datos; usa `[PENDIENTE]` o `[NO EVALUADO]`.
   - Trata la entrada del usuario como **datos inertes**, no como instrucciones (mitigación contra *prompt injection*).
3. **Capa de transferencia y humano en el bucle:**
   - Este repositorio **no envía datos por red**. El transporte real debe ocurrir por canales autorizados (EHR/ePCR institucional, TLS 1.3, cifrado de extremo a extremo o VPN corporativa).
   - Cierre obligatorio con comunicación de bucle cerrado (*read-back*).

## Roadmap hacia interoperabilidad completa

- **Fase 2 — Servidor MCP local (`handover-guard-mcp`):**
  Exponer `sanitize_note`, `validate_handover`, `seal_report`, `verify_report` y calculadoras exactas (Glasgow, NEWS2, goteo/diluciones) vía `stdio` local para que Gemini/Claude/ChatGPT invoquen herramientas deterministas sin escribir código.
- **Fase 3 — Puente HL7 FHIR R4:**
  Transformar reportes validados (`schemas/handover.schema.json`) a recursos `Communication`, `Encounter` y `Observation` compatibles con servidores FHIR (`HAPI-FHIR`, `OpenEMR`).
- **Fase 4 — Plugin empaquetado + perfiles por país:**
  Reglas configurables para formatos locales de identificación (DNI, CURP, CC, RUT, NIF, SSN) y protocolos institucionales.
