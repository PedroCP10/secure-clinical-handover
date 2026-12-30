# Política de Seguridad (`SECURITY.md`)

## Versiones soportadas

| Versión | Estado |
|---|---|
| `0.4.x` | Activa (recibe parches de seguridad) |
| `0.3.x` | Reemplazada por `0.4.x` (se recomienda actualizar) |
| `0.2.x` | Reemplazada por `0.4.x` |
| `0.1.x` | Reemplazada por `0.4.x` |

## Regla crítica de frontera al usar el servidor MCP (`handover-guard-mcp`)

- Si usas un **LLM en la nube**, **NO** pegues notas con PHI real para que el LLM invoque `sanitize_note`: si lo haces, los datos ya salieron hacia la nube en el prompt. Ejecuta primero `handover-guard sanitize --stdin --wrap` **en tu terminal local**.
- `sanitize_note` vía MCP está pensado para **modelos 100% locales** (ej. Open WebUI local) o clientes/scripts que lo invocan antes de enviar texto al modelo.
- `HANDOVER_HMAC_KEY` se lee **únicamente** desde variable de entorno del proceso local; nunca se pasa como argumento de herramienta MCP.

## Alcance y supuestos críticos

- `handover-guard` es una **defensa en profundidad** (*defense-in-depth*) para desidentificación local y verificación de integridad documental.
- **No garantiza desidentificación absoluta en texto libre ambiguo** (por ejemplo, nombres propios sin etiqueta o combinaciones de metadatos raros que permitan reidentificación indirecta). Siempre requiere **revisión humana antes de enviar a un LLM externo**.
- **Nunca proceses ni reportes vulnerabilidades adjuntando datos reales de pacientes (PHI/PII).**

## Reportar una vulnerabilidad

Si encuentras un bypass del sanitizador, una falla de validación o un riesgo de seguridad:

1. **No abras un Issue público** con payloads reales o exploits activos en producción.
2. Usa **GitHub Security Advisories** (*Report a vulnerability* en la pestaña **Security** del repositorio).
3. Incluye:
   - Descripción clara del hallazgo y vector de riesgo.
   - Ejemplo mínimo **100% sintético** para reproducirlo.
   - Versión de Python y sistema operativo.

Tiempo objetivo de respuesta inicial: 72 horas.

## Modelo de amenazas resumido

| Amenaza | Mitigación en este repo | Límite / responsabilidad del usuario |
|---|---|---|
| Fuga accidental de PHI/PII a un LLM | Sanitizador local regex + etiquetas + modo `fail-closed` | Revisar salida manualmente; no depender solo de regex en texto libre |
| Alteración/truncamiento en tránsito | Sello `SHA-256` y `HMAC-SHA256` (clave en variable de entorno) | Usar TLS 1.3 / E2EE institucional para el transporte |
| Alucinación clínica en la IA | Reglas estrictas en `SKILL.md` + etiqueta `[PENDIENTE]` | Confirmación humana + *read-back* obligatorio |
| Exposición en logs de auditoría | El reporte de auditoría guarda solo conteo y tipo, nunca texto crudo | Proteger disco local y nunca subir logs a Git |
| Prompt Injection desde notas externas | Separar datos de instrucciones (`SKILL.md` trata la nota como datos inertes) | Revisar cualquier instrucción anómala embebida en la entrada |
