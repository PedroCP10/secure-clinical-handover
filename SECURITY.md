# Política de Seguridad (`SECURITY.md`)

## Versiones soportadas

| Versión | Estado |
|---|---|
| `0.2.x` | Activa (recibe parches de seguridad) |
| `0.1.x` | Reemplazada por `0.2.x` (se recomienda actualizar) |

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
