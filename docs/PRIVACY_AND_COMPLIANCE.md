# Privacidad, Cumplimiento y Estándares de Seguridad

> **Nota legal:** Este documento es una **guía técnica de ingeniería**, no asesoría legal ni certificación regulatoria. Cada institución de salud o cuerpo de bomberos debe validar el uso de herramientas de IA con su Oficial de Privacidad / DPO y normativa local.

---

## 1. Estándares internacionales de referencia

| Estándar / Marco | Principio clave | Cómo lo apoya este repositorio |
|---|---|---|
| **HIPAA Safe Harbor** (EE. UU., referencia global) | Remover identificadores directos/indirectos (nombres, fechas exactas, teléfonos, correos, direcciones, SSN, MRN, placas, URLs, IPs). | `sanitizer.py` redacta identificadores clave y reemplaza datos con placeholders explícitos (`[PACIENTE_REDACTADO]`, `[ID_REDACTADO]`, etc.). |
| **GDPR** (Art. 5, 9, 25, 32) | Minimización de datos, datos de salud como categoría especial, privacidad desde el diseño y seguridad del tratamiento. | Flujo local previo (*data minimization*), sin envío de PHI en logs, `SKILL.md` exige rango etario en vez de fecha exacta de nacimiento. |
| **ISO/IEC 27001 & ISO 27799** | Seguridad de la información aplicada a salud (confidencialidad, integridad y disponibilidad). | Separación de entorno local/nube, integridad verificable (`SHA-256` / `HMAC-SHA256`), control de cambios en Git y política `SECURITY.md`. |
| **HL7 FHIR R4** (conceptos) | Estructuración interoperable de comunicaciones clínicas y observaciones. | `schemas/handover.schema.json` separa contexto, observaciones/signos vitales, intervenciones y auditoría de transferencia. |
| **OWASP LLM Top 10** | Prevención de *Sensitive Information Disclosure* e *Indirect Prompt Injection*. | Gate local antes del prompt + separación explícita entre instrucciones de la Skill y texto crudo del reporte. |
| **Normativas LATAM / España** | Ej.: Ley 29733 (Perú), Ley 1581 (Colombia), LFPDPPP (México), Ley 25.326 (Argentina), LOPDGDD (España). | Los datos de salud son **datos sensibles**. No se transfieren sin base legal, minimización ni medidas técnicas de seguridad. |

---

## 2. Qué SÍ y qué NO hacer en una transferencia real

### Nunca hagas esto
- Pegar **fotos de DNI, pulseras hospitalarias, historias clínicas completas o rostros** en IAs públicas.
- Enviar reportes de pacientes por chats personales sin cifrado institucional ni política de retención cero (*zero-retention / BAA / DPA*).
- Dejar que la IA calcule sola dosis críticas o invente datos faltantes.
- Subir archivos de guardias reales o logs crudos a GitHub (ni siquiera en repositorios privados sin autorización).

### Buenas prácticas obligatorias para el equipo
1. **Desidentificar primero, en local** (`sanitizer.py` + revisión visual humana).
2. **Usar identificadores efímeros** (`CASO-2026-0042`), nunca nombres ni números de documento.
3. **Verificar el canal de transferencia:**
   - **En tránsito:** TLS 1.3 o cifrado de extremo a extremo (E2EE) aprobado por tu institución.
   - **En reposo:** disco cifrado (BitLocker / FileVault / LUKS) y borrado seguro tras el cierre del caso cuando aplique.
   - **Autenticidad:** si el reporte se envía fuera de un EHR integrado, usar `HMAC-SHA256` con clave rotada fuera de banda (no enviada en el mismo mensaje).
4. **Cierre de bucle (*read-back*):** el equipo receptor confirma verbalmente los datos críticos (alergias, última intervención, signos vitales clave y prioridad de triaje).

---

## 3. Lista de verificación rápida antes de usar una IA en la nube

- [ ] ¿Se eliminaron nombres, iniciales únicas, DNI/NHC, teléfonos, correos y direcciones exactas?
- [ ] ¿Se reemplazó la fecha exacta de nacimiento por edad o rango etario (y si es >89 años, `90+`)?
- [ ] ¿La IA configurada tiene desactivado el uso de datos para entrenamiento (o cuenta empresarial con DPA/BAA)?
- [ ] ¿Todos los datos ausentes están marcados como `[PENDIENTE]`?
- [ ] ¿Se verificó el resumen con un humano antes de transferir al paciente o cerrar el incidente?
