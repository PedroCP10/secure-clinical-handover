# Privacidad, Cumplimiento y Estándares de Seguridad (`v0.2.0`)

> **Nota legal:** Documento técnico de ingeniería, **no asesoría legal ni certificación regulatoria**. Toda institución de salud o cuerpo de bomberos debe validar su uso con su Oficial de Privacidad / DPO y la normativa local aplicable.

---

## 1. Regla de oro: Expediente Legal vs. Copia para IA

- **Expediente clínico / parte oficial legal:** debe conservar **todos** los datos obligatorios por ley (identidad verificada, fechas exactas, firmas, tiempos legales).
- **Copia desidentificada para IA:** **solo** sobre esta copia se aplica minimización, `sanitizer.py` y reglas HIPAA Safe Harbor / GDPR antes de enviarla a un modelo.

---

## 2. Estándares internacionales de referencia

| Estándar / Marco | Principio clave | Soporte en este repositorio (`v0.2.0`) |
|---|---|---|
| **HIPAA Safe Harbor** | Remover identificadores directos/indirectos (nombres, `Apellido, Nombre`, fechas exactas, edad `>89 → 90+`, subdivisiones geográficas/GPS, teléfonos, correos, SSN/MRN, placas, URLs, IPs, handles). | `sanitizer.py` aplica normalización `NFKC`, reglas explícitas de redacción, agregación `90+`, GPS/handles y modo `fail-closed`. |
| **GDPR** (Art. 5, 9, 25, 32, 33) | Minimización, datos de salud sensibles, privacidad desde el diseño, seguridad y **notificación de brechas (72 h)**. | Procesamiento `--stdin` sin tocar disco, auditoría sin valores crudos ni hashes de PHI, guía de respuesta a brechas abajo. |
| **ISO/IEC 27001 & ISO 27799** | Confidencialidad, integridad y disponibilidad en salud. | Envolvente canónica `handover-guard-envelope/v1` vinculando `case_id`, roles, timestamp, `rules_version` y `HMAC-SHA256` (anti-replay). |
| **HL7 FHIR R4** (conceptos) | Interoperabilidad clínica (`Communication`, `Encounter`, `Observation`). | `schemas/handover.schema.json` soporta `allergies`, `weight_kg` y serie temporal `vitals_history[]`. |
| **OWASP LLM Top 10** | *Sensitive Information Disclosure* e *Indirect Prompt Injection*. | Gate local antes del prompt + delimitadores `--wrap` (`<nota_desidentificada>`). |
| **Normativas LATAM / España** | Ej.: Ley 29733 (PE), Ley 1581 (CO), LFPDPPP (MX), Ley 25.326 (AR), LOPDGDD (ES). | Tratar salud como **dato sensible**; exigir base legal y contrato **DPA / BAA** cuando haya un proveedor externo (*Encargado del tratamiento*). |

---

## 3. Riesgos operativos que suelen pasarse por alto

1. **Archivos temporales y sincronización automática en la nube:**
   - OneDrive, iCloud o Google Drive pueden respaldar silenciosamente `Escritorio`/`Documentos`.
   - **Mitigación:** usa `handover-guard sanitize --stdin --wrap` siempre que puedas para **no guardar PHI cruda en disco**.
2. **Portapapeles del sistema operativo:**
   - Windows / macOS / Android guardan historial del portapapeles. Desactiva el historial en equipos compartidos o límpialo tras sanitizar.
3. **Imágenes y metadatos EXIF:**
   - Las fotos tomadas con celular contienen **coordenadas GPS, hora exacta y modelo de dispositivo** en los metadatos EXIF. Nunca subas fotos clínicas ni de escenas con metadatos a IAs públicas.
4. **Roles Responsable vs. Encargado (DPA / BAA):**
   - Si tu hospital o estación usa una IA en la nube con datos potencialmente reidentificables, debe existir un contrato **DPA/BAA** con retención cero (*zero data retention*) y entrenamiento desactivado.

---

## 4. Qué hacer ante una posible fuga de datos (Incidente / Brecha)

1. **Contener:** eliminar el mensaje/chat/archivo compartido si la plataforma lo permite y revocar claves/enlaces (`HANDOVER_HMAC_KEY` si hubo exposición).
2. **Preservar evidencia sin duplicar PHI:** registrar fecha/hora, sistema afectado, categorías expuestas y número aproximado de personas afectadas.
3. **Escalar inmediatamente:** notificar al Oficial de Privacidad / DPO / Jefatura institucional para evaluar la obligación legal de notificación (por ejemplo, **72 horas** ante la autoridad bajo GDPR Art. 33 o plazos de la ley local).

---

## 5. Checklist antes de cada transferencia

- [ ] Se ejecutó `handover-guard sanitize --stdin --wrap` en local (sin código de error `2`).
- [ ] Revisión humana visual confirmó que **no quedan nombres sin etiqueta** ni detalles raros que identifiquen al paciente.
- [ ] Edades `>89` figuran como `90+` y no hay coordenadas GPS ni fotos con EXIF.
- [ ] `handover-guard validate` pasó (`valid: true`) y los datos faltantes están marcados como `[PENDIENTE]`.
- [ ] Transferencia realizada por canal institucional cifrado (TLS 1.3 / E2EE) + `envelope-verify` + *read-back* verbal.
