# Entrega Prehospitalaria — ATMIST / MIST

> **Resumen Flash (lectura 10 s):** `[PRIORIDAD]` | `[RANGO ETARIO / SEXO]` | `[MOTIVO PRINCIPAL]` | **Alergias:** `[PENDIENTE]` | **Última intervención crítica:** `[PENDIENTE]`

- **ID efímero de caso:** `[CASO-YYYY-XXXX]`
- **Hora de entrega (sin DOB):** `[HH:MM]`
- **Prioridad / Triaje:** `[ROJO / AMARILLO / VERDE / NEGRO / PENDIENTE]`
- **Unidad emisora → Receptor:** `[UNIDAD]` → `[SERVICIO]`

---

## A — Age / Edad, sexo clínico y peso
- **Rango etario:** `[PENDIENTE]` *(>89 años reportar como `90+`)*
- **Sexo clínico (si aplica):** `[PENDIENTE]`
- **Peso estimado / medido (kg):** `[PENDIENTE]` *(crítico en pediatría y vasoactivos)*

## T — Time / Línea de tiempo
- **Inicio / evento:** `[HH:MM o PENDIENTE]`
- **Primer contacto:** `[HH:MM o PENDIENTE]`
- **Última actualización de vitales:** `[HH:MM o PENDIENTE]`

## M — Mechanism / Mecanismo o motivo principal
- **Descripción breve:** `[PENDIENTE]`
- **Alertas de escena / seguridad:** `[PENDIENTE]`

## I — Injuries / Lesiones, hallazgos y alergias
- **Alergias (crítico):** `[PENDIENTE]`
- **Lesiones / hallazgos sospechados:** `[PENDIENTE]`
- **Antecedentes / medicación habitual:** `[PENDIENTE]`
- **Pupilas y perfusión (llenado capilar):** `[PENDIENTE]`

## S — Signs / Signos vitales (tendencia cronológica)
| Hora | FC (lpm) | FR (rpm) | PA (mmHg) | SpO2 (%) + Contexto (AA/L/FiO2) | Temp (°C) | Glasgow | Dolor (0-10) | HGT (mg/dL) |
|---|---|---|---|---|---|---|---|---|
| `[HH:MM]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` |

- **Vía aérea / Ventilación / Circulación / Neurológico:** `[PENDIENTE]`

## T — Treatments / Tratamientos e intervenciones
| Hora | Intervención / Vía / Dispositivo | Dosis / Volumen (si aplica) | Respuesta clínica |
|---|---|---|---|
| `[HH:MM]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` |

---

## Pendientes críticos y verificación de transferencia (*Read-back*)
- **Datos `[PENDIENTE]` por confirmar:** `[LISTAR]`
- **Confirmación verbal del receptor (read-back):** `[ ] Alergias` `[ ] Tendencia vital` `[ ] Última intervención` `[ ] Prioridad` `[ ] Peso (si aplica)`
- **Revisión humana antes de transferencia:** `[ ] Emisor` `[ ] Receptor`
- **Envolvente de integridad (`envelope-seal`):** `[PENDIENTE]`
