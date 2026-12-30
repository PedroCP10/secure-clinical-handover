# Entrega Prehospitalaria — ATMIST / MIST

- **ID efímero de caso:** `[CASO-YYYY-XXXX]`
- **Fecha / Hora de entrega (no DOB):** `[HH:MM]` *(usar rango o año si aplica)*
- **Prioridad / Triaje:** `[ROJO / AMARILLO / VERDE / NEGRO / PENDIENTE]`
- **Unidad emisora → Receptor:** `[UNIDAD]` → `[SERVICIO]`

---

## A — Age / Edad y sexo clínico
- **Rango etario / edad aprox.:** `[PENDIENTE]` *(>89 años reportar como `90+`)*
- **Sexo clínico (si aplica):** `[PENDIENTE]`

## T — Time / Tiempo de incidente y llegada
- **Inicio / evento:** `[HH:MM o PENDIENTE]`
- **Primer contacto:** `[HH:MM o PENDIENTE]`
- **Última actualización de vitales:** `[HH:MM o PENDIENTE]`

## M — Mechanism / Mecanismo o motivo principal
- **Descripción breve:** `[PENDIENTE]`
- **Alertas de escena / seguridad:** `[PENDIENTE]`

## I — Injuries / Lesiones o hallazgos clave
- **Lesiones / hallazgos sospechados:** `[PENDIENTE]`
- **Alergias / antecedentes críticos / medicación:** `[PENDIENTE]`

## S — Signs / Signos vitales (con tendencia)
| Hora | FC (lpm) | FR (rpm) | PA (mmHg) | SpO2 (%) | Temp (°C) | Glasgow | Dolor (0-10) |
|---|---|---|---|---|---|---|---|
| `[HH:MM]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` |

- **Vía aérea / Ventilación / Circulación / Neurológico:** `[PENDIENTE]`

## T — Treatments / Tratamientos e intervenciones
| Hora | Intervención / Vía / Dispositivo | Dosis / Volumen (si aplica) | Respuesta clínica |
|---|---|---|---|
| `[HH:MM]` | `[PENDIENTE]` | `[PENDIENTE]` | `[PENDIENTE]` |

---

## Pendientes críticos y verificación de transferencia (*Read-back*)
- **Datos `[PENDIENTE]` por confirmar:** `[LISTAR]`
- **Puntos confirmados por receptor (read-back):** `[ ] Alergias` `[ ] Últimos vitales` `[ ] Última intervención` `[ ] Prioridad`
- **Revisión humana antes de transferencia:** `[ ] Confirmada por emisor`
- **Sello de integridad (SHA-256 / HMAC, si aplica):** `[PENDIENTE]`
