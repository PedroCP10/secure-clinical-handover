"""Deterministic clinical calculators (stdlib-only, zero hallucinations).

Safety principles:
- Every function validates strict numeric types, finite values, and physiological bounds.
- Never recommends drugs or diagnoses; computes strictly from caller-supplied parameters.
- Returns explicit human double-check reminders alongside exact arithmetic results.
"""

from __future__ import annotations

import math
from typing import Any

STANDARD_DROP_FACTORS = frozenset({10, 15, 20, 60})
VALID_ACVPU = frozenset({"A", "C", "V", "P", "U"})

DOUBLE_CHECK_NOTICE = (
    "Cálculo determinista de apoyo. Verificar manualmente con protocolo institucional "
    "y segundo operador antes de intervenir."
)


def _require_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")
    if value < low or value > high:
        raise ValueError(f"{name} must be in [{low}, {high}]")
    return value


def _require_finite_float(
    value: Any, name: str, low: float, high: float, exclusive_low: bool = False
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be a finite number")
    if exclusive_low:
        if num <= low or num > high:
            raise ValueError(f"{name} must be in ({low}, {high}]")
    else:
        if num < low or num > high:
            raise ValueError(f"{name} must be in [{low}, {high}]")
    return num


def calculate_gcs(
    eye: int,
    verbal: int,
    motor: int,
    intubated: bool = False,
) -> dict[str, Any]:
    """Calculate Glasgow Coma Scale (GCS) with optional endotracheal tube notation."""
    if not isinstance(intubated, bool):
        raise ValueError("intubated must be a boolean")
    e = _require_int(eye, "eye", 1, 4)
    v = _require_int(verbal, "verbal", 1, 5)
    m = _require_int(motor, "motor", 1, 6)

    if intubated:
        # In intubated patients, verbal response is non-testable (1T convention).
        numeric_total = e + 1 + m
        formatted = f"{e + m}T (E{e} VT M{m})"
        severity = "no_clasificable_por_tubo"
        note = "Paciente intubado: componente verbal no evaluable (T). Interpretar junto con E y M."
    else:
        numeric_total = e + v + m
        formatted = f"{numeric_total} (E{e} V{v} M{m})"
        if numeric_total >= 13:
            severity = "leve"
            note = "GCS 13-15 (compromiso leve en escala de referencia)."
        elif numeric_total >= 9:
            severity = "moderado"
            note = "GCS 9-12 (compromiso moderado en escala de referencia)."
        else:
            severity = "grave"
            note = "GCS <= 8 (alerta de vía aérea / evaluación prioritaria según protocolo)."

    return {
        "calculator": "GCS",
        "eye": e,
        "verbal": "T" if intubated else v,
        "motor": m,
        "intubated": intubated,
        "total": numeric_total,
        "formatted": formatted,
        "severity_band": severity,
        "note": note,
        "safety_notice": DOUBLE_CHECK_NOTICE,
    }


def _score_spo2_scale1(spo2: float) -> int:
    if spo2 <= 91:
        return 3
    if spo2 <= 93:
        return 2
    if spo2 <= 95:
        return 1
    return 0


def _score_spo2_scale2(spo2: float, on_o2: bool) -> int:
    if spo2 <= 83:
        return 3
    if spo2 <= 85:
        return 2
    if spo2 <= 87:
        return 1
    if spo2 <= 92:
        return 0
    if not on_o2:
        return 0
    if spo2 <= 94:
        return 1
    if spo2 <= 96:
        return 2
    return 3


def calculate_news2(
    respiratory_rate: float,
    spo2: float,
    on_supplemental_o2: bool,
    systolic_bp: float,
    heart_rate: float,
    consciousness: str,
    temperature_c: float,
    spo2_scale: int = 1,
) -> dict[str, Any]:
    """Calculate Royal College of Physicians NEWS2 early warning score."""
    if not isinstance(on_supplemental_o2, bool):
        raise ValueError("on_supplemental_o2 must be a boolean")
    if spo2_scale not in (1, 2) or isinstance(spo2_scale, bool):
        raise ValueError("spo2_scale must be 1 or 2")
    if not isinstance(consciousness, str) or consciousness.strip().upper() not in VALID_ACVPU:
        raise ValueError("consciousness must be one of A, C, V, P, U")

    rr = _require_finite_float(respiratory_rate, "respiratory_rate", 0, 80)
    sp = _require_finite_float(spo2, "spo2", 0, 100)
    sbp = _require_finite_float(systolic_bp, "systolic_bp", 0, 320)
    hr = _require_finite_float(heart_rate, "heart_rate", 0, 300)
    temp = _require_finite_float(temperature_c, "temperature_c", 20.0, 45.0)
    acvpu = consciousness.strip().upper()

    # Respiratory rate
    if rr <= 8 or rr >= 25:
        s_rr = 3
    elif 21 <= rr <= 24:
        s_rr = 2
    elif 9 <= rr <= 11:
        s_rr = 1
    else:
        s_rr = 0

    # SpO2
    s_spo2 = _score_spo2_scale1(sp) if spo2_scale == 1 else _score_spo2_scale2(sp, on_supplemental_o2)

    # Air or oxygen
    s_o2 = 2 if on_supplemental_o2 else 0

    # Systolic BP
    if sbp <= 90 or sbp >= 220:
        s_sbp = 3
    elif 91 <= sbp <= 100:
        s_sbp = 2
    elif 101 <= sbp <= 110:
        s_sbp = 1
    else:
        s_sbp = 0

    # Heart rate
    if hr <= 40 or hr >= 131:
        s_hr = 3
    elif 111 <= hr <= 130:
        s_hr = 2
    elif (41 <= hr <= 50) or (91 <= hr <= 110):
        s_hr = 1
    else:
        s_hr = 0

    # Consciousness (ACVPU)
    s_con = 0 if acvpu == "A" else 3

    # Temperature (°C)
    if temp <= 35.0:
        s_temp = 3
    elif temp >= 39.1:
        s_temp = 2
    elif (35.1 <= temp <= 36.0) or (38.1 <= temp <= 39.0):
        s_temp = 1
    else:
        s_temp = 0

    breakdown = {
        "respiratory_rate": s_rr,
        "spo2": s_spo2,
        "supplemental_o2": s_o2,
        "systolic_bp": s_sbp,
        "heart_rate": s_hr,
        "consciousness": s_con,
        "temperature_c": s_temp,
    }
    total = sum(breakdown.values())
    has_single_3 = any(v == 3 for v in breakdown.values())

    if total >= 7:
        risk_band = "alto"
    elif total >= 5:
        risk_band = "medio"
    elif has_single_3:
        risk_band = "bajo_medio_parametro_3"
    else:
        risk_band = "bajo"

    return {
        "calculator": "NEWS2",
        "spo2_scale": spo2_scale,
        "total_score": total,
        "single_parameter_3": has_single_3,
        "risk_band": risk_band,
        "breakdown": breakdown,
        "safety_notice": DOUBLE_CHECK_NOTICE,
    }


def calculate_iv_drip(
    volume_ml: float,
    time_minutes: float,
    drop_factor_gtt_per_ml: int = 20,
) -> dict[str, Any]:
    """Calculate exact IV infusion rate (mL/h and drops/min)."""
    vol = _require_finite_float(volume_ml, "volume_ml", 0, 10000, exclusive_low=True)
    mins = _require_finite_float(time_minutes, "time_minutes", 0, 10080, exclusive_low=True)
    if isinstance(drop_factor_gtt_per_ml, bool) or not isinstance(drop_factor_gtt_per_ml, int):
        raise ValueError(f"drop_factor_gtt_per_ml must be an integer in {sorted(STANDARD_DROP_FACTORS)}")
    if drop_factor_gtt_per_ml not in STANDARD_DROP_FACTORS:
        raise ValueError(f"drop_factor_gtt_per_ml must be one of {sorted(STANDARD_DROP_FACTORS)}")

    ml_per_hour = vol / (mins / 60.0)
    drops_per_min = (vol * drop_factor_gtt_per_ml) / mins

    warnings: list[str] = []
    if ml_per_hour > 1000:
        warnings.append("Velocidad > 1000 mL/h: confirmar indicación de bolo/reanimación.")

    return {
        "calculator": "IV_DRIP",
        "volume_ml": round(vol, 2),
        "time_minutes": round(mins, 2),
        "drop_factor_gtt_per_ml": drop_factor_gtt_per_ml,
        "ml_per_hour": round(ml_per_hour, 2),
        "drops_per_min": round(drops_per_min, 2),
        "drops_per_min_rounded": round(drops_per_min),
        "warnings": warnings,
        "safety_notice": DOUBLE_CHECK_NOTICE,
    }


def calculate_weight_based_dose(
    dose_mg_per_kg: float,
    weight_kg: float,
    concentration_mg_per_ml: float | None = None,
    max_single_dose_mg: float | None = None,
) -> dict[str, Any]:
    """Perform exact weight-based arithmetic from caller-supplied prescription parameters."""
    dose = _require_finite_float(dose_mg_per_kg, "dose_mg_per_kg", 0, 1000, exclusive_low=True)
    wt = _require_finite_float(weight_kg, "weight_kg", 0, 400, exclusive_low=True)

    total_mg = dose * wt
    warnings: list[str] = []
    exceeds_max = False

    if max_single_dose_mg is not None:
        max_mg = _require_finite_float(max_single_dose_mg, "max_single_dose_mg", 0, 100000, exclusive_low=True)
        if total_mg > max_mg:
            exceeds_max = True
            warnings.append(
                f"Dosis calculada ({round(total_mg, 4)} mg) excede máximo indicado ({max_mg} mg). NO se recortó automáticamente; verificar."
            )

    volume_ml: float | None = None
    if concentration_mg_per_ml is not None:
        conc = _require_finite_float(concentration_mg_per_ml, "concentration_mg_per_ml", 0, 10000, exclusive_low=True)
        volume_ml = round(total_mg / conc, 3)

    return {
        "calculator": "WEIGHT_BASED_DOSE",
        "dose_mg_per_kg": dose,
        "weight_kg": wt,
        "total_mg": round(total_mg, 4),
        "volume_ml": volume_ml,
        "exceeds_max_dose": exceeds_max,
        "warnings": warnings,
        "safety_notice": DOUBLE_CHECK_NOTICE,
    }


def calculate_parkland_burn(
    weight_kg: float,
    tbsa_pct: float,
) -> dict[str, Any]:
    """Calculate adult Parkland fluid resuscitation estimate (4 mL x kg x %TBSA)."""
    wt = _require_finite_float(weight_kg, "weight_kg", 0, 400, exclusive_low=True)
    tbsa = _require_finite_float(tbsa_pct, "tbsa_pct", 0, 100, exclusive_low=True)

    total_24h = 4.0 * wt * tbsa
    first_8h = total_24h / 2.0
    next_16h = total_24h / 2.0

    return {
        "calculator": "PARKLAND_BURN_ADULT",
        "weight_kg": wt,
        "tbsa_pct": tbsa,
        "total_24h_ml": round(total_24h, 1),
        "first_8h_ml": round(first_8h, 1),
        "first_8h_ml_per_hr": round(first_8h / 8.0, 1),
        "next_16h_ml": round(next_16h, 1),
        "next_16h_ml_per_hr": round(next_16h / 16.0, 1),
        "note": "Las primeras 8 h se cuentan desde la HORA DE LA QUEMADURA. Titular según diuresis y protocolo (en pediatría/eléctricas consultar protocolo específico).",
        "safety_notice": DOUBLE_CHECK_NOTICE,
    }
