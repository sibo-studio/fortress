"""Indicadores de FORTRESS (KPI) calculados a partir de datos exportados por CI.

Entradas (JSON):
  findings: [{id, severity, detected_at, published_at?, fixed_at?}]   fechas ISO 8601 con zona
  releases: [{version, date, gates: {"gate-01": "pass"|"fail", ...}}]
"""
from __future__ import annotations

import datetime as dt
import statistics

from .project import SEVERITIES

SLA_HOURS = {"critical": 48, "high": 7 * 24, "medium": 30 * 24, "low": 90 * 24}


def _ts(value: str) -> dt.datetime:
    t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _hours(a: dt.datetime, b: dt.datetime) -> float:
    return (b - a).total_seconds() / 3600


def compute(findings: list[dict], releases: list[dict], coverage: dict, exceptions: dict,
            now: dt.datetime, restores: list[dict] | None = None) -> dict:
    open_by = {s: 0 for s in SEVERITIES}
    overdue_by = {s: 0 for s in SEVERITIES}
    mttd: list[float] = []
    mttr: dict[str, list[float]] = {s: [] for s in SEVERITIES}
    for f in findings:
        sev = f["severity"]
        detected = _ts(f["detected_at"])
        if f.get("published_at"):
            mttd.append(_hours(_ts(f["published_at"]), detected))
        if f.get("fixed_at"):
            mttr[sev].append(_hours(detected, _ts(f["fixed_at"])))
        else:
            open_by[sev] += 1
            if _hours(detected, now) > SLA_HOURS[sev]:
                overdue_by[sev] += 1
    blocked = {}
    for r in releases:
        for gate, result in (r.get("gates") or {}).items():
            if result == "fail":
                blocked[gate] = blocked.get(gate, 0) + 1
    restores = restores or []
    ok_restores = sum(1 for r in restores if r.get("met_rto"))
    return {
        "generated_at": now.isoformat(),
        "control_coverage_pct": coverage.get("coverage_pct"),
        "open_vulnerabilities": open_by,
        "overdue_vulnerabilities": overdue_by,
        "mttd_hours": round(statistics.mean(mttd), 1) if mttd else None,
        "mttr_hours": {s: (round(statistics.mean(v), 1) if v else None) for s, v in mttr.items()},
        "mttr_within_sla": {s: all(h <= SLA_HOURS[s] for h in v) if v else None for s, v in mttr.items()},
        "exceptions": exceptions,
        "findings_per_release": {r["version"]: sum(1 for g in r.get("gates", {}).values() if g == "fail")
                                 for r in releases},
        "gate_blocks": blocked,
        "restore_success_pct": round(100 * ok_restores / len(restores), 1) if restores else None,
    }


def to_markdown(m: dict) -> str:
    sev = " · ".join(f"{s}: {n}" for s, n in m["open_vulnerabilities"].items())
    over = sum(m["overdue_vulnerabilities"].values())
    lines = [
        f"# Métricas de FORTRESS — {m['generated_at'][:10]}", "",
        "| Indicador | Valor | Meta |", "| --- | --- | --- |",
        f"| Cobertura de controles | {m['control_coverage_pct']} % | 80 % |",
        f"| Vulnerabilidades abiertas | {sev} | — |",
        f"| Fuera de plazo | {over} | 0 |",
        f"| MTTD | {m['mttd_hours']} h | < 24 h |",
        f"| MTTR por severidad | " + ", ".join(f"{k}: {v} h" for k, v in m["mttr_hours"].items()) + " | POL-14 |",
        f"| Excepciones vencidas | {m['exceptions'].get('expired', 0)} | 0 |",
        f"| Restauraciones exitosas | {m['restore_success_pct']} % | 100 % |",
    ]
    return "\n".join(lines) + "\n"
