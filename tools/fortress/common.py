"""Utilidades comunes del CLI de FORTRESS (solo biblioteca estándar + PyYAML)."""
from __future__ import annotations

import dataclasses
import datetime as dt
import json
import pathlib
import sys
from typing import Any, Iterable

import yaml

FRAMEWORK_ROOT = pathlib.Path(__file__).resolve().parents[2]


@dataclasses.dataclass(frozen=True)
class Finding:
    level: str  # "error" | "warning"
    code: str
    message: str
    path: str = ""

    def render(self) -> str:
        where = f" [{self.path}]" if self.path else ""
        return f"{self.level.upper():7} {self.code}: {self.message}{where}"


def load_yaml(path: pathlib.Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def parse_date(value: Any, field: str) -> dt.date:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        return dt.date.fromisoformat(value)
    raise ValueError(f"{field}: fecha inválida ({value!r}); usa AAAA-MM-DD")


def today(override: str | None) -> dt.date:
    return dt.date.fromisoformat(override) if override else dt.date.today()


def report(findings: Iterable[Finding], *, as_json: bool = False, out=sys.stdout) -> int:
    items = list(findings)
    errors = [f for f in items if f.level == "error"]
    if as_json:
        json.dump([dataclasses.asdict(f) for f in items], out, ensure_ascii=False, indent=2)
        out.write("\n")
    else:
        for f in items:
            out.write(f.render() + "\n")
        out.write(f"\n{len(errors)} error(es), {len(items) - len(errors)} advertencia(s)\n")
    return 1 if errors else 0
