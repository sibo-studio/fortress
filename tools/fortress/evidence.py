"""Paquete de evidencias de una versión (puerta 10).

Reúne los resultados de las puertas, el SBOM y los metadatos de la versión en un directorio,
con un manifiesto que lleva el sha256 de cada archivo. El manifiesto permite comprobar después
que la evidencia no fue alterada, incluso si se copió fuera de GitHub.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import shutil

REQUIRED_GATES = [f"gate-{n:02d}" for n in range(1, 9)]


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build(out_dir: pathlib.Path, *, version: str, commit: str, project: str, inputs: list[pathlib.Path],
          gates: dict[str, str], created: dt.datetime | None = None) -> dict:
    """gates: {"gate-01": "pass" | "fail" | "skipped", ...}. Falla si falta una puerta o alguna falló."""
    missing = [g for g in REQUIRED_GATES if g not in gates]
    failed = [g for g, r in gates.items() if r not in ("pass", "skipped")]
    if missing:
        raise ValueError(f"Faltan resultados de puertas: {missing}")
    if failed:
        raise ValueError(f"Puertas fallidas, no se genera evidencia de publicación: {failed}")
    out_dir.mkdir(parents=True, exist_ok=True)
    files = []
    for src in inputs:
        dest = out_dir / src.name
        shutil.copyfile(src, dest)
        files.append({"name": src.name, "sha256": sha256(dest), "bytes": dest.stat().st_size})
    manifest = {
        "schema": "fortress-evidence/1",
        "project": project,
        "version": version,
        "commit": commit,
        "created": (created or dt.datetime.now(dt.timezone.utc)).isoformat(),
        "gates": gates,
        "files": files,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest


def verify(out_dir: pathlib.Path) -> list[str]:
    """Devuelve la lista de problemas; vacía si la evidencia está íntegra."""
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    problems = []
    for f in manifest["files"]:
        p = out_dir / f["name"]
        if not p.exists():
            problems.append(f"falta {f['name']}")
        elif sha256(p) != f["sha256"]:
            problems.append(f"{f['name']} fue modificado")
    return problems
