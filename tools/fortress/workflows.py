"""Comprobación determinista de workflows de GitHub Actions (complementa a zizmor).

Reglas:
- Toda action externa fijada por commit de 40 caracteres; imágenes docker:// por digest.
- Prohibido el disparador pull_request_target.
- `permissions` explícito a nivel de workflow, nunca write-all.
- Prohibido interpolar ${{ github.event.* }} o github.head_ref dentro de `run:` (inyección).
- Un binario descargado de releases se verifica con sha256sum en el mismo paso.
- Un trabajo que usa el ambiente production solo corre desde etiquetas v*.
"""
from __future__ import annotations

import pathlib
import re

from .common import Finding, load_yaml

SHA_REF = re.compile(r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")
DOCKER_DIGEST = re.compile(r"^docker://[^@]+@sha256:[0-9a-f]{64}$")
INJECTION = re.compile(r"\$\{\{\s*(github\.event\.|github\.head_ref)")


def _on(doc: dict):
    # PyYAML interpreta la clave `on` como True.
    return doc.get("on", doc.get(True))


def _walk_steps(doc: dict):
    for job_id, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        if "uses" in job:
            yield job_id, job, {"uses": job["uses"]}
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                yield job_id, job, step


def check_file(path: pathlib.Path) -> list[Finding]:
    out: list[Finding] = []
    doc = load_yaml(path) or {}
    trig = _on(doc)
    triggers = set(trig) if isinstance(trig, (dict, list)) else {trig}
    if "pull_request_target" in triggers:
        out.append(Finding("error", "WF_PR_TARGET", "pull_request_target está prohibido", str(path)))
    perms = doc.get("permissions")
    if perms is None:
        out.append(Finding("error", "WF_PERMISSIONS", "Falta 'permissions' a nivel de workflow", str(path)))
    elif perms == "write-all":
        out.append(Finding("error", "WF_WRITE_ALL", "permissions: write-all está prohibido", str(path)))
    for job_id, job, step in _walk_steps(doc):
        uses = step.get("uses")
        if uses:
            uses = str(uses)
            if uses.startswith("./"):
                pass
            elif uses.startswith("docker://"):
                if not DOCKER_DIGEST.match(uses):
                    out.append(Finding("error", "WF_DOCKER_UNPINNED", f"{job_id}: {uses} sin digest sha256",
                                       str(path)))
            elif not SHA_REF.match(uses):
                out.append(Finding("error", "WF_UNPINNED", f"{job_id}: '{uses}' no está fijada por commit",
                                   str(path)))
        run = step.get("run")
        if run:
            if INJECTION.search(run):
                out.append(Finding("error", "WF_INJECTION",
                                   f"{job_id}: interpolación de datos del evento dentro de run; usa env:",
                                   str(path)))
            if "releases/download" in run and "sha256sum" not in run:
                out.append(Finding("error", "WF_UNVERIFIED_DOWNLOAD",
                                   f"{job_id}: descarga de binario sin verificación sha256sum", str(path)))
            if re.search(r"\bpip3? install\b", run) and "--require-hashes" not in run:
                out.append(Finding("warning", "WF_PIP_NO_HASHES",
                                   f"{job_id}: pip install sin --require-hashes", str(path)))
            if re.search(r"curl[^|\n]*\|\s*(ba)?sh", run):
                out.append(Finding("error", "WF_CURL_PIPE_SH", f"{job_id}: curl | sh está prohibido", str(path)))
        env = job.get("environment")
        env_name = env.get("name") if isinstance(env, dict) else env
        if env_name == "production":
            cond = str(job.get("if", ""))
            if "refs/tags/v" not in cond:
                out.append(Finding("error", "WF_PROD_NOT_TAG",
                                   f"{job_id}: usa production sin condición de etiqueta v*", str(path)))
    return out


def check_dir(directory: pathlib.Path) -> list[Finding]:
    files = sorted(list(directory.glob("*.yml")) + list(directory.glob("*.yaml")))
    if not files:
        return [Finding("warning", "WF_NONE", "No hay workflows", str(directory))]
    out: list[Finding] = []
    for f in files:
        out += check_file(f)
    return out
