"""`fortress init`: crea un proyecto nuevo a partir de la plantilla y los agentes."""
from __future__ import annotations

import datetime as dt
import pathlib
import re
import shutil

import yaml

from .common import FRAMEWORK_ROOT

TEMPLATE = FRAMEWORK_ROOT / "templates/nextjs-app"
AGENTS = FRAMEWORK_ROOT / "agents"
RULES = FRAMEWORK_ROOT / "security/semgrep/rules"
TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".json", ".ts", ".tsx", ".mjs", ".txt", ""}
SHA = re.compile(r"^[0-9a-f]{40}$")
GITHUB_HANDLE = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(/[A-Za-z0-9._-]+)?$")


def framework_version() -> str:
    return (FRAMEWORK_ROOT / "VERSION").read_text(encoding="utf-8").strip()


def init(dest: pathlib.Path, *, project_id: str, name: str, owner: str, today: dt.date,
         fortress_repo: str = "CAMBIAR/fortress", fortress_sha: str = "0" * 40,
         codeowner: str = "@CAMBIAR") -> None:
    if dest.exists() and any(dest.iterdir()):
        raise FileExistsError(f"{dest} no está vacío; FORTRESS no sobrescribe proyectos existentes")
    if not SHA.match(fortress_sha):
        raise ValueError("fortress_sha debe ser un commit de 40 caracteres hexadecimales")
    if not GITHUB_HANDLE.match(codeowner):
        raise ValueError("codeowner debe ser @usuario o @organizacion/equipo")
    shutil.copytree(TEMPLATE, dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("node_modules", ".next", "*.tsbuildinfo"))

    claude = dest / ".claude"
    (claude / "agents").mkdir(parents=True, exist_ok=True)
    (claude / "hooks").mkdir(parents=True, exist_ok=True)
    for f in sorted((AGENTS / "agents").glob("*.md")):
        shutil.copyfile(f, claude / "agents" / f.name)
    shutil.copyfile(AGENTS / "hooks/fortress_guard.py", claude / "hooks/fortress_guard.py")
    shutil.copyfile(AGENTS / "settings.json.tmpl", claude / "settings.json")
    shutil.copyfile(AGENTS / "CLAUDE.md.tmpl", dest / "CLAUDE.md")

    semgrep = dest / ".fortress/semgrep"
    semgrep.mkdir(parents=True, exist_ok=True)
    for f in sorted(RULES.glob("*.yml")):
        shutil.copyfile(f, semgrep / f.name)

    version = framework_version()
    values = {
        "{{PROJECT_NAME}}": name,
        "{{FORTRESS_REPO}}": fortress_repo,
        "{{FORTRESS_SHA}}": fortress_sha,
        "{{FORTRESS_VERSION}}": version,
        "{{CODEOWNER}}": codeowner,
    }
    for path in dest.rglob("*"):
        if path.is_file() and path.suffix in TEXT_SUFFIXES:
            text = path.read_text(encoding="utf-8")
            new = text
            for k, v in values.items():
                new = new.replace(k, v)
            if new != text:
                path.write_text(new, encoding="utf-8")

    fortress = dest / ".fortress"
    lock = {"framework": "fortress", "version": version, "repository": fortress_repo,
            "commit": fortress_sha, "initialized": today.isoformat()}
    (fortress / "fortress.lock").write_text(yaml.safe_dump(lock, sort_keys=False), encoding="utf-8")
    profile_path = fortress / "profile.yaml"
    profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    profile["project"].update({"id": project_id, "name": name, "owner": owner})
    profile_path.write_text("# Perfil del proyecto (POL-15). Revísalo con el security-architect.\n"
                            + yaml.safe_dump(profile, sort_keys=False, allow_unicode=True), encoding="utf-8")
