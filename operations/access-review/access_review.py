#!/usr/bin/env python3
"""Revisión trimestral de accesos a la organización de GitHub (POL-13, FTR-IAM-001/002/003).

Solo lectura. Usa la CLI `gh` con un token que tenga permiso de lectura de miembros de la
organización (por ejemplo una GitHub App o un token fino con "Members: read").

Uso:  python3 access_review.py ORGANIZACION [--out informe.md]
Sale con código 1 si encuentra incumplimientos (menos de 2 propietarios o miembros sin 2FA).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys


def gh_api(path: str) -> list | dict:
    out = subprocess.run(["gh", "api", "--paginate", path], capture_output=True, text=True, check=True)
    text = out.stdout.strip()
    # --paginate concatena arreglos JSON; se unen en uno.
    if text.startswith("[") and "][" in text:
        text = "[" + text[1:-1].replace("][", ",") + "]"
    return json.loads(text or "[]")


def collect(org: str) -> dict:
    return {
        "owners": [m["login"] for m in gh_api(f"orgs/{org}/members?role=admin")],
        "members": [m["login"] for m in gh_api(f"orgs/{org}/members")],
        "no_2fa": [m["login"] for m in gh_api(f"orgs/{org}/members?filter=2fa_disabled")],
        "outside": [m["login"] for m in gh_api(f"orgs/{org}/outside_collaborators")],
    }


def evaluate(data: dict) -> list[str]:
    problems = []
    if len(set(data["owners"])) < 2:
        problems.append(f"Solo {len(set(data['owners']))} propietario(s); POL-13 exige 2 personas distintas")
    if data["no_2fa"]:
        problems.append(f"Miembros sin 2FA: {', '.join(sorted(data['no_2fa']))}")
    return problems


def render(org: str, data: dict, problems: list[str], today: dt.date) -> str:
    lines = [f"# Revisión de accesos — {org} — {today.isoformat()}", "",
             f"- Propietarios: {', '.join(sorted(data['owners'])) or '—'}",
             f"- Miembros: {len(data['members'])}",
             f"- Colaboradores externos: {', '.join(sorted(data['outside'])) or 'ninguno'}",
             f"- Sin 2FA: {', '.join(sorted(data['no_2fa'])) or 'ninguno'}", "",
             "## Incumplimientos", ""]
    lines += [f"- {p}" for p in problems] or ["- Ninguno detectado automáticamente."]
    lines += ["", "## Revisión manual (marcar al completar)", "",
              "- [ ] Cada miembro sigue necesitando acceso y con el rol mínimo",
              "- [ ] Los propietarios usan llave FIDO2 y no SMS",
              "- [ ] Tokens finos con caducidad; ningún token clásico sin caducidad",
              "- [ ] Apps de GitHub instaladas: todas necesarias y con permisos mínimos",
              "- [ ] Accesos en Vercel, Supabase, Cloudflare, correo y registrador revisados", "",
              "Revisado por: ______  Fecha: ______"]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("org")
    ap.add_argument("--out")
    a = ap.parse_args()
    data = collect(a.org)
    problems = evaluate(data)
    text = render(a.org, data, problems, dt.date.today())
    if a.out:
        open(a.out, "w", encoding="utf-8").write(text)
    sys.stdout.write(text)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
