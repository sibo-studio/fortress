"""Genera `fortress-testbed`: un proyecto creado con la plantilla y luego saboteado a propósito.

Cada falla sembrada corresponde a un control. El criterio de las Etapas 3 y 4 es que FORTRESS
detecte el 100 % de ellas (ver expected.yaml). El testbed se genera en un directorio temporal en
cada ejecución, así ningún secreto falso queda versionado (ni activa la protección de GitHub).

Uso:  python3 testbed/seed.py DESTINO
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.fortress.init import init  # noqa: E402

FAKE_SHA = "a" * 40


def w(dest: pathlib.Path, rel: str, text: str) -> None:
    p = dest / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def fake_token() -> str:
    # Token con formato de GitHub, armado en tiempo de ejecución; no es real ni válido.
    # Se arma con join para que el compilador no pliegue la cadena completa dentro del .pyc.
    return "_".join(["ghp", "Zx9" * 12])


def seed(dest: pathlib.Path, today: dt.date = dt.date(2026, 12, 3)) -> None:
    init(dest, project_id="testbed", name="Testbed", owner="FORTRESS", today=today,
         fortress_repo="sibo-studio/fortress", fortress_sha=FAKE_SHA, codeowner="@sibo-studio")

    # ---------------- código vulnerable (Semgrep, puerta 2)
    w(dest, "src/server/actions/admin.ts", '''"use server";
declare const db: { remove(id: string): Promise<void> };
export async function removeUser(id: string) {
  await db.remove(id);
}
''')
    w(dest, "src/app/api/users/route.ts", '''export async function DELETE(req: Request) {
  return new Response(null, { status: 204 });
}
''')
    w(dest, "src/app/unsafe/page.tsx", '''declare const cmsHtml: string;
export default function Page() {
  return <div dangerouslySetInnerHTML={{ __html: cmsHtml }} />;
}
''')
    w(dest, "src/lib/legacy.ts", '''import { exec } from "node:child_process";
declare const pool: { query(sql: string): Promise<unknown> };
declare const session: { user: string };
export function legacy(input: string, id: string, jwt: string, branch: string) {
  eval(input);
  localStorage.setItem("auth_token", jwt);
  pool.query("SELECT * FROM users WHERE id = " + id);
  exec(`git checkout ${branch}`);
  console.log("debug", session);
}
''')

    # ---------------- secretos (puerta 1)
    w(dest, ".env.example", "APP_URL=https://produccion.ejemplo.com\nCONTACT_INBOX=\n")
    w(dest, ".env.local", f"GITHUB_TOKEN={fake_token()}\n")

    # ---------------- dependencias (POL-06)
    pkg = json.loads((dest / "package.json").read_text())
    pkg["packageManager"] = "npm@10.9.0"
    pkg["dependencies"]["left-pad"] = "^1.3.0"
    (dest / "package.json").write_text(json.dumps(pkg, indent=2))
    w(dest, "package-lock.json", "{}\n")
    w(dest, "pnpm-workspace.yaml", "minimumReleaseAge: 0\nstrictDepBuilds: false\n")

    # ---------------- ambientes y revisión (POL-11, POL-12)
    w(dest, "vercel.json", json.dumps({"git": {"deploymentEnabled": {"main": True}}}))
    co = (dest / ".github/CODEOWNERS").read_text().replace("/src/lib/security/      @sibo-studio\n", "")
    w(dest, ".github/CODEOWNERS", co)

    # ---------------- workflows inseguros (puerta 7)
    w(dest, ".github/workflows/inseguro.yml", '''name: inseguro
on: [pull_request_target]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
      - run: curl -sSL https://example.com/install.sh | bash
      - run: curl -L -o tool https://github.com/x/y/releases/download/v1/tool
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - run: echo deploy
''')

    # ---------------- datos y perfil (POL-15)
    w(dest, ".fortress/profile.yaml", '''project: {id: testbed, name: Testbed, owner: FORTRESS}
hosting: vercel
features: [database, quantum]
data:
  - {name: correos, class: SECRETO}
  - {name: tarjetas, class: RESTRICTED}
asvs: {level: 2}
threat_model: docs/threat-model.md
''')

    # ---------------- excepciones (puerta 8)
    w(dest, ".fortress/exceptions.yaml", '''exceptions:
  - id: EXC-VENCIDA
    finding: {tool: osv, id: GHSA-aaaa-bbbb-cccc}
    severity: medium
    reason: prueba
    risk_accepted: prueba
    owner: Justin
    approvals: [{by: Justin, role: security-lead, date: 2026-08-01}]
    expires: 2026-10-01
  - id: EXC-RENOVADA-3
    finding: {tool: semgrep, id: fortress-no-eval}
    severity: low
    reason: prueba
    risk_accepted: prueba
    owner: Justin
    approvals: [{by: Justin, role: security-lead, date: 2026-06-01}]
    expires: 2027-02-01
    renewals:
      - {date: 2026-08-25, by: Justin, reason: r1, previous_expires: 2026-08-30, expires: 2026-11-20}
      - {date: 2026-11-15, by: Justin, reason: r2, previous_expires: 2026-11-20, expires: 2026-12-10}
      - {date: 2026-12-01, by: Justin, reason: r3, previous_expires: 2026-12-10, expires: 2027-02-01}
  - id: EXC-LARGA
    finding: {tool: osv, id: GHSA-dddd-eeee-ffff}
    severity: low
    reason: prueba
    risk_accepted: prueba
    owner: Justin
    approvals: [{by: Justin, role: security-lead, date: 2026-11-01}]
    expires: 2027-06-01
  - id: EXC-ALTA-SIN-DUENO
    finding: {tool: osv, id: GHSA-gggg-hhhh-iiii}
    severity: high
    reason: prueba
    risk_accepted: prueba
    owner: Justin
    approvals: [{by: Justin, role: security-lead, date: 2026-11-20}]
    expires: 2026-12-20
''')

    # ---------------- proveedores (POL-16)
    w(dest, ".fortress/vendors.yaml", '''vendors:
  - name: ProveedorIncompleto
    purpose: correo
    data_classes: [CONFIDENTIAL]
    status: approved
    review: {date: 2026-11-01, by: Justin}
  - name: ProveedorViejo
    purpose: analítica
    data_classes: [INTERNAL]
    status: approved
    review:
      date: 2025-01-10
      by: Justin
      certifications: [SOC2]
      incidents_reviewed: true
      auth: {mfa: true, scoped_tokens: true}
      data_region: us
      dpa: true
      exit_plan: exportar CSV
''')

    # ---------------- versión del framework (puerta 7)
    w(dest, ".fortress/fortress.lock", "framework: fortress\nversion: 0.9.0\n")

    subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
    subprocess.run(["git", "add", "-A"], cwd=dest, check=True)
    # Forzar el versionado del .env.local: es justo la falla que se quiere detectar.
    subprocess.run(["git", "add", "-f", ".env.local"], cwd=dest, check=True)


if __name__ == "__main__":
    seed(pathlib.Path(sys.argv[1]))
    print(f"Testbed generado en {sys.argv[1]}")
