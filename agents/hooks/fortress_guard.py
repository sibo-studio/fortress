#!/usr/bin/env python3
"""FORTRESS guard: hook PreToolUse de Claude Code (solo biblioteca estándar).

Se ejecuta antes de cada herramienta y decide de forma determinista:
  - deny  -> exit 2, el motivo va por stderr y Claude lo ve. La acción no ocurre.
  - ask   -> JSON con permissionDecision "ask": la persona confirma en pantalla.
  - nada  -> exit 0 sin salida: sigue el flujo normal de permisos.

No depende de que el modelo obedezca. Protege:
  1. Archivos de secretos (lectura y escritura).
  2. Rutas protegidas (solo una persona las cambia, por PR).
  3. Comandos peligrosos: publicar, fusionar, etiquetar, forzar push, saltar hooks,
     exfiltrar por red, borrar en masa, ejecutar código ofuscado.
  4. Instalación de dependencias (requiere confirmación humana).
Registra cada decisión (sin el contenido del comando) en .claude/fortress-guard.log.
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import json
import os
import pathlib
import re
import shlex
import sys

# ------------------------------------------------------------------ reglas de rutas

SECRET_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*",
    "credentials.json", "service-account*.json", ".npmrc", ".netrc", "*.tfvars",
)
SECRET_ALLOW = (".env.example",)
SECRET_DIRS = (".ssh", ".aws", ".gnupg", ".config/gh", ".vercel", ".supabase")

PROTECTED_PREFIXES = (
    ".github/", ".claude/", ".fortress/exceptions.yaml", ".fortress/vendors.yaml",
    ".fortress/fortress.lock", ".fortress/semgrep/", "CLAUDE.md", "lefthook.yml", "src/lib/security/", "vercel.json",
    "pnpm-workspace.yaml", "security/", "osv-scanner.toml", ".gitleaks.toml", "SECURITY.md",
)

READ_TOOLS = {"Read", "Grep", "Glob", "NotebookRead"}
WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}

# ------------------------------------------------------------------ reglas de comandos

DENY_COMMANDS = {
    "curl": "Red saliente desde el agente (posible exfiltración)",
    "wget": "Red saliente desde el agente (posible exfiltración)",
    "nc": "Red saliente desde el agente", "ncat": "Red saliente desde el agente",
    "netcat": "Red saliente desde el agente", "telnet": "Red saliente desde el agente",
    "ssh": "Conexión remota", "scp": "Copia remota", "sftp": "Copia remota",
    "rsync": "Copia remota", "ftp": "Copia remota",
    "sudo": "Privilegios elevados", "su": "Privilegios elevados", "doas": "Privilegios elevados",
    "printenv": "Volcar variables de entorno puede exponer secretos",
    "mkfs": "Destructivo", "dd": "Destructivo", "shred": "Destructivo",
    "eval": "Ejecución de código construido en tiempo de ejecución",
    "npm": "Solo pnpm está permitido (POL-06)", "npx": "Solo pnpm está permitido (POL-06)",
    "yarn": "Solo pnpm está permitido (POL-06)", "bun": "Solo pnpm está permitido (POL-06)",
}
SECRET_TOKEN = re.compile(
    r"(^|[\s/'\"=])(\.env(?!\.example)(\.[\w.-]+)?|[\w.-]+\.pem|[\w.-]+\.key|id_rsa\w*|id_ed25519\w*|\.npmrc|\.netrc)\b"
)
SHELL_WRITE_OPS = re.compile(r"(>>?|\btee\b|\bsed\s+-i|\bmv\b|\bcp\b|\brm\b|\btruncate\b|\bchmod\b|\bln\b)")
SEPARATORS = re.compile(r"\|\||&&|;|\||\n|\$\(|`")


class Decision(Exception):
    def __init__(self, kind: str, rule: str, reason: str):
        super().__init__(reason)
        self.kind, self.rule, self.reason = kind, rule, reason


def deny(rule: str, reason: str):
    raise Decision("deny", rule, reason)


def ask(rule: str, reason: str):
    raise Decision("ask", rule, reason)


# ------------------------------------------------------------------ utilidades


def project_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()).resolve()


def rel_to_project(raw: str, cwd: pathlib.Path) -> tuple[str | None, pathlib.Path]:
    p = pathlib.Path(os.path.expanduser(raw))
    if not p.is_absolute():
        p = cwd / p
    p = pathlib.Path(os.path.normpath(p))
    try:
        return p.relative_to(project_dir()).as_posix(), p
    except ValueError:
        return None, p


def is_secret_path(path: pathlib.Path) -> bool:
    name = path.name
    if name in SECRET_ALLOW:
        return False
    if any(fnmatch.fnmatch(name, g) for g in SECRET_GLOBS):
        return True
    posix = path.as_posix()
    return any(f"/{d}/" in posix + "/" for d in SECRET_DIRS)


def is_protected(rel: str | None) -> bool:
    if rel is None:
        return False
    return any(rel == p.rstrip("/") or rel.startswith(p) for p in PROTECTED_PREFIXES)


# ------------------------------------------------------------------ herramientas de archivos


def check_file_tool(tool: str, ti: dict, cwd: pathlib.Path) -> None:
    raw = ti.get("file_path") or ti.get("path") or ti.get("notebook_path")
    pattern = ti.get("pattern") if tool == "Glob" else None
    if tool == "Grep" and not raw:
        raw = "."
    if pattern and any(t in pattern for t in (".env", ".pem", "id_rsa")) and ".env.example" not in pattern:
        deny("SECRET_GLOB", f"Buscar archivos de secretos está bloqueado ({pattern})")
    if not raw:
        return
    rel, abs_path = rel_to_project(raw, cwd)
    if is_secret_path(abs_path):
        deny("SECRET_FILE", f"Acceso a archivo de secretos bloqueado: {abs_path.name} (POL-05)")
    if tool in WRITE_TOOLS:
        if rel is None:
            deny("WRITE_OUTSIDE", "Escritura fuera del proyecto bloqueada")
        if is_protected(rel):
            deny("PROTECTED_PATH",
                 f"{rel} es una ruta protegida: solo una persona la cambia, por pull request (POL-12)")


# ------------------------------------------------------------------ Bash


def segments(command: str) -> list[list[str]]:
    out = []
    for part in SEPARATORS.split(command):
        part = part.strip()
        if not part:
            continue
        try:
            toks = shlex.split(part, posix=True)
        except ValueError:
            deny("UNPARSEABLE", "Comando que no se puede analizar con seguridad")
        while toks and re.match(r"^\w+=", toks[0]):  # VAR=valor cmd
            toks = toks[1:]
        if toks:
            out.append(toks)
    return out


def check_git(t: list[str]) -> None:
    args = t[1:]
    sub = next((a for a in args if not a.startswith("-")), "")
    joined = " ".join(args)
    if "--no-verify" in args or (sub == "commit" and "-n" in args):
        deny("GIT_NO_VERIFY", "Saltar los hooks de git está prohibido")
    if sub == "push":
        if any(a in ("-f", "--force", "--force-with-lease", "--mirror", "--delete", "-d") for a in args) \
                or any(a.startswith("--force") or a.startswith("+") for a in args):
            deny("GIT_FORCE_PUSH", "Push forzado o borrado de ramas bloqueado")
        if re.search(r"(^|\s|:)(main|master)(\s|$)", joined) or "--tags" in args or re.search(r"\sv\d", " " + joined):
            deny("GIT_PUSH_PROTECTED", "Push a main o de etiquetas: solo por PR o por una persona")
    if sub == "tag" and len([a for a in args if not a.startswith("-")]) > 1:
        deny("GIT_TAG", "Crear etiquetas de versión es la aprobación humana de publicar (ADR-0004)")
    if sub in ("filter-branch", "filter-repo"):
        deny("GIT_REWRITE", "Reescribir el historial requiere a una persona (IR-01)")
    if sub == "reset" and "--hard" in args:
        deny("GIT_RESET_HARD", "git reset --hard es destructivo")
    if sub == "clean" and any(a.startswith("-") and "f" in a for a in args):
        deny("GIT_CLEAN", "git clean -f es destructivo")
    if sub == "config" and ("core.hooksPath" in joined or "--global" in args or "--system" in args):
        deny("GIT_CONFIG", "Cambiar la configuración global o de hooks de git está bloqueado")
    if sub == "checkout" and "--" in args and "." in args:
        ask("GIT_DISCARD", "Descartar cambios locales: confirma que es intencional")


def check_gh(t: list[str]) -> None:
    args = t[1:]
    joined = " ".join(args)
    if args[:2] in (["pr", "merge"], ["pr", "review"]) or args[:1] in (["release"], ["secret"], ["variable"]):
        deny("GH_WRITE", f"gh {' '.join(args[:2])}: fusionar, aprobar, publicar o tocar secretos es humano")
    if args[:2] in (["workflow", "run"], ["repo", "delete"], ["repo", "edit"], ["ruleset", "create"]):
        deny("GH_WRITE", f"gh {' '.join(args[:2])} bloqueado para agentes")
    if args[:1] == ["api"] and re.search(r"(-X|--method)\s*(POST|PUT|PATCH|DELETE)", joined, re.I):
        deny("GH_API_WRITE", "gh api con métodos de escritura bloqueado")
    if args[:1] == ["api"] and re.search(r"(^|\s)(-f|-F|--field|--raw-field|--input)\b", joined):
        deny("GH_API_WRITE", "gh api con campos implica escritura; bloqueado")


def check_pnpm(t: list[str]) -> None:
    sub = t[1] if len(t) > 1 else ""
    if sub in ("add", "update", "up", "upgrade", "remove", "rm", "dlx", "link", "patch-commit", "approve-builds"):
        ask("PNPM_DEPS", f"pnpm {sub} cambia dependencias: requiere confirmación humana (POL-06)")
    if sub in ("install", "i") and "--frozen-lockfile" not in t and len(t) > 2:
        ask("PNPM_DEPS", "pnpm install con argumentos cambia dependencias: confirma")
    if sub == "publish":
        deny("PNPM_PUBLISH", "Publicar paquetes está bloqueado")


def check_platform_clis(t: list[str]) -> None:
    cmd = t[0]
    args = t[1:]
    if cmd == "vercel":
        if not args or args[0] in ("deploy", "--prod", "promote", "rollback", "env", "secrets", "domains",
                                   "dns", "certs", "remove", "rm", "alias", "link", "pull"):
            deny("VERCEL_WRITE", "Publicar o leer variables de Vercel desde el agente está bloqueado (POL-11)")
        if "--prod" in args:
            deny("VERCEL_PROD", "Producción solo desde fortress-release")
    if cmd == "supabase":
        if args[:2] in (["db", "push"], ["db", "reset"], ["link"]) or args[:1] in (["link"], ["secrets"]):
            deny("SUPABASE_WRITE", "Cambios en Supabase remoto desde el agente están bloqueados")
    if cmd in ("wrangler", "flarectl"):
        deny("CLOUDFLARE_WRITE", "Cambios en Cloudflare pasan por la skill de Cloudflare y aprobación humana")


def check_rm(t: list[str], cwd: pathlib.Path) -> None:
    flags = "".join(a[1:] for a in t[1:] if a.startswith("-") and not a.startswith("--"))
    recursive = "r" in flags.lower() or "--recursive" in t
    targets = [a for a in t[1:] if not a.startswith("-")]
    for tgt in targets:
        if tgt in ("/", "~", "*", ".", "..") or tgt.startswith("~") or tgt.startswith("/") and recursive:
            deny("RM_DANGEROUS", f"rm sobre '{tgt}' bloqueado")
        rel, _ = rel_to_project(tgt, cwd)
        if rel is None:
            deny("RM_OUTSIDE", "Borrar fuera del proyecto está bloqueado")
        if rel == ".git" or rel.startswith(".git/"):
            deny("RM_GIT", "Borrar .git está bloqueado")
    if recursive and not targets:
        deny("RM_DANGEROUS", "rm recursivo sin destino explícito")


def check_bash(command: str, cwd: pathlib.Path) -> None:
    if re.search(r"base64\s+(-d|--decode).*\|\s*(ba|z)?sh|\|\s*(ba|z)?sh\b|\bsh\s+-c\b|\bbash\s+-c\b", command):
        deny("OBFUSCATED_EXEC", "Ejecutar código por tubería o sh -c está bloqueado")
    if SECRET_TOKEN.search(command):
        deny("SECRET_IN_COMMAND", "El comando toca un archivo de secretos (POL-05)")
    # Escrituras de shell sobre rutas protegidas (evita saltarse el bloqueo de Edit/Write).
    if SHELL_WRITE_OPS.search(command):
        for tok in re.findall(r"[\w./-]+", command):
            rel, _ = rel_to_project(tok, cwd)
            if is_protected(rel) and not tok.startswith("-"):
                deny("PROTECTED_PATH_SHELL", f"Modificar {rel} por shell está bloqueado (ruta protegida)")
    for t in segments(command):
        cmd = os.path.basename(t[0])
        if cmd == "env" and (len(t) == 1 or all(a.startswith("-") for a in t[1:])):
            deny("ENV_DUMP", "Volcar el entorno puede exponer secretos")
        if cmd in DENY_COMMANDS:
            deny(f"CMD_{cmd.upper()}", f"{cmd}: {DENY_COMMANDS[cmd]}")
        if cmd in ("python", "python3", "node") and any(a in ("-c", "-e", "--eval") for a in t[1:]):
            joined = " ".join(t)
            if re.search(r"urllib|requests|http\.client|socket|fetch\(|https?://", joined):
                deny("INLINE_NETWORK", "Código en línea con acceso a red bloqueado")
        if cmd == "git":
            check_git(t)
        elif cmd == "gh":
            check_gh(t)
        elif cmd == "pnpm":
            check_pnpm(t)
        elif cmd in ("vercel", "supabase", "wrangler", "flarectl"):
            check_platform_clis(t)
        elif cmd == "rm":
            check_rm(t, cwd)
        elif cmd == "chmod" and "777" in t:
            deny("CHMOD_777", "Permisos 777 bloqueados")
        elif cmd in ("lefthook",) and len(t) > 1 and t[1] == "uninstall":
            deny("HOOKS_OFF", "Desinstalar los hooks de seguridad está bloqueado")


# ------------------------------------------------------------------ restricciones por agente
# Cada subagente invoca el hook con --role en su propio frontmatter. Las reglas generales
# siguen aplicando; el rol solo agrega restricciones, nunca quita.

ROLE_WRITE_SCOPE = {
    "architect": ("docs/threat-model", "docs/adr/", ".fortress/profile.yaml"),
    "developer": ("src/", "tests/", "public/", "messages/"),
    "reviewer": (),
    "tester": ("tests/",),
    "auditor": ("docs/evidence/",),
}
READONLY_BASH = (
    r"^git (status|diff|log|show|blame|ls-files|rev-parse)\b",
    r"^(ls|pwd|wc|head|tail|cat|grep|rg|find|tree|sort|uniq|jq)\b",
    r"^semgrep (scan|--test|--config)\b",
    r"^gitleaks (detect|git|dir)\b",
    r"^osv-scanner (scan|--lockfile)\b",
    r"^pnpm (lint|typecheck|test|audit)\b",
    r"^python3 -m tools\.fortress (check-|validate-|coverage|verify-evidence)",
    r"^gh (pr (view|diff|checks|list)|run (view|list)|api repos/[\w./-]+$)",
)
TESTER_BASH = READONLY_BASH + (
    r"^pnpm (exec playwright|build|start|dev)\b",
    r"^docker run .*zaproxy.* -t https?://(localhost|127\.0\.0\.1|[\w-]+\.vercel\.app)\b",
)
ROLE_BASH = {"reviewer": READONLY_BASH, "auditor": READONLY_BASH, "tester": TESTER_BASH}


def check_role(role: str, tool: str, ti: dict, cwd: pathlib.Path) -> None:
    if role not in ROLE_WRITE_SCOPE:
        deny("ROLE_UNKNOWN", f"Rol de agente desconocido: {role}")
    if tool in WRITE_TOOLS:
        raw = ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or ""
        rel, _ = rel_to_project(raw, cwd)
        scope = ROLE_WRITE_SCOPE[role]
        if rel is None or not any(rel.startswith(s) for s in scope):
            deny("ROLE_WRITE_SCOPE", f"El agente '{role}' solo puede escribir en {list(scope) or 'ningún lugar'}")
    if tool == "Bash" and role in ROLE_BASH:
        for t in segments(str(ti.get("command", ""))):
            line = " ".join(t)
            if not any(re.match(p, line) for p in ROLE_BASH[role]):
                deny("ROLE_BASH", f"El agente '{role}' solo ejecuta comandos de su lista permitida: {t[0]}")


# ------------------------------------------------------------------ principal


def decide(event: dict, role: str | None = None) -> Decision | None:
    tool = event.get("tool_name", "")
    ti = event.get("tool_input") or {}
    cwd = pathlib.Path(event.get("cwd") or project_dir())
    try:
        if role:
            check_role(role, tool, ti, cwd)
        if tool == "Bash":
            check_bash(str(ti.get("command", "")), cwd)
        elif tool in READ_TOOLS | WRITE_TOOLS:
            check_file_tool(tool, ti, cwd)
        elif tool == "WebFetch":
            url = str(ti.get("url", ""))
            if re.search(r"[?&](token|key|secret|password)=", url, re.I):
                deny("WEBFETCH_SECRET", "URL con un secreto en la consulta")
    except Decision as d:
        return d
    return None


def log(event: dict, d: Decision | None) -> None:
    try:
        path = project_dir() / ".claude" / "fortress-guard.log"
        entry = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                 "tool": event.get("tool_name"), "decision": d.kind if d else "pass",
                 "rule": d.rule if d else None}
        if d:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        print("FORTRESS guard: entrada inválida; se bloquea por seguridad", file=sys.stderr)
        return 2
    role = None
    if "--role" in sys.argv:
        idx = sys.argv.index("--role")
        role = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "?"
    d = decide(event, role)
    log(event, d)
    if d is None:
        return 0
    if d.kind == "deny":
        print(f"FORTRESS [{d.rule}] {d.reason}", file=sys.stderr)
        return 2
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                             "permissionDecisionReason": f"FORTRESS [{d.rule}] {d.reason}"}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
