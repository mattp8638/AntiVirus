#!/usr/bin/env python3
"""Export every script in Fenrir's script library to this folder, one file per script, outside the product build.

Fenrir's script library has two sources, and those stay the source of truth (edit them, not the copies here):

- built-in scripts: ``cloud/fenrir_cloud/rmm_library.py`` (``SCRIPTS``)
- community catalogue scripts: ``catalogue/scripts/windows/*.ps1`` and ``catalogue/scripts/unix/*.sh``, loaded the
  same way Fenrir loads them (only files whose checksum matches ``catalogue/MANIFEST.sha256``)

Run from anywhere:  python3 script-library/export.py
It rewrites ``windows/``, ``linux-macos/`` and ``README.md`` here. ``--check`` reports, without writing, whether the
folder is out of date (exit code 1).

Each exported script runs on its own: Fenrir normally sets a script's parameters as variables before the script
starts, so the copies here gain a short block that uses each parameter's default when no value was set. With a value
already set (as Fenrir does), the block changes nothing.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO / "cloud"))

from fenrir_cloud import catalogue, rmm_library  # noqa: E402

FOLDERS = {"powershell": "windows", "bash": "linux-macos"}
EXT = {"powershell": ".ps1", "bash": ".sh"}
HEADER_RE = re.compile(r"^#\s*([a-z]+):")


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "script"


def category_path(category: str) -> Path:
    """'Security' -> security; 'Windows / Patching and updates / Action' -> patching-and-updates/action (the
    platform is already the top folder)."""
    parts = [p.strip() for p in category.split("/") if p.strip()]
    if len(parts) > 1 and parts[0].lower() in {"windows", "linux", "macos", "unix"}:
        parts = parts[1:]
    return Path(*[slug(p) for p in parts]) if parts else Path("other")


def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _sh_quote(value: str) -> str:
    return "'" + str(value).replace("'", "'\\''") + "'"


def defaults_block(language: str, params: list[dict]) -> str:
    if not params:
        return ""
    lines = ["# Parameter defaults when run outside Fenrir (Fenrir sets these variables itself)."]
    for p in params:
        name, default = p["name"], p.get("default", "")
        if language == "powershell":
            lines.append(f"if ($null -eq ${name}) {{ ${name} = {_ps_quote(default)} }}")
        else:
            lines.append(f"[ -n \"${{{name}+x}}\" ] || {name}={_sh_quote(default)}")
    return "\n".join(lines) + "\n"


def header(item: dict, source: str) -> str:
    lines = []
    if item["language"] == "bash":
        lines.append("#!/bin/sh" if not item["body"].startswith("#!") else item["body"].splitlines()[0])
    lines += [f"# name: {item['name']}", f"# description: {item.get('description', '')}",
              f"# category: {item.get('category', '')}", f"# platforms: {', '.join(item['platforms'])}"]
    if item.get("timeout_seconds"):
        lines.append(f"# timeout: {item['timeout_seconds']}")
    for p in item.get("parameters") or []:
        lines.append(f"# param: {p['name']} | {p.get('label', p['name'])} | {p.get('type', 'string')} | "
                     f"{p.get('default', '')} | {'required' if p.get('required') else 'optional'}")
    lines.append(f"# source: {source}. This is an exported copy: edit the source, then run script-library/export.py.")
    return "\n".join(lines) + "\n"


def body_without_header(item: dict) -> str:
    """The script body with any shebang and leading '# key: value' header lines removed (they are rewritten)."""
    lines = item["body"].splitlines()
    i = 0
    if lines and lines[0].startswith("#!"):
        i = 1
    while i < len(lines) and (HEADER_RE.match(lines[i]) or lines[i].startswith("# Fenrir community script library")):
        i += 1
    return "\n".join(lines[i:]).rstrip("\n") + "\n"


def collect() -> list[dict]:
    items = []
    for s in rmm_library.SCRIPTS:
        items.append({**s, "parameters": s.get("parameters", []), "source": "cloud/fenrir_cloud/rmm_library.py (built-in script)",
                      "kind": "Built-in"})
    for s in catalogue.load_scripts():
        folder = "windows" if s["language"] == "powershell" else "unix"
        matches = [p for p in sorted((REPO / "catalogue" / "scripts" / folder).glob("*" + EXT[s["language"]]))
                   if p.read_text() == s["body"]]
        src = f"catalogue/scripts/{folder}/{matches[0].name}" if matches else "catalogue/scripts"
        items.append({**s, "source": src, "kind": "Community catalogue"})
    return items


def render(items: list[dict], out: Path) -> None:
    rows: dict[str, list[tuple[str, str, str, str]]] = {"windows": [], "linux-macos": []}
    used: set[str] = set()
    for item in sorted(items, key=lambda x: (FOLDERS[x["language"]], x.get("category", ""), x["name"].lower())):
        folder = FOLDERS[item["language"]]
        category = item.get("category") or "Other"
        rel = Path(folder) / category_path(category) / (slug(item["name"]) + EXT[item["language"]])
        n = 2
        while str(rel) in used:  # two scripts with the same name in one category
            rel = rel.with_name(f"{slug(item['name'])}-{n}{EXT[item['language']]}")
            n += 1
        used.add(str(rel))
        text = header(item, item["source"]) + defaults_block(item["language"], item.get("parameters") or []) + \
            body_without_header(item)
        path = out / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, newline="\n")
        rows[folder].append((category, item["name"], str(rel), item["kind"]))
    total = len(items)
    readme = [
        "# Fenrir script library (exported copies)",
        "",
        f"Every script in Fenrir's script library, one file per script: {total} in all "
        f"({len(rows['windows'])} PowerShell for Windows, {len(rows['linux-macos'])} shell for Linux and macOS).",
        "",
        "This folder is **not part of the product build**: the Docker image and the agents never read it. Fenrir "
        "loads its scripts from the sources below, which stay the source of truth. Change a script there, then "
        "regenerate this folder:",
        "",
        "```bash",
        "python3 script-library/export.py",
        "```",
        "",
        "- **Built-in scripts:** `cloud/fenrir_cloud/rmm_library.py`",
        "- **Community catalogue scripts:** `catalogue/scripts/` (see `catalogue/README.md` for how to add one)",
        "",
        "## Running a script on its own",
        "",
        "Each file starts with `# key: value` header lines (name, description, category, platforms, timeout, "
        "parameters and the source file). Parameters are plain variables. Inside Fenrir they are set from the "
        "form when you run the script; here, a short block near the top uses each parameter's default unless you set "
        "the variable first:",
        "",
        "```powershell",
        "$OlderThanDays = 7; . .\\windows\\maintenance\\clear-temporary-files.ps1",
        "```",
        "",
        "```bash",
        "Days=7 sh linux-macos/maintenance/<script>.sh",
        "```",
        "",
        "Many scripts need administrator or root rights, as they have when Fenrir runs them on a device.",
        "",
    ]
    for folder, title in (("windows", "Windows (PowerShell)"), ("linux-macos", "Linux and macOS (shell)")):
        readme += [f"## {title}", "", "| Category | Script | File | Source |", "| --- | --- | --- | --- |"]
        for category, name, rel, kind in rows[folder]:
            readme.append(f"| {category} | {name.replace('|', '/')} | [{rel}]({rel}) | {kind} |")
        readme.append("")
    (out / "README.md").write_text("\n".join(readme), newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if the exported folder is out of date")
    args = parser.parse_args()
    items = collect()
    with tempfile.TemporaryDirectory() as tmp:
        fresh = Path(tmp)
        render(items, fresh)
        if args.check:
            current = {p.relative_to(HERE): p.read_bytes() for p in HERE.rglob("*")
                       if p.is_file() and p.name != "export.py" and "__pycache__" not in p.parts}
            wanted = {p.relative_to(fresh): p.read_bytes() for p in fresh.rglob("*") if p.is_file()}
            if current != wanted:
                print("script-library/ is out of date: run python3 script-library/export.py", file=sys.stderr)
                return 1
            print(f"script-library/ is up to date ({len(items)} scripts)")
            return 0
        for name in ("windows", "linux-macos"):
            shutil.rmtree(HERE / name, ignore_errors=True)
        shutil.copytree(fresh, HERE, dirs_exist_ok=True)
    print(f"exported {len(items)} scripts to {HERE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
