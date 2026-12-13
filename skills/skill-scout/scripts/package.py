#!/usr/bin/env python3
"""Securidge Skill Scout - package a reviewed skill.

Re-scans the folder with scan.py, refuses a "hold" verdict unless the user
accepted the risk, writes PROVENANCE.json and builds <name>.skill (a zip with
the skill folder at the top) plus its SHA-256.

Usage:
    python3 -I package.py SKILL_DIR --out DIST [--source OWNER/REPO@SHA]
                          [--accept-risk "reason the user gave"] [--lang ko|en]

Exit codes: 0 packaged, 2 refused (hold), 3 error.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXCLUDE_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
EXCLUDE_SUFFIX = (".scout.md", ".scout.json", ".pyc")


def load_scanner():
    # Load scan.py by explicit path: python -I does not add this folder to sys.path.
    spec = importlib.util.spec_from_file_location("scout_scan", HERE / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


def files_to_pack(root: Path):
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if any(part in EXCLUDE_DIRS for part in rel.parts):
            continue
        if p.is_symlink() or not p.is_file() or p.name.endswith(EXCLUDE_SUFFIX):
            continue
        yield p, rel


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Package a reviewed skill")
    ap.add_argument("skill_dir")
    ap.add_argument("--out", required=True)
    ap.add_argument("--source", default="", help="owner/repo@commit")
    ap.add_argument("--accept-risk", default="", help="user's reason for installing a held skill")
    ap.add_argument("--lang", choices=["ko", "en"], default="ko")
    args = ap.parse_args(argv)

    root = Path(args.skill_dir).resolve()
    if not (root / "SKILL.md").is_file():
        print(f"SKILL.md not found in {root}", file=sys.stderr)
        return 3
    scan = load_scanner()
    report = scan.Scanner(root, args.lang).run(source=args.source)
    name = report.skill_name or root.name

    if report.verdict == "hold" and not args.accept_risk:
        print(scan.to_markdown(report, args.lang))
        msg = {"ko": "판정이 '보류'라서 패키징하지 않았습니다. 사용자가 위험을 알고도 설치를 원하면 --accept-risk \"사유\"를 붙이세요.",
               "en": "Verdict is HOLD, so nothing was packaged. If the user accepts the risk, pass --accept-risk \"reason\"."}
        print(msg[args.lang], file=sys.stderr)
        return 2
    if any(f["kind"] == "symlink" for f in report.files):
        print("symlinks are not packaged; replace them with real files", file=sys.stderr)

    provenance = {
        "packaged_by": f"securidge-skill-scout {scan.VERSION}",
        "skill": name,
        "source": args.source,
        "packaged_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "verdict": report.verdict,
        "counts": report.counts,
        "accepted_risk": args.accept_risk or None,
        "files": {f["path"]: f["sha256"] for f in report.files if f["sha256"]},
    }
    (root / "PROVENANCE.json").write_text(json.dumps(provenance, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"{name}.skill"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for p, rel in files_to_pack(root):
            info = zipfile.ZipInfo(f"{name}/{rel.as_posix()}", date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, p.read_bytes())
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (out / f"{name}.skill.sha256").write_text(f"{digest}  {target.name}\n", encoding="utf-8")
    print(json.dumps({"skill": str(target), "sha256": digest, "verdict": report.verdict}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
