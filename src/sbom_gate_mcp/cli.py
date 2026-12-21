"""CLI for sbom-gate-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc


def _common(p: argparse.ArgumentParser, strict: bool = True) -> None:
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="return more issues (up to 200)")
    p.add_argument("--max-issues", type=int, default=None, help="limit the number of returned issues (1-200)")
    p.add_argument("--format", default=None, help="input format (default: auto)")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable; sets SBOMGATE_ALLOWED_DIRS)")
    if strict:
        p.add_argument("--strict", action="store_true", help="treat MEDIUM/LOW findings as failures")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sbom-gate", description="Offline dependency, SBOM and license supply-chain gate for AI agents.")
    ap.add_argument("--version", action="version", version=f"sbom-gate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("validate", help="validate a CycloneDX/SPDX JSON SBOM")
    p.add_argument("sbom", nargs="?", default=None)
    _common(p)
    p = sub.add_parser("audit", help="audit a lockfile or manifest")
    p.add_argument("lockfile", nargs="?", default=None)
    _common(p)
    p = sub.add_parser("licenses", help="check licenses against a policy")
    p.add_argument("input", nargs="?", default=None)
    p.add_argument("--policy", default="no-strong-copyleft", choices=["no-strong-copyleft", "permissive-only", "custom"])
    p.add_argument("--allow", action="append", default=None, help="allowed license id (repeatable)")
    p.add_argument("--deny", action="append", default=None, help="denied license id (repeatable)")
    _common(p)
    p = sub.add_parser("diff", help="compare a baseline with a new release")
    p.add_argument("base")
    p.add_argument("head")
    p.add_argument("--base-format", default=None)
    p.add_argument("--head-format", default=None)
    _common(p, strict=False)
    p = sub.add_parser("stub", help="generate a CycloneDX 1.5 snapshot from a lockfile/manifest")
    p.add_argument("input", nargs="?", default=None)
    p.add_argument("--sbom-only", action="store_true", help="print only the generated SBOM JSON")
    _common(p, strict=False)
    sub.add_parser("serve", help="run the MCP stdio server")
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['tool']}: {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        print(f"  - {i['severity']:8} {i['code']} {i.get('location') or ''} {i['message']}")
    if res.get("next_action"):
        print(f"  next: {res['next_action']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    if a.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if a.allowed_dir:
        os.environ["SBOMGATE_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    common = {"verbose": a.verbose, "max_issues": a.max_issues, "format": a.format}
    strict = getattr(a, "strict", False)
    if a.cmd == "validate":
        res = svc.run_guarded(svc.T_VALIDATE, svc.sbom_validate, sbom_path=a.sbom, strict=strict, **common)
    elif a.cmd == "audit":
        res = svc.run_guarded(svc.T_AUDIT, svc.sbom_audit_lockfile, lockfile_path=a.lockfile, strict=strict, **common)
    elif a.cmd == "licenses":
        res = svc.run_guarded(svc.T_LICENSES, svc.sbom_check_licenses, path=a.input, policy=a.policy, allow_licenses=a.allow,
                              deny_licenses=a.deny, strict=strict, **common)
    elif a.cmd == "diff":
        res = svc.run_guarded(svc.T_DIFF, svc.sbom_diff_release, base_path=a.base, head_path=a.head, base_format=a.base_format or a.format, head_format=a.head_format or a.format, verbose=a.verbose, max_issues=a.max_issues)
    else:
        res = svc.run_guarded(svc.T_STUB, svc.sbom_generate_stub, path=a.input, **common)
    if a.cmd == "stub" and a.sbom_only and "sbom_json" in res.get("data", {}):
        print(res["data"]["sbom_json"])
    elif a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    if res.get("error"):
        return 3
    if res["status"] == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
