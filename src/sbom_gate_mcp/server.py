"""MCP stdio server for sbom-gate-mcp."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import service as svc

mcp = FastMCP("sbom-gate-mcp")

_CONTENT_KEYS = {"sbom_content", "lockfile_content", "content", "base_content", "head_content"}


def _norm(kwargs):
    """Content arguments accept inline text or a JSON object/array (some MCP clients pre-parse JSON-looking strings).
    Runs inside run_guarded so any serialization problem still yields an envelope."""
    for k, v in list(kwargs.items()):
        if k in _CONTENT_KEYS and isinstance(v, (dict, list)):
            kwargs[k] = json.dumps(v, ensure_ascii=False)
    return kwargs


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False)


@mcp.tool()
def sbom_validate(sbom_path: str | None = None, sbom_content: str | dict | list | None = None, format: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Validate a CycloneDX JSON (1.4/1.5/1.6) or SPDX JSON (2.2/2.3) SBOM offline: required metadata (bomFormat/specVersion, spdxVersion, dataLicense, documentNamespace, creationInfo), components/packages presence and required fields, PURL syntax, duplicate bom-ref/SPDXID, invalid or weak hashes, missing hashes and licenses, dangling dependency references, DESCRIBES relationship, and dependency cycles (CycloneDX dependencies, SPDX DEPENDS_ON). format: cyclonedx, spdx or auto. Pass sbom_path (inside SBOMGATE_ALLOWED_DIRS) or sbom_content. Returns a PASS/WARN/FAIL envelope with a 0-100 score."""
    return _dump(svc.run_guarded(svc.T_VALIDATE, lambda **kw: svc.sbom_validate(**_norm(kw)), sbom_path=sbom_path, sbom_content=sbom_content, format=format, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def sbom_audit_lockfile(lockfile_path: str | None = None, lockfile_content: str | dict | list | None = None, format: str | None = None, filename_hint: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Audit a lockfile or manifest (package-lock.json, uv.lock, poetry.lock, requirements.txt, Cargo.lock, go.sum, pyproject.toml, package.json) for unpinned versions or ranges, git dependencies not pinned to a commit SHA, missing integrity hashes, weak hashes, non-HTTPS sources, embedded credentials in private index/registry URLs (values always masked), and duplicate or conflicting versions/hashes. For inline content, filename_hint (e.g. "uv.lock") helps format detection."""
    return _dump(svc.run_guarded(svc.T_AUDIT, lambda **kw: svc.sbom_audit_lockfile(**_norm(kw)), lockfile_path=lockfile_path, lockfile_content=lockfile_content, format=format, filename_hint=filename_hint, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def sbom_check_licenses(path: str | None = None, content: str | dict | list | None = None, format: str | None = None, filename_hint: str | None = None, policy: str = "no-strong-copyleft", allow_licenses: list[str] | str | None = None, deny_licenses: list[str] | str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> str:
    """Check component licenses in an SBOM (CycloneDX/SPDX) or lockfile/manifest against a policy. SPDX license expressions (AND/OR/WITH, parentheses, '+', LicenseRef) are parsed; OR passes if any choice is acceptable, AND requires all. policy: no-strong-copyleft (default; GPL/AGPL/SSPL/EUPL HIGH, LGPL/MPL/EPL LOW), permissive-only (weak copyleft such as LGPL/MPL/EPL is HIGH and rejected), or custom with allow_licenses/deny_licenses. Missing, NOASSERTION or NONE licenses are flagged; common non-SPDX spellings are normalized."""
    return _dump(svc.run_guarded(svc.T_LICENSES, lambda **kw: svc.sbom_check_licenses(**_norm(kw)), path=path, content=content, format=format, filename_hint=filename_hint, policy=policy, allow_licenses=allow_licenses, deny_licenses=deny_licenses, strict=strict, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def sbom_diff_release(base_path: str | None = None, head_path: str | None = None, base_content: str | dict | list | None = None, head_content: str | dict | list | None = None, base_format: str | None = None, head_format: str | None = None, verbose: bool = False, max_issues: int | None = None) -> str:
    """Compare a baseline SBOM/lockfile/manifest with a new release: added and removed components, upgrades, downgrades, new copyleft or unspecified licenses, license changes or removals, hashes removed or changed for the same version, source host changes, and new insecure or credential-bearing sources. Returns verdict INCREASED / UNCHANGED / DECREASED of supply-chain risk. Give base_path or base_content and head_path or head_content."""
    return _dump(svc.run_guarded(svc.T_DIFF, lambda **kw: svc.sbom_diff_release(**_norm(kw)), base_path=base_path, head_path=head_path, base_content=base_content, head_content=head_content, base_format=base_format, head_format=head_format, verbose=verbose, max_issues=max_issues))


@mcp.tool()
def sbom_generate_stub(path: str | None = None, content: str | dict | list | None = None, format: str | None = None, filename_hint: str | None = None, verbose: bool = False, max_issues: int | None = None) -> str:
    """Generate a deterministic minimal CycloneDX 1.5 JSON snapshot from a local lockfile or manifest (package-lock.json, uv.lock, poetry.lock, requirements.txt, Cargo.lock, pyproject.toml, package.json): components with name, version, PURL, hashes, licenses, sanitized distribution URLs (credentials removed), and a dependencies graph when the lockfile records edges. serialNumber is derived from the input; timestamp uses SOURCE_DATE_EPOCH or 1970-01-01T00:00:00Z. Returns data.sbom (object) and data.sbom_json (string) plus a self-validation summary."""
    return _dump(svc.run_guarded(svc.T_STUB, lambda **kw: svc.sbom_generate_stub(**_norm(kw)), path=path, content=content, format=format, filename_hint=filename_hint, verbose=verbose, max_issues=max_issues))


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
