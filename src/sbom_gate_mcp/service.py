"""sbom-gate tools: SBOM validation, lockfile audit, license policy, release diff and CycloneDX stub generation.

100% offline static analysis: no registry or OSV API calls, no subprocess, no network.
"""

from __future__ import annotations

import hashlib
import os
import re
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .licenses import POLICIES, check_license_value, is_copyleft_value, is_unspecified
from .parsers import (
    ALL_FORMATS,
    LOCK_FORMATS,
    SBOM_FORMATS,
    Component,
    Document,
    compare_versions,
    detect_format,
    find_cycles,
    is_commit_sha,
    is_exact_version,
    make_purl,
    normalize_name,
    parse_document,
    validate_purl,
)
from .security import (
    GateError,
    check_text_limits,
    detect_token_kinds,
    redact_url,
    relative_display,
    resolve_input_file,
    safe_read_text,
    sanitize_output,
    url_credential_kinds,
    url_host,
    url_scheme,
)

SCHEMA_VERSION = "1.0.0"
DEFAULT_LIMIT = 20
VERBOSE_LIMIT = 200
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}
FAIL_SEVERITIES = frozenset({"CRITICAL", "HIGH"})

T_VALIDATE = "sbom_validate"
T_AUDIT = "sbom_audit_lockfile"
T_LICENSES = "sbom_check_licenses"
T_DIFF = "sbom_diff_release"
T_STUB = "sbom_generate_stub"

MAX_DATA_ITEMS = 500
_HTTP_INSECURE = {"http", "git", "ftp", "svn"}
_SSH_SCHEMES = {"ssh", "git+ssh", "ssh+git"}
_LIBRARY_TYPES = {"library", "framework", "application"}


class InputError(GateError):
    pass


# ---------------------------------------------------------------- envelope & inputs

def issue(code: str, severity: str, location: str | None, message: str, hint: str, **extra) -> dict:
    d = {"code": code, "severity": severity, "location": location, "message": message, "fix_hint": hint}
    d.update(extra)
    return d


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "score": 0, "counts": {"critical_count": 0, "high_count": 1, "medium_count": 0, "low_count": 0, "info_count": 0, "issue_count_total": 1}},
        "issues": [issue(code, "HIGH", None, message, hint or "Check the path, allowed directories and input options.")],
        "data": {},
        "error": {"code": code, "message": message, "hint": hint},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    })


def run_guarded(tool: str, fn, **kw) -> dict:
    try:
        return fn(**kw)
    except GateError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    except RecursionError:
        return error_envelope(tool, "SBG_SIZE_LIMIT", "Input nesting is too deep to process safely.")
    except Exception:
        return error_envelope(tool, "SBG_INTERNAL_ERROR", "Internal error while processing the request.")


def _check_bool(v: object, name: str) -> bool:
    if not isinstance(v, bool):
        raise InputError("SBG_INPUT_INVALID", f"{name} must be a boolean.")
    return v


def _limit(verbose: bool, max_issues: int | None) -> int:
    verbose = _check_bool(verbose, "verbose")
    lim = VERBOSE_LIMIT if verbose else DEFAULT_LIMIT
    if max_issues is not None:
        if isinstance(max_issues, bool) or not isinstance(max_issues, int) or not (1 <= max_issues <= VERBOSE_LIMIT):
            raise InputError("SBG_INPUT_INVALID", f"max_issues must be an integer between 1 and {VERBOSE_LIMIT}.")
        lim = max_issues
    return lim


def _check_format(v: object, allowed: tuple[str, ...] = ALL_FORMATS + ("auto",)) -> str | None:
    if v is None or v == "auto":
        return None
    if not isinstance(v, str):
        raise InputError("SBG_INPUT_INVALID", "format must be a string.")
    table = {a.lower(): a for a in allowed}
    table.update({"cyclonedx-json": "cyclonedx", "spdx-json": "spdx", "package-lock.json": "package-lock",
                  "npm-shrinkwrap.json": "package-lock", "requirements.txt": "requirements", "pyproject.toml": "pyproject"})
    key = v.strip().lower()
    if key not in table or table[key] not in allowed:
        raise InputError("SBG_INPUT_INVALID", "format must be one of: " + ", ".join(allowed) + ".")
    return table[key]


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, verbose: bool = False,
             max_issues: int | None = None, strict: bool = False, status_override: str | None = None) -> dict:
    lim = _limit(verbose, max_issues)
    strict = _check_bool(strict, "strict")
    issues = sorted(issues, key=lambda i: (_SEV_RANK.get(i["severity"], 9), i["code"], str(i.get("location") or ""), i["message"]))
    has_fail = any(i["severity"] in FAIL_SEVERITIES for i in issues)
    has_other = any(i["severity"] in ("MEDIUM", "LOW") for i in issues)
    status = "FAIL" if has_fail or (strict and has_other) else ("WARN" if has_other else "PASS")
    if status_override:
        status = status_override
    truncated = len(issues) > lim
    counts = summary.setdefault("counts", {})
    for sev in SEVERITIES:
        counts.setdefault(sev.lower() + "_count", sum(1 for i in issues if i["severity"] == sev))
    counts.setdefault("issue_count_total", len(issues))
    return sanitize_output({
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": issues[:lim],
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    })


def _risk_score(issues: list[dict]) -> int:
    seen: dict[str, int] = {}
    total = 0
    for i in issues:
        if i.get("severity") == "INFO":
            continue
        n = seen.get(i["code"], 0)
        seen[i["code"]] = n + 1
        if n < 3:
            total += _WEIGHT.get(i["severity"], 0)
    return max(0, 100 - total)


def _headline(kind: str, issues: list[dict], score: int) -> str:
    c = sum(1 for i in issues if i["severity"] == "CRITICAL")
    h = sum(1 for i in issues if i["severity"] == "HIGH")
    return f"{kind}: {len(issues)} finding(s) ({c} critical, {h} high); score {score}/100."


def _load(path: object, content: object, label: str = "") -> tuple[str, str]:
    """Return (display name, text). Exactly one of path/content."""
    pre = f"{label}_" if label else ""
    if path is not None and content is not None:
        raise InputError("SBG_INPUT_INVALID", f"Provide either {pre}path or {pre}content, not both.")
    if content is not None:
        if not isinstance(content, str):
            raise InputError("SBG_INPUT_INVALID", f"{pre}content must be a string.")
        check_text_limits(content, f"{pre}content")
        return (f"<{label or 'inline'}>", content)
    if path is None:
        raise InputError("SBG_INPUT_INVALID", f"Provide {pre}path or {pre}content.",
                         "Pass a file inside SBOMGATE_ALLOWED_DIRS, or inline content.")
    if not isinstance(path, str):
        raise InputError("SBG_INPUT_INVALID", f"{pre}path must be a string.")
    from .security import check_raw_path
    check_raw_path(path)
    p = resolve_input_file(path, f"{label} file".strip())
    return (relative_display(p), safe_read_text(p, f"{label} file".strip()))


def _parse(path: object, content: object, fmt: object = None, label: str = "", filename_hint: object = None,
           allowed: tuple[str, ...] = ALL_FORMATS + ("auto",)) -> Document:
    name, text = _load(path, content, label)
    f = _check_format(fmt, allowed)
    if content is not None and filename_hint is not None:
        if not isinstance(filename_hint, str) or "/" in filename_hint or "\\" in filename_hint or len(filename_hint) > 200:
            raise InputError("SBG_INPUT_INVALID", "filename_hint must be a bare file name.")
        name = filename_hint
    if f is None and name.startswith("<"):
        f = None
    if f is None:
        try:
            f = detect_format(name, text)
        except GateError:
            f = None
    if f in (None, "cyclonedx", "spdx") and text.lstrip().startswith("{") and ('"@context"' in text[:4000] or '"@graph"' in text[:4000]):
        from .parsers import load_json as _lj
        o = _lj(text)
        if isinstance(o, dict) and ("@context" in o or "@graph" in o):
            raise InputError("SBG_FORMAT_UNSUPPORTED", "SPDX 3.x (JSON-LD) documents are not supported in v0.1.0.",
                             "Export the SBOM as SPDX 2.3 JSON or CycloneDX JSON.")
    doc = parse_document(name, text, f)
    doc.meta["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    doc.meta["text_norm_sha256"] = hashlib.sha256(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")).hexdigest()
    doc.meta["display"] = name
    return doc


def _loc(doc: Document, c: Component | None = None) -> str:
    base = doc.meta.get("display", doc.name)
    if c is None or not c.location:
        return base
    return f"{base}:{c.location}"


def _safe_src(url: str) -> str:
    return redact_url(url)[:300]


# ---------------------------------------------------------------- URL checks (shared)

def _source_scheme(src: str) -> str:
    s = src.strip()
    if s.startswith("registry+"):
        s = s[len("registry+"):]
    if s.startswith("sparse+"):
        s = s[len("sparse+"):]
    return url_scheme(s)


def _check_sources(doc: Document, c: Component, issues: list[dict], where: str) -> None:
    for src in c.sources:
        if not isinstance(src, str) or not src:
            continue
        kinds = url_credential_kinds(src)
        if kinds or detect_token_kinds(src):
            issues.append(issue("SBL_URL_CREDENTIALS", "HIGH", where,
                                f"{c.label()}: source URL contains embedded credentials ({', '.join(kinds) or 'token pattern'}); value masked: {_safe_src(src)}",
                                "Remove credentials from the URL and use environment variables or a credential helper/.netrc."))
        sch = _source_scheme(src)
        if sch in _HTTP_INSECURE:
            issues.append(issue("SBL_INSECURE_SOURCE", "HIGH", where,
                                f"{c.label()}: source uses non-HTTPS scheme '{sch}://' ({_safe_src(src)}).",
                                "Use an https:// registry or download URL."))
        elif sch in _SSH_SCHEMES:
            issues.append(issue("SBL_SSH_SOURCE", "LOW", where,
                                f"{c.label()}: source uses SSH transport ({_safe_src(src)}), which CI cannot verify by TLS.",
                                "Prefer https:// sources pinned to a commit SHA."))


def _check_indexes(doc: Document, issues: list[dict]) -> None:
    for n, flag, val in doc.meta.get("indexes", []) or []:
        where = f"{doc.meta.get('display', doc.name)}" + (f":line {n}" if n else f":{flag}")
        if url_credential_kinds(val) or detect_token_kinds(val):
            issues.append(issue("SBL_URL_CREDENTIALS", "HIGH", where,
                                f"{flag} contains embedded credentials; value masked: {_safe_src(val)}",
                                "Move index credentials to environment variables (e.g. UV_INDEX_*_PASSWORD, PIP_INDEX_URL from CI secrets)."))
        sch = url_scheme(val)
        if sch in _HTTP_INSECURE:
            issues.append(issue("SBL_INSECURE_SOURCE", "HIGH", where, f"{flag} uses non-HTTPS scheme '{sch}://' ({_safe_src(val)}).",
                                "Use an https:// index."))


# ---------------------------------------------------------------- tool 1: sbom_validate

_CDX_VERSIONS = {"1.4", "1.5", "1.6"}
_SPDX_VERSIONS = {"SPDX-2.2", "SPDX-2.3"}
_UUID_URN_RE = re.compile(r"^urn:uuid:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:\d{2})$")
_SPDXID_RE = re.compile(r"^SPDXRef-[A-Za-z0-9.\-]+$")
_SPDX_REL_REF_RE = re.compile(r"^(?:(?:DocumentRef-[A-Za-z0-9.\-]+:)?SPDXRef-[A-Za-z0-9.\-]+|NONE|NOASSERTION)$")
_HASH_LEN = {"MD5": 32, "SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128, "SHA3-256": 64, "SHA3-512": 128, "BLAKE2b-256": 64}
_WEAK_HASH = {"MD5", "SHA-1"}


def _iso_ok(v: object) -> bool:
    if not isinstance(v, str) or not _ISO_RE.match(v):
        return False
    try:
        datetime.fromisoformat(v.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _check_component_urls(c: Component, issues: list[dict], where: str) -> None:
    from urllib.parse import unquote
    for u in c.sources:
        kinds = url_credential_kinds(u)
        if kinds:
            issues.append(issue("SBV_URL_CREDENTIALS", "HIGH", where, f"{c.name or '?'}: URL contains embedded credentials ({', '.join(kinds)}); value masked.",
                                "Remove credentials from SBOM URLs and PURL qualifiers."))
    if c.purl and "?" in c.purl:
        kinds = sorted(set(url_credential_kinds(c.purl)) | set(url_credential_kinds(unquote(c.purl))))
        if kinds:
            issues.append(issue("SBV_URL_CREDENTIALS", "HIGH", where, f"{c.name or '?'}: URL contains embedded credentials ({', '.join(kinds)}); value masked.",
                                "Remove credentials from SBOM URLs and PURL qualifiers."))


def _check_hashes(doc: Document, c: Component, issues: list[dict], where: str, prefix: str) -> None:
    for h in c.hashes:
        alg, val = h.get("alg", ""), h.get("value", "")
        if not re.fullmatch(r"[0-9a-fA-F]*", val or ""):
            issues.append(issue(f"{prefix}_HASH_INVALID", "MEDIUM", where, f"{c.label()}: {alg} hash is not hexadecimal.", "Use lowercase hex digests."))
            continue
        exp = _HASH_LEN.get(alg)
        if exp is None:
            issues.append(issue(f"{prefix}_HASH_ALG_UNKNOWN", "LOW", where, f"{c.label()}: unknown hash algorithm '{str(alg)[:32]}'.",
                                "Use a CycloneDX/SPDX hash algorithm such as SHA-256 or SHA-512."))
        elif len(val) != exp:
            issues.append(issue(f"{prefix}_HASH_INVALID", "MEDIUM", where, f"{c.label()}: {alg} hash length {len(val)} != {exp}.",
                                "Regenerate the hash."))
        if alg in _WEAK_HASH:
            issues.append(issue(f"{prefix}_WEAK_HASH", "LOW", where, f"{c.label()}: weak hash algorithm {alg}.", "Add a SHA-256 or SHA-512 hash."))


def _validate_cyclonedx(doc: Document, issues: list[dict]) -> dict:
    obj = doc.raw
    base = doc.meta.get("display", doc.name)
    if obj.get("bomFormat") != "CycloneDX":
        issues.append(issue("SBV_CDX_BOMFORMAT", "HIGH", base, "bomFormat is missing or not 'CycloneDX'.", "Set \"bomFormat\": \"CycloneDX\"."))
    sv = obj.get("specVersion")
    if sv is None:
        issues.append(issue("SBV_MISSING_FIELD", "HIGH", base, "specVersion is missing.", "Add specVersion (1.4, 1.5 or 1.6)."))
    elif str(sv) not in _CDX_VERSIONS:
        issues.append(issue("SBV_UNSUPPORTED_VERSION", "MEDIUM", base, f"CycloneDX specVersion '{str(sv)[:16]}' is outside the supported set 1.4/1.5/1.6.",
                            "Emit CycloneDX 1.5 or 1.6."))
    if "version" in obj and (isinstance(obj["version"], bool) or not isinstance(obj["version"], int) or obj["version"] < 1):
        issues.append(issue("SBV_FIELD_TYPE", "LOW", base, "BOM version must be a positive integer.", "Set version to 1."))
    sn = obj.get("serialNumber")
    if sn is not None and (not isinstance(sn, str) or not _UUID_URN_RE.match(sn)):
        issues.append(issue("SBV_SERIAL_INVALID", "LOW", base, "serialNumber is not a urn:uuid value.", "Use urn:uuid:<uuid>."))
    meta = obj.get("metadata")
    if not isinstance(meta, dict):
        issues.append(issue("SBV_METADATA_MISSING", "LOW", base, "metadata is missing.", "Add metadata with timestamp, tools and the root component."))
    else:
        ts = meta.get("timestamp")
        if ts is None:
            issues.append(issue("SBV_METADATA_MISSING", "LOW", f"{base}:metadata", "metadata.timestamp is missing.", "Add an ISO-8601 timestamp."))
        elif not _iso_ok(ts):
            issues.append(issue("SBV_TIMESTAMP_INVALID", "LOW", f"{base}:metadata.timestamp", "metadata.timestamp is not ISO-8601.", "Use e.g. 2026-01-01T00:00:00Z."))
        if not isinstance(meta.get("component"), dict):
            issues.append(issue("SBV_METADATA_MISSING", "LOW", f"{base}:metadata", "metadata.component (the described root component) is missing.",
                                "Describe the root project in metadata.component."))
    raw_comps = obj.get("components") if isinstance(obj.get("components"), list) else []
    def _walk_lic(items, depth=0):
        if not isinstance(items, list) or depth > 16:
            return
        for it in items:
            if isinstance(it, dict):
                lics = it.get("licenses")
                if isinstance(lics, list) and any(isinstance(x, dict) and "expression" in x for x in lics) and len(lics) > 1:
                    issues.append(issue("SBV_LICENSE_EXPR_MIXED", "LOW", base, f"{str(it.get('name') or '?')[:60]}: 'expression' must be the only entry in licenses[].",
                                        "Use either one expression entry or license objects."))
                _walk_lic(it.get("components"), depth + 1)
    _walk_lic(raw_comps)
    if "components" not in obj:
        issues.append(issue("SBV_COMPONENTS_MISSING", "MEDIUM", base, "components array is missing.", "Add components (may be empty for a project without dependencies)."))
    elif not isinstance(obj["components"], list):
        issues.append(issue("SBV_FIELD_TYPE", "HIGH", base, "components must be an array.", "Make components a JSON array."))
    refs: Counter = Counter()
    known: set[str] = set()
    if doc.root:
        _check_component_urls(doc.root, issues, f"{base}:metadata.component")
    if doc.root and doc.root.ref:
        known.add(doc.root.ref)
        refs[doc.root.ref] += 1
    for sr in doc.meta.get("service_refs", []) or []:
        known.add(sr)
        refs[sr] += 1
    for c in doc.components:
        where = _loc(doc, c)
        if c.kind == "invalid":
            issues.append(issue("SBV_FIELD_TYPE", "HIGH", where, "Component entry is not an object.", "Use component objects."))
            continue
        if not c.name:
            issues.append(issue("SBV_MISSING_FIELD", "HIGH", where, "Component name is missing.", "Add the component name."))
        ctype = getattr(c, "meta_type", None)
        if ctype is None:
            issues.append(issue("SBV_MISSING_FIELD", "MEDIUM", where, f"{c.name or '?'}: component type is missing.", "Add type (e.g. \"library\")."))
        if c.ref:
            refs[c.ref] += 1
            known.add(c.ref)
        if not c.version:
            issues.append(issue("SBV_VERSION_MISSING", "LOW", where, f"{c.name or '?'}: version is missing.", "Record the resolved version."))
        if c.purl is None:
            issues.append(issue("SBV_PURL_MISSING", "LOW", where, f"{c.name or '?'}: purl is missing.", "Add a Package URL such as pkg:npm/lodash@4.17.21."))
        else:
            why = validate_purl(c.purl)
            if why:
                issues.append(issue("SBV_PURL_INVALID", "MEDIUM", where, f"{c.name or '?'}: {why}.", "Use a valid Package URL (pkg:<type>/<name>@<version>)."))
        lib = ctype in _LIBRARY_TYPES or ctype is None
        if lib and not c.hashes:
            issues.append(issue("SBV_HASH_MISSING", "MEDIUM", where, f"{c.name or '?'}: no hashes recorded.", "Add SHA-256/SHA-512 hashes from the lockfile or registry."))
        _check_hashes(doc, c, issues, where, "SBV")
        _check_component_urls(c, issues, where)
        if not c.licenses or all(is_unspecified(x) for x in c.licenses):
            issues.append(issue("SBV_LICENSE_MISSING", "MEDIUM" if lib else "LOW", where, f"{c.name or '?'}: license information is missing or unspecified.",
                                "Add licenses[].license.id or licenses[].expression."))
        else:
            for lv in c.licenses:
                lr = check_license_value(lv)
                if lr["outcome"] == "invalid":
                    issues.append(issue("SBV_LICENSE_EXPR_INVALID", "LOW", where, f"{c.name or '?'}: license '{lv[:60]}' is not a valid SPDX license expression ({lr['error']}).",
                                        "Use SPDX identifiers combined with AND/OR/WITH."))
    for ref, n in refs.items():
        if n > 1:
            issues.append(issue("SBV_DUPLICATE_REF", "HIGH", base, f"bom-ref '{str(ref)[:80]}' is used {n} times.", "Make every bom-ref unique."))
    deps = obj.get("dependencies")
    if deps is not None and not isinstance(deps, list):
        issues.append(issue("SBV_FIELD_TYPE", "MEDIUM", base, "dependencies must be an array.", "Make dependencies a JSON array."))
    for ref, on in doc.graph.items():
        if ref not in known:
            issues.append(issue("SBV_DANGLING_REF", "LOW", f"{base}:dependencies", f"dependencies[].ref '{ref[:80]}' does not match any bom-ref.",
                                "Reference existing bom-ref values."))
        for t in on:
            if t not in known:
                issues.append(issue("SBV_DANGLING_REF", "LOW", f"{base}:dependencies", f"dependsOn target '{t[:80]}' does not match any bom-ref.",
                                    "Reference existing bom-ref values."))
    cycles = find_cycles(doc.graph)
    for cyc in cycles:
        selfref = len(cyc) == 2 and cyc[0] == cyc[1]
        issues.append(issue("SBV_DEPENDENCY_CYCLE", "HIGH" if selfref else "MEDIUM", f"{base}:dependencies",
                            ("Self-referencing dependency: " if selfref else "Dependency cycle: ") + " -> ".join(x[:60] for x in cyc[:12]),
                            "Review the dependency graph; self references are invalid and cycles can indicate generator bugs."))
    return {"format": "cyclonedx", "spec_version": str(sv) if sv is not None else None, "component_count": len(doc.components),
            "dependency_edges": sum(len(v) for v in doc.graph.values()), "cycle_count": len(cycles)}


def _validate_spdx(doc: Document, issues: list[dict]) -> dict:
    obj = doc.raw
    base = doc.meta.get("display", doc.name)
    sv = obj.get("spdxVersion")
    if sv is None:
        issues.append(issue("SBV_MISSING_FIELD", "HIGH", base, "spdxVersion is missing.", "Add \"spdxVersion\": \"SPDX-2.3\"."))
    elif sv not in _SPDX_VERSIONS:
        issues.append(issue("SBV_UNSUPPORTED_VERSION", "MEDIUM", base, f"spdxVersion '{str(sv)[:16]}' is outside the supported set SPDX-2.2/SPDX-2.3.",
                            "Emit SPDX 2.3 JSON."))
    if obj.get("dataLicense") != "CC0-1.0":
        issues.append(issue("SBV_MISSING_FIELD", "MEDIUM", base, "dataLicense is missing or not 'CC0-1.0'.", "Set dataLicense to CC0-1.0."))
    if obj.get("SPDXID") != "SPDXRef-DOCUMENT":
        issues.append(issue("SBV_MISSING_FIELD", "MEDIUM", base, "SPDXID is missing or not 'SPDXRef-DOCUMENT'.", "Set SPDXID to SPDXRef-DOCUMENT."))
    if not isinstance(obj.get("name"), str) or not obj.get("name"):
        issues.append(issue("SBV_MISSING_FIELD", "MEDIUM", base, "Document name is missing.", "Add a document name."))
    ns = obj.get("documentNamespace")
    if not isinstance(ns, str) or not ns:
        issues.append(issue("SBV_MISSING_FIELD", "HIGH", base, "documentNamespace is missing.", "Add a unique documentNamespace URI."))
    elif not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:", ns) or "#" in ns:
        issues.append(issue("SBV_NAMESPACE_INVALID", "LOW", base, "documentNamespace is not an absolute URI without '#'.", "Use an https:// or URI namespace unique per document."))
    ci = obj.get("creationInfo")
    if not isinstance(ci, dict):
        issues.append(issue("SBV_MISSING_FIELD", "MEDIUM", base, "creationInfo is missing.", "Add creationInfo with created and creators."))
    else:
        if not _iso_ok(ci.get("created")):
            issues.append(issue("SBV_TIMESTAMP_INVALID", "LOW", f"{base}:creationInfo.created", "creationInfo.created is missing or not ISO-8601 UTC.", "Use e.g. 2026-01-01T00:00:00Z."))
        if not isinstance(ci.get("creators"), list) or not ci.get("creators"):
            issues.append(issue("SBV_MISSING_FIELD", "LOW", f"{base}:creationInfo", "creationInfo.creators is missing or empty.", "Add creators such as 'Tool: sbom-gate-mcp-0.1.0'."))
    if "packages" not in obj:
        issues.append(issue("SBV_COMPONENTS_MISSING", "MEDIUM", base, "packages array is missing.", "Add packages."))
    elif not isinstance(obj["packages"], list):
        issues.append(issue("SBV_FIELD_TYPE", "HIGH", base, "packages must be an array.", "Make packages a JSON array."))
    ids: Counter = Counter()
    ids["SPDXRef-DOCUMENT"] = 1
    known: set[str] = {"SPDXRef-DOCUMENT"}
    raw_pkgs = obj.get("packages") if isinstance(obj.get("packages"), list) else []
    for c, raw in zip(doc.components, raw_pkgs):
        where = _loc(doc, c)
        if c.kind == "invalid":
            issues.append(issue("SBV_FIELD_TYPE", "HIGH", where, "Package entry is not an object.", "Use package objects."))
            continue
        if not c.name:
            issues.append(issue("SBV_MISSING_FIELD", "HIGH", where, "Package name is missing.", "Add the package name."))
        if not c.ref:
            issues.append(issue("SBV_MISSING_FIELD", "HIGH", where, f"{c.name or '?'}: SPDXID is missing.", "Add a unique SPDXID."))
        else:
            ids[c.ref] += 1
            known.add(c.ref)
            if not _SPDXID_RE.match(c.ref):
                issues.append(issue("SBV_SPDXID_INVALID", "MEDIUM", where, f"{c.name or '?'}: SPDXID '{c.ref[:60]}' does not match SPDXRef-[A-Za-z0-9.-]+.",
                                    "Use SPDXRef- identifiers with letters, digits, '.' and '-'."))
        if isinstance(raw, dict):
            if not isinstance(raw.get("downloadLocation"), str) or not raw.get("downloadLocation"):
                issues.append(issue("SBV_MISSING_FIELD", "LOW", where, f"{c.name or '?'}: downloadLocation is missing.", "Add downloadLocation (or NOASSERTION)."))
            for k in ("licenseConcluded", "licenseDeclared"):
                lv = raw.get(k)
                if isinstance(lv, str) and lv not in ("NOASSERTION", "NONE"):
                    r = check_license_value(lv)
                    if r["outcome"] == "invalid":
                        issues.append(issue("SBV_LICENSE_EXPR_INVALID", "LOW", where, f"{c.name or '?'}: {k} is not a valid SPDX license expression ({r['error']}).",
                                            "Use SPDX identifiers combined with AND/OR/WITH."))
        if c.purl is None:
            issues.append(issue("SBV_PURL_MISSING", "LOW", where, f"{c.name or '?'}: no purl externalRef.", "Add externalRefs with referenceType purl."))
        else:
            why = validate_purl(c.purl)
            if why:
                issues.append(issue("SBV_PURL_INVALID", "MEDIUM", where, f"{c.name or '?'}: {why}.", "Use a valid Package URL."))
        if not c.hashes:
            issues.append(issue("SBV_HASH_MISSING", "MEDIUM", where, f"{c.name or '?'}: no checksums recorded.", "Add checksums (SHA256)."))
        _check_hashes(doc, c, issues, where, "SBV")
        _check_component_urls(c, issues, where)
        if not c.licenses or all(is_unspecified(x) for x in c.licenses):
            issues.append(issue("SBV_LICENSE_MISSING", "MEDIUM", where, f"{c.name or '?'}: license is NOASSERTION/NONE or missing.",
                                "Record licenseConcluded/licenseDeclared with SPDX identifiers."))
    for f in obj.get("files") or [] if isinstance(obj.get("files"), list) else []:
        if isinstance(f, dict) and isinstance(f.get("SPDXID"), str):
            ids[f["SPDXID"]] += 1
            known.add(f["SPDXID"])
    for x in doc.meta.get("extra_ids", []) or []:
        ids[x] += 1
        known.add(x)
    ext_docs = set(doc.meta.get("external_docs", []) or [])
    for c, raw in zip(doc.components, raw_pkgs):
        if not isinstance(raw, dict) or c.kind == "invalid":
            continue
        fa = raw.get("filesAnalyzed", True)
        if fa is True and "packageVerificationCode" not in raw:
            issues.append(issue("SBV_VERIFICATION_CODE_MISSING", "LOW", _loc(doc, c), f"{c.name or '?'}: filesAnalyzed is true (default) but packageVerificationCode is missing.",
                                "Add packageVerificationCode or set filesAnalyzed to false."))
        if fa is False and "packageVerificationCode" in raw:
            issues.append(issue("SBV_VERIFICATION_CODE_UNEXPECTED", "LOW", _loc(doc, c), f"{c.name or '?'}: packageVerificationCode must be omitted when filesAnalyzed is false.",
                                "Remove packageVerificationCode."))
    for ref, n in ids.items():
        if n > 1:
            issues.append(issue("SBV_DUPLICATE_REF", "HIGH", base, f"SPDXID '{str(ref)[:80]}' is used {n} times.", "Make every SPDXID unique."))
    rels = obj.get("relationships")
    if not doc.meta.get("describes") and not doc.meta.get("described_by") and not doc.meta.get("document_describes"):
        issues.append(issue("SBV_DESCRIBES_MISSING", "LOW", base, "The document does not DESCRIBE any package (no DESCRIBES/DESCRIBED_BY relationship or documentDescribes).",
                            "Add a DESCRIBES relationship from SPDXRef-DOCUMENT to the root package."))
    for x in doc.meta.get("document_describes", []) or []:
        if x not in known:
            issues.append(issue("SBV_DANGLING_REF", "LOW", f"{base}:documentDescribes", f"documentDescribes references unknown element '{x[:80]}'.", "Reference existing SPDXID values."))
    if isinstance(rels, list) and rels:
        for i, r in enumerate(rels):
            if not isinstance(r, dict):
                continue
            for k in ("spdxElementId", "relatedSpdxElement"):
                v = r.get(k)
                if not isinstance(v, str) or not _SPDX_REL_REF_RE.match(v):
                    issues.append(issue("SBV_FIELD_TYPE", "LOW", f"{base}:relationships[{i}]", f"{k} is missing or not a valid SPDX element reference.",
                                        "Use SPDXRef- or DocumentRef-...:SPDXRef- references."))
                elif v.startswith("DocumentRef-"):
                    if v.split(":", 1)[0] not in ext_docs:
                        issues.append(issue("SBV_DANGLING_REF", "LOW", f"{base}:relationships[{i}]", f"{k} references undefined {v.split(':', 1)[0][:60]}.",
                                            "Declare the external document in externalDocumentRefs."))
                elif v not in known and v not in ("NONE", "NOASSERTION"):
                    issues.append(issue("SBV_DANGLING_REF", "LOW", f"{base}:relationships[{i}]", f"{k} '{v[:80]}' does not match any element.",
                                        "Reference existing SPDXID values."))
    cycles = find_cycles(doc.graph)
    for cyc in cycles:
        selfref = len(cyc) == 2 and cyc[0] == cyc[1]
        issues.append(issue("SBV_DEPENDENCY_CYCLE", "HIGH" if selfref else "MEDIUM", f"{base}:relationships",
                            ("Self-referencing dependency: " if selfref else "Dependency cycle: ") + " -> ".join(x[:60] for x in cyc[:12]),
                            "Review DEPENDS_ON relationships."))
    return {"format": "spdx", "spec_version": sv if isinstance(sv, str) else None, "component_count": len(doc.components),
            "dependency_edges": sum(len(v) for v in doc.graph.values()), "cycle_count": len(cycles)}


def sbom_validate(sbom_path: str | None = None, sbom_content: str | None = None, format: str | None = None,
                  strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    doc = _parse(sbom_path, sbom_content, format, allowed=SBOM_FORMATS + ("auto",))
    if not doc.is_sbom:
        raise InputError("SBG_FORMAT_UNSUPPORTED", f"sbom_validate expects a CycloneDX or SPDX JSON SBOM (detected: {doc.fmt}).",
                         "Use sbom_audit_lockfile for lockfiles and manifests, or sbom_generate_stub to create a CycloneDX SBOM.")
    issues: list[dict] = []
    info = _validate_cyclonedx(doc, issues) if doc.fmt == "cyclonedx" else _validate_spdx(doc, issues)
    score = _risk_score(issues)
    summary = {"headline": _headline(f"{info['format']} {info['spec_version'] or '?'} validation", issues, score), "score": score, **info}
    nxt = "No structural problems found." if not issues else "Fix HIGH findings first (duplicate refs, cycles, missing required fields), then MEDIUM findings (missing hashes/licenses, invalid PURLs)."
    return envelope(T_VALIDATE, issues, summary, {"components": [
        {"name": c.name, "version": c.version, "purl": c.purl, "ref": c.ref} for c in doc.components[:MAX_DATA_ITEMS]]}, nxt, verbose, max_issues, strict)


# ---------------------------------------------------------------- tool 2: sbom_audit_lockfile

def _git_unpinned(c: Component) -> bool:
    if c.kind != "git":
        return False
    if c.pin_ref and is_commit_sha(c.pin_ref):
        return False
    return True


_UNBOUNDED_RE = re.compile(r"(?:^|[,\s])(?:>=|>)(?!=)|\*|latest|[<>=~^]*\d[\w.]*\.\*", re.I)
_RANGE_RE = re.compile(r"[\^~*<>=|,\s]|^[xX]$|\bx\b|\.x|\*|latest", re.I)


def audit_document(doc: Document) -> list[dict]:
    issues: list[dict] = []
    manifest = doc.is_manifest
    comps = [c for c in doc.components if c.kind != "invalid"]
    for c in comps:
        where = _loc(doc, c)
        if manifest:
            spec = (c.spec or "").strip()
            if c.kind in ("git",):
                if _git_unpinned(c):
                    issues.append(issue("SBL_GIT_UNPINNED", "MEDIUM", where, f"{c.name}: git dependency is not pinned to a full commit SHA (ref: {(c.pin_ref or 'none')[:40]}).",
                                        "Pin the git dependency to a 40-character commit SHA."))
            elif c.kind == "url":
                issues.append(issue("SBL_DIRECT_URL", "LOW", where, f"{c.name}: dependency is installed from a direct URL.", "Prefer registry releases with hashes."))
            elif c.kind != "path":
                if not spec:
                    issues.append(issue("SBL_UNPINNED", "MEDIUM", where, f"{c.name}: no version constraint (any version allowed).", "Pin an exact version or use a lockfile."))
                elif not c.version:
                    if c.location == "peerDependencies":
                        issues.append(issue("SBL_RANGE_SPEC", "INFO", where, f"{c.name}: peer dependency range '{spec[:60]}'.", "Peer ranges are normal."))
                    elif _UNBOUNDED_RE.search(spec) or spec in ("*", "x", "X", "latest"):
                        issues.append(issue("SBL_RANGE_SPEC", "MEDIUM", where, f"{c.name}: version constraint '{spec[:60]}' has no upper bound.",
                                            "Add an upper bound or commit a lockfile (package-lock.json / uv.lock / poetry.lock)."))
                    else:
                        issues.append(issue("SBL_RANGE_SPEC", "LOW", where, f"{c.name}: version constraint '{spec[:60]}' is a range, not an exact pin.",
                                            "Commit a lockfile (package-lock.json / uv.lock / poetry.lock) for reproducible installs."))
        else:
            if c.kind == "git":
                if _git_unpinned(c):
                    issues.append(issue("SBL_GIT_UNPINNED", "HIGH", where, f"{c.name}: git dependency resolved without a full commit SHA (ref: {(c.pin_ref or 'none')[:40]}).",
                                        "Pin git dependencies to a commit SHA."))
            elif c.kind in ("url", "editable"):
                issues.append(issue("SBL_DIRECT_URL", "LOW", where, f"{c.label()}: installed from a direct URL or editable source.", "Prefer registry releases with hashes."))
            if c.kind not in ("workspace", "path", "virtual", "editable", "git") and not c.version:
                issues.append(issue("SBL_UNPINNED", "HIGH" if doc.fmt != "requirements" else "MEDIUM", where,
                                    f"{c.name}: " + (f"requirement '{(c.spec or '')[:60]}' is not pinned with ==" if c.spec else "no exact version is recorded") + ".",
                                    "Pin exact versions (==) and commit the lockfile."))
            if c.kind == "registry" and not c.hashes and doc.fmt != "requirements":
                if True:
                    issues.append(issue("SBL_HASH_MISSING", "MEDIUM", where, f"{c.label()}: no integrity hash recorded.", "Regenerate the lockfile so every package has a hash."))
            elif doc.fmt == "requirements" and not c.hashes and c.kind != "editable":
                issues.append(issue("SBL_HASH_MISSING", "LOW", where, f"{c.label()}: no --hash recorded.", "Use pip --require-hashes with --hash=sha256:... entries."))
            for h in c.hashes:
                if h.get("alg") in _WEAK_HASH:
                    issues.append(issue("SBL_WEAK_HASH", "LOW", where, f"{c.label()}: weak hash algorithm {h.get('alg')}.", "Use SHA-256/SHA-512 integrity hashes."))
        _check_sources(doc, c, issues, where)
    _check_indexes(doc, issues)
    for n in doc.meta.get("unparsed", []) or []:
        issues.append(issue("SBL_LINE_UNPARSED", "LOW", f"{doc.meta.get('display', doc.name)}:line {n}", "Line could not be parsed.", "Check the syntax."))
    for n, val in doc.meta.get("includes", []) or []:
        issues.append(issue("SBL_INCLUDE_NOT_FOLLOWED", "INFO", f"{doc.meta.get('display', doc.name)}:line {n}", "Included requirements file is not followed.",
                            "Audit the included file separately."))
    for n, mod, ver, kind in doc.meta.get("gosum_conflicts", []) or []:
        issues.append(issue("SBL_HASH_CONFLICT", "HIGH", f"{doc.meta.get('display', doc.name)}:line {n}",
                            f"{mod}@{ver}: conflicting h1 hashes recorded for the same {kind} entry.",
                            "Investigate possible tampering; regenerate go.sum from a trusted module cache/proxy."))
    # duplicates / conflicts
    groups: dict[str, list[Component]] = defaultdict(list)
    for c in comps:
        if c.name and not c.name.startswith("<"):
            groups[c.key()].append(c)
    for key, lst in groups.items():
        versions = sorted({c.version for c in lst if c.version})
        if len(versions) > 1:
            issues.append(issue("SBL_MULTIPLE_VERSIONS", "INFO" if doc.fmt == "go.sum" else ("LOW" if doc.fmt != "requirements" else "MEDIUM"), _loc(doc, lst[0]),
                                f"{lst[0].name}: {len(versions)} different versions present ({', '.join(v[:30] for v in versions[:6])}).",
                                "Deduplicate dependencies where possible (npm dedupe, constraints alignment)."))
        if doc.fmt == "requirements" and len(lst) > 1 and len(versions) <= 1:
            issues.append(issue("SBL_DUPLICATE_ENTRY", "LOW", _loc(doc, lst[0]), f"{lst[0].name}: listed {len(lst)} times.", "Keep one requirement per package."))
        byver: dict = defaultdict(set)
        for c in lst:
            if c.version and c.hashes:
                if doc.fmt == "go.sum":
                    # zip and go.mod lines legitimately differ; compare per artifact kind instead.
                    for h in c.hashes:
                        byver[(c.version, h.get("kind", ""))].add(((h["alg"], h["value"]),))
                else:
                    byver[c.version].add(tuple(sorted((h["alg"], h["value"]) for h in c.hashes)))
        for v, hs in byver.items():
            if len(hs) > 1 and doc.fmt == "go.sum" and doc.meta.get("gosum_conflicts"):
                continue
            if len(hs) > 1:
                vv = v[0] if isinstance(v, tuple) else v
                issues.append(issue("SBL_HASH_CONFLICT", "HIGH", _loc(doc, lst[0]), f"{lst[0].name}@{vv}: same version recorded with different hashes.",
                                    "Investigate possible tampering or corrupted lockfile; regenerate from a trusted source."))
    return issues


def sbom_audit_lockfile(lockfile_path: str | None = None, lockfile_content: str | None = None, format: str | None = None,
                        filename_hint: str | None = None, strict: bool = False, verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    doc = _parse(lockfile_path, lockfile_content, format, filename_hint=filename_hint, allowed=LOCK_FORMATS + ("auto",))
    if doc.is_sbom:
        raise InputError("SBG_FORMAT_UNSUPPORTED", f"sbom_audit_lockfile expects a lockfile or manifest (detected: {doc.fmt}).",
                         "Use sbom_validate for CycloneDX/SPDX SBOMs.")
    issues = audit_document(doc)
    score = _risk_score(issues)
    comps = [c for c in doc.components if c.kind != "invalid"]
    summary = {"headline": _headline(f"{doc.fmt} audit", issues, score), "score": score, "format": doc.fmt,
               "component_count": len(comps), "manifest": doc.is_manifest,
               "hashed_count": sum(1 for c in comps if c.hashes), "pinned_count": sum(1 for c in comps if c.version)}
    data = {"components": [{"name": c.name, "version": c.version, "kind": c.kind, "hashed": bool(c.hashes),
                            "sources": [_safe_src(s) for s in c.sources[:3]]} for c in comps[:MAX_DATA_ITEMS]]}
    nxt = "No lockfile risks found. Generate a CycloneDX snapshot with sbom_generate_stub if needed." if not issues else \
        "Pin unpinned versions/git refs, restore missing hashes, switch sources to HTTPS and remove URL credentials."
    return envelope(T_AUDIT, issues, summary, data, nxt, verbose, max_issues, strict)


# ---------------------------------------------------------------- tool 3: sbom_check_licenses

def _license_list(v: object, name: str) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        items = [x.strip() for x in v.split(",") if x.strip()]
    elif isinstance(v, list) and all(isinstance(x, str) for x in v):
        items = [x.strip() for x in v if x.strip()]
    else:
        raise InputError("SBG_INPUT_INVALID", f"{name} must be a list of strings or a comma-separated string.")
    if len(items) > 500:
        raise InputError("SBG_INPUT_INVALID", f"{name} has too many entries (max 500).")
    return items


def license_findings(doc: Document, policy: str, allow: set[str], deny: set[str], include_root: bool = False,
                     root_only: bool = False) -> tuple[list[dict], list[dict]]:
    issues: list[dict] = []
    table: list[dict] = []
    comps = [c for c in doc.components if c.kind != "invalid"]
    if root_only:
        comps = []
    if include_root and doc.root and doc.root.licenses:
        comps = comps + [doc.root]
    for c in comps:
        where = _loc(doc, c)
        vals = [x for x in c.licenses if isinstance(x, str)]
        if not vals or all(is_unspecified(x) for x in vals):
            issues.append(issue("SBC_LICENSE_UNSPECIFIED", "MEDIUM", where, f"{c.label()}: license is missing, NOASSERTION or NONE.",
                                "Determine the license from the package metadata or LICENSE file and record its SPDX identifier."))
            table.append({"name": c.name, "version": c.version, "license": None, "outcome": "unspecified"})
            continue
        # multiple license entries in CycloneDX are alternatives? Treat as AND? CycloneDX says licenses array is a choice list; use OR.
        # CycloneDX lists multiple license entries when several licenses apply together: combine with AND (conservative).
        expr = vals[0] if len(vals) == 1 else "(" + " AND ".join(f"({v})" for v in vals) + ")"
        r = check_license_value(expr, policy, allow, deny)
        outcome = r["outcome"]
        table.append({"name": c.name, "version": c.version, "license": r["normalized"] or expr[:80], "outcome": outcome})
        shown = (r["normalized"] or expr)[:80]
        if outcome == "invalid":
            issues.append(issue("SBC_LICENSE_EXPR_INVALID", "LOW", where, f"{c.label()}: license expression could not be parsed ({r['error']}).",
                                "Use a valid SPDX license expression."))
        elif outcome == "unspecified":
            issues.append(issue("SBC_LICENSE_UNSPECIFIED", "MEDIUM", where, f"{c.label()}: license is unspecified.", "Record the SPDX identifier."))
        elif outcome == "strong":
            issues.append(issue("SBC_STRONG_COPYLEFT", "HIGH", where, f"{c.label()}: strong copyleft license '{shown}' violates policy '{policy}'.",
                                "Replace the dependency, isolate it (separate process/service), or get legal approval."))
        elif outcome == "restricted":
            issues.append(issue("SBC_RESTRICTED_LICENSE", "HIGH", where, f"{c.label()}: restricted, proprietary or non-commercial license '{shown}'.",
                                "Review usage rights before distribution."))
        elif outcome == "denied":
            issues.append(issue("SBC_LICENSE_DENIED", "HIGH", where, f"{c.label()}: license '{shown}' is not allowed by the custom policy.",
                                "Replace the dependency or update the allow list after review."))
        elif outcome == "weak":
            sev = "HIGH" if policy == "permissive-only" else "LOW"
            issues.append(issue("SBC_WEAK_COPYLEFT", sev, where, f"{c.label()}: weak copyleft license '{shown}'.",
                                "Check linking/modification obligations (LGPL/MPL/EPL)."))
        elif outcome == "ambiguous":
            issues.append(issue("SBC_LICENSE_AMBIGUOUS", "MEDIUM", where, f"{c.label()}: license '{shown}' is ambiguous (version/variant unknown).",
                                "Use a specific SPDX identifier such as BSD-3-Clause, Apache-2.0 or GPL-3.0-only."))
        elif outcome in ("unknown", "custom"):
            issues.append(issue("SBC_LICENSE_UNKNOWN", "LOW" if outcome == "unknown" else "MEDIUM", where,
                                f"{c.label()}: license '{shown}' is {'a custom LicenseRef' if outcome == 'custom' else 'not a recognized SPDX identifier'}.",
                                "Map it to an SPDX identifier or review the license text."))
        if r["nonstandard"] and outcome != "invalid":
            issues.append(issue("SBC_NONSTANDARD_NAME", "INFO", where, f"{c.label()}: non-standard license name normalized to '{shown}'.",
                                "Use SPDX identifiers in package metadata."))
    return issues, table


def _policy_args(policy: object, allow_licenses: object, deny_licenses: object) -> tuple[str, set[str], set[str]]:
    if policy is None:
        policy = "no-strong-copyleft"
    if not isinstance(policy, str) or policy not in POLICIES:
        raise InputError("SBG_INPUT_INVALID", "policy must be one of: " + ", ".join(POLICIES) + ".")
    allow = {x.lower() for x in _license_list(allow_licenses, "allow_licenses")}
    deny = {x.lower() for x in _license_list(deny_licenses, "deny_licenses")}
    if policy == "custom" and not allow and not deny:
        raise InputError("SBG_INPUT_INVALID", "policy 'custom' requires allow_licenses and/or deny_licenses.")
    return policy, allow, deny


def sbom_check_licenses(path: str | None = None, content: str | None = None, format: str | None = None, filename_hint: str | None = None,
                        policy: str = "no-strong-copyleft", allow_licenses: list[str] | str | None = None,
                        deny_licenses: list[str] | str | None = None, strict: bool = False, verbose: bool = False,
                        max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    _check_bool(strict, "strict")
    pol, allow, deny = _policy_args(policy, allow_licenses, deny_licenses)
    doc = _parse(path, content, format, filename_hint=filename_hint)
    no_data = not any(c.licenses for c in doc.components)
    root_lic = bool(doc.root and doc.root.licenses) and doc.fmt in ("pyproject", "package.json")
    if no_data and doc.components and doc.fmt in ("uv.lock", "requirements", "Cargo.lock", "go.sum", "package-lock", "pyproject", "package.json"):
        issues, table = [], []
        if root_lic:
            issues, table = license_findings(doc, pol, allow, deny, include_root=True, root_only=True)
        issues.append(issue("SBC_NO_LICENSE_DATA", "LOW" if root_lic else "MEDIUM", doc.meta.get("display", doc.name),
                            f"{doc.fmt} does not record license metadata for its {len(doc.components)} dependency component(s); dependency licenses cannot be checked offline.",
                            "Use an SBOM with license metadata (CycloneDX/SPDX) or a lockfile that records licenses (package-lock v2/v3, poetry.lock)."))
    else:
        issues, table = license_findings(doc, pol, allow, deny, include_root=doc.fmt in ("pyproject", "package.json"))
    score = _risk_score(issues)
    outcomes = Counter(t["outcome"] for t in table)
    summary = {"headline": _headline(f"license policy '{pol}'", issues, score), "score": score, "policy": pol, "format": doc.fmt,
               "component_count": len(table), "outcomes": dict(outcomes)}
    nxt = "All licenses comply with the policy." if not [i for i in issues if i["severity"] != "INFO"] else \
        "Review HIGH findings (strong copyleft, restricted or denied licenses) and resolve unspecified licenses."
    return envelope(T_LICENSES, issues, summary, {"licenses": table[:MAX_DATA_ITEMS]}, nxt, verbose, max_issues, strict)


# ---------------------------------------------------------------- tool 4: sbom_diff_release

def _index(doc: Document) -> dict[str, list[Component]]:
    idx: dict[str, list[Component]] = defaultdict(list)
    for c in doc.components:
        if c.kind != "invalid" and c.name and not c.name.startswith("<"):
            idx[c.key()].append(c)
    return idx


def _keyed_hashes(lst: list[Component]) -> dict:
    out: dict = defaultdict(set)
    for c in lst:
        for h in c.hashes:
            if h.get("kind"):
                out[(h["alg"], h["kind"])].add(h["value"])
    return out


def _hashes_of(lst: list[Component]) -> set:
    return {(h["alg"], h["value"]) for c in lst for h in c.hashes}


def _lic_set(lst: list[Component]) -> set:
    return {x.strip() for c in lst for x in c.licenses if isinstance(x, str) and not is_unspecified(x)}


def diff_documents(base: Document, head: Document) -> tuple[list[dict], dict]:
    issues: list[dict] = []
    bi, hi = _index(base), _index(head)
    added, removed, upgraded, downgraded, changed = [], [], [], [], []
    for key, hl in hi.items():
        if key not in bi:
            vs = sorted({c.version or "?" for c in hl})
            added.append({"name": hl[0].name, "ecosystem": hl[0].ecosystem, "versions": vs})
            issues.append(issue("SBD_COMPONENT_ADDED", "INFO", _loc(head, hl[0]), f"Added {hl[0].name} ({', '.join(vs[:5])}).", "Review new dependencies."))
            lics = _lic_set(hl)
            if not lics and (head.is_sbom or any(c.licenses for c in head.components) or head.fmt in ("poetry.lock",)):
                issues.append(issue("SBD_NEW_UNSPECIFIED_LICENSE", "MEDIUM", _loc(head, hl[0]), f"New component {hl[0].name} has no specified license.",
                                    "Determine and record the license before release."))
            for lv in lics:
                if is_copyleft_value(lv):
                    issues.append(issue("SBD_NEW_COPYLEFT", "HIGH", _loc(head, hl[0]), f"New component {hl[0].name} introduces copyleft license '{lv[:60]}'.",
                                        "Review license obligations or choose an alternative."))
            if not _hashes_of(hl) and not head.is_manifest and head.fmt != "requirements":
                issues.append(issue("SBD_NEW_UNHASHED", "LOW", _loc(head, hl[0]), f"New component {hl[0].name} has no integrity hash.", "Record hashes."))
            for c in hl:
                for s in c.sources:
                    if url_credential_kinds(s):
                        issues.append(issue("SBD_NEW_URL_CREDENTIALS", "HIGH", _loc(head, c), f"New component {c.name}: source URL contains credentials ({_safe_src(s)}).",
                                            "Remove credentials from URLs."))
                    if _source_scheme(s) in _HTTP_INSECURE:
                        issues.append(issue("SBD_NEW_INSECURE_SOURCE", "HIGH", _loc(head, c), f"New component {c.name}: non-HTTPS source {_safe_src(s)}.", "Use HTTPS."))
            continue
        bl = bi[key]
        bv = {c.version for c in bl if c.version}
        hv = {c.version for c in hl if c.version}
        if bv != hv:
            gone, new = bv - hv, hv - bv
            if gone and new:
                for nv in sorted(new):
                    rel = compare_versions(sorted(gone)[0], nv) if len(gone) == 1 and len(new) == 1 else "changed"
                    if len(gone) != 1 or len(new) != 1:
                        rels = [compare_versions(g, nv) for g in gone]
                        rel = "upgrade" if "upgrade" in rels and "downgrade" not in rels else ("downgrade" if "downgrade" in rels and "upgrade" not in rels else "changed")
                    entry = {"name": hl[0].name, "from": sorted(gone), "to": nv, "change": rel}
                    if rel == "downgrade":
                        downgraded.append(entry)
                        issues.append(issue("SBD_DOWNGRADE", "MEDIUM", _loc(head, hl[0]), f"{hl[0].name} downgraded {', '.join(sorted(gone))} -> {nv}.",
                                            "Confirm the downgrade is intentional; older versions may reintroduce vulnerabilities."))
                    elif rel == "upgrade":
                        upgraded.append(entry)
                        issues.append(issue("SBD_UPGRADE", "INFO", _loc(head, hl[0]), f"{hl[0].name} upgraded {', '.join(sorted(gone))} -> {nv}.", "Review release notes."))
                    else:
                        changed.append(entry)
                        issues.append(issue("SBD_VERSION_CHANGED", "LOW", _loc(head, hl[0]), f"{hl[0].name} version changed {', '.join(sorted(gone))} -> {nv}.", "Review the change."))
            elif new:
                added.append({"name": hl[0].name, "ecosystem": hl[0].ecosystem, "versions": sorted(new)})
                issues.append(issue("SBD_VERSION_ADDED", "INFO", _loc(head, hl[0]), f"{hl[0].name}: additional version(s) {', '.join(sorted(new))}.", "Check for duplicates."))
            elif gone:
                removed.append({"name": hl[0].name, "ecosystem": hl[0].ecosystem, "versions": sorted(gone)})
                issues.append(issue("SBD_VERSION_REMOVED", "INFO", _loc(head, hl[0]), f"{hl[0].name}: version(s) {', '.join(sorted(gone))} removed.", ""))
        # same versions: hash checks
        for v in sorted(bv & hv):
            bh = _hashes_of([c for c in bl if c.version == v])
            hh = _hashes_of([c for c in hl if c.version == v])
            bk = _keyed_hashes([c for c in bl if c.version == v])
            hk = _keyed_hashes([c for c in hl if c.version == v])
            if bh and not hh:
                issues.append(issue("SBD_HASH_REMOVED", "HIGH", _loc(head, hl[0]), f"{hl[0].name}@{v}: integrity hash present in baseline but missing in the new release.",
                                    "Restore hashes; missing hashes weaken supply-chain verification."))
            elif bh and hh:
                common_algs = {a for a, _ in bh} & {a for a, _ in hh}
                for alg in sorted(common_algs):
                    bvals = {x for a, x in bh if a == alg}
                    hvals = {x for a, x in hh if a == alg}
                    if bvals - hvals:
                        issues.append(issue("SBD_HASH_CHANGED", "HIGH", _loc(head, hl[0]), f"{hl[0].name}@{v}: {alg} hash changed for the same version.",
                                            "Investigate: a published version should be immutable (possible republish or tampering)."))
                        break
            for k in sorted(set(bk) & set(hk)):
                if bk[k] - hk[k] and not any(i["code"] == "SBD_HASH_CHANGED" and i["location"] == _loc(head, hl[0]) for i in issues[-3:]):
                    issues.append(issue("SBD_HASH_CHANGED", "HIGH", _loc(head, hl[0]), f"{hl[0].name}@{v}: hash of artifact '{str(k[1])[:60]}' changed for the same version.",
                                        "Investigate: a published artifact should be immutable (possible republish or tampering)."))
        # source and license risks introduced for an existing component
        b_srcs = [x for c in bl for x in c.sources]
        h_srcs = [x for c in hl for x in c.sources]
        if any(url_credential_kinds(x) for x in h_srcs) and not any(url_credential_kinds(x) for x in b_srcs):
            issues.append(issue("SBD_NEW_URL_CREDENTIALS", "HIGH", _loc(head, hl[0]), f"{hl[0].name}: source URL in the new release contains credentials ({', '.join(_safe_src(x) for x in h_srcs if url_credential_kinds(x))[:120]}).",
                                "Remove credentials from URLs."))
        if any(_source_scheme(x) in _HTTP_INSECURE for x in h_srcs) and not any(_source_scheme(x) in _HTTP_INSECURE for x in b_srcs):
            issues.append(issue("SBD_NEW_INSECURE_SOURCE", "HIGH", _loc(head, hl[0]), f"{hl[0].name}: source switched to a non-HTTPS scheme in the new release.", "Use HTTPS."))
        blic, hlic = _lic_set(bl), _lic_set(hl)
        if hlic and not blic:
            for lv in sorted(hlic):
                if is_copyleft_value(lv):
                    issues.append(issue("SBD_NEW_COPYLEFT", "HIGH", _loc(head, hl[0]), f"{hl[0].name}: copyleft license '{lv[:60]}' newly recorded in the new release.",
                                        "Review license obligations or choose an alternative."))
        if hlic and blic and hlic != blic:
            new_copy = [x for x in hlic - blic if is_copyleft_value(x)]
            sev = "HIGH" if new_copy else "MEDIUM"
            issues.append(issue("SBD_LICENSE_CHANGED", sev, _loc(head, hl[0]),
                                f"{hl[0].name}: license changed from {', '.join(sorted(blic))[:80]} to {', '.join(sorted(hlic))[:80]}.",
                                "Review license obligations for the new license."))
        elif blic and not hlic and (head.is_sbom or head.fmt in ("poetry.lock",)):
            issues.append(issue("SBD_LICENSE_REMOVED", "MEDIUM", _loc(head, hl[0]), f"{hl[0].name}: license information present in baseline is missing in the new release.",
                                "Keep license metadata in the SBOM."))
        bs = {_safe_src(s) for c in bl for s in c.sources if "://" in s}
        hs_ = {_safe_src(s) for c in hl for s in c.sources if "://" in s}
        if bs and hs_ and {url_host(s) for s in bs} != {url_host(s) for s in hs_}:
            issues.append(issue("SBD_SOURCE_CHANGED", "MEDIUM", _loc(head, hl[0]),
                                f"{hl[0].name}: source host changed from {', '.join(sorted({url_host(s) for s in bs}))[:80]} to {', '.join(sorted({url_host(s) for s in hs_}))[:80]}.",
                                "Confirm the new registry/source is trusted."))
    for key, bl in bi.items():
        if key not in hi:
            vs = sorted({c.version or "?" for c in bl})
            removed.append({"name": bl[0].name, "ecosystem": bl[0].ecosystem, "versions": vs})
            issues.append(issue("SBD_COMPONENT_REMOVED", "INFO", _loc(base, bl[0]), f"Removed {bl[0].name} ({', '.join(vs[:5])}).", ""))
    new_risk = [i for i in issues if i["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
    verdict = "INCREASED" if new_risk else "UNCHANGED"
    if verdict == "UNCHANGED" and len(hi) < len(bi) and not added:
        verdict = "DECREASED" if removed else "UNCHANGED"
    data = {"added": added[:MAX_DATA_ITEMS], "removed": removed[:MAX_DATA_ITEMS], "upgraded": upgraded[:MAX_DATA_ITEMS],
            "downgraded": downgraded[:MAX_DATA_ITEMS], "changed": changed[:MAX_DATA_ITEMS]}
    stats = {"base_format": base.fmt, "head_format": head.fmt, "base_component_count": len(bi), "head_component_count": len(hi),
             "added_count": len(added), "removed_count": len(removed), "upgraded_count": len(upgraded), "downgraded_count": len(downgraded),
             "changed_count": len(changed), "verdict": verdict}
    return issues, {"data": data, "stats": stats}


def sbom_diff_release(base_path: str | None = None, head_path: str | None = None, base_content: str | None = None,
                      head_content: str | None = None, base_format: str | None = None, head_format: str | None = None,
                      verbose: bool = False, max_issues: int | None = None) -> dict:
    _limit(verbose, max_issues)
    base = _parse(base_path, base_content, base_format, label="base")
    head = _parse(head_path, head_content, head_format, label="head")
    issues, res = diff_documents(base, head)
    stats = res["stats"]
    score = _risk_score(issues)
    summary = {"headline": f"Release diff: {stats['verdict']} ({stats['added_count']} added, {stats['removed_count']} removed, "
                           f"{stats['upgraded_count']} upgraded, {stats['downgraded_count']} downgraded); score {score}/100.",
               "score": score, **stats}
    override = None
    if stats["verdict"] == "INCREASED" and not any(i["severity"] in FAIL_SEVERITIES for i in issues):
        override = "WARN"
    if stats["verdict"] != "INCREASED":
        override = "WARN" if any(i["severity"] in ("MEDIUM", "LOW") for i in issues) else "PASS"
    nxt = {"INCREASED": "Review new supply-chain risks (copyleft/unspecified licenses, removed or changed hashes, downgrades, source changes) before release.",
           "DECREASED": "Dependency footprint decreased; confirm removals are intentional.",
           "UNCHANGED": "No supply-chain risk increase detected."}[stats["verdict"]]
    return envelope(T_DIFF, issues, summary, res["data"], nxt, verbose, max_issues, False, override)


# ---------------------------------------------------------------- tool 5: sbom_generate_stub

_STUB_FORMATS = ("package-lock", "uv.lock", "poetry.lock", "requirements", "Cargo.lock", "pyproject", "package.json")
_EPOCH = "1970-01-01T00:00:00Z"


def _timestamp() -> str:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw.isdigit():
        try:
            return datetime.fromtimestamp(int(raw), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return _EPOCH
    return _EPOCH


def _strip_redacted(u: str) -> str:
    from urllib.parse import urlsplit, urlunsplit
    try:
        sp = urlsplit(u)
        if sp.query:
            keep = [kv for kv in sp.query.split("&") if kv and not (kv.endswith("=[REDACTED]") and re.search(r"(?:token|auth|key|secret|passw(?:or)?d|pwd|signature|sig|credential)[\w.\-]*=", kv, re.I))]
            u = urlunsplit((sp.scheme, sp.netloc, sp.path, "&".join(keep), sp.fragment))
    except ValueError:
        pass
    return re.sub(r"://(?:\[REDACTED\](?::\[REDACTED\])?|[^/@\s:]{1,64}:\[REDACTED\])@", "://", u)


def _stub_licenses(lics: list[str]) -> list[dict]:
    """CycloneDX licenses: a single id -> {"license": {"id"}}; anything compound/non-standard -> one {"expression"} or {"license": {"name"}}."""
    from .licenses import KNOWN_LOWER, check_license_value, normalize_license
    vals = [x.strip() for x in lics if isinstance(x, str) and x.strip()]
    if not vals:
        return []
    expr = vals[0] if len(vals) == 1 else "(" + " AND ".join(f"({v})" for v in vals) + ")"
    res = check_license_value(expr)
    if res["outcome"] == "invalid" or res.get("proprietary"):
        return [{"license": {"name": expr[:200]}}]
    norm = res["normalized"] or expr
    if len(res["ids"]) == 1 and not re.search(r"\s(?:AND|OR|WITH)\s", norm) and norm.lower() in KNOWN_LOWER:
        return [{"license": {"id": KNOWN_LOWER[norm.lower()]}}]
    if len(res["ids"]) == 1 and norm.rstrip("+").lower() in KNOWN_LOWER:
        return [{"license": {"id": norm}}]
    if res["outcome"] in ("unknown",) and len(res["ids"]) == 1 and not re.search(r"\s(?:AND|OR|WITH)\s", norm):
        return [{"license": {"name": norm[:200]}}]
    return [{"expression": norm[:500]}]


def _clean_sources(c: Component) -> list[str]:
    out = []
    for s in c.sources:
        if "://" in s and not s.startswith(("registry+", "sparse+")):
            out.append(_strip_redacted(redact_url(s)))
        elif s.startswith(("registry+", "sparse+")):
            pfx, rest = s.split("+", 1)
            out.append(pfx + "+" + _strip_redacted(redact_url(rest)))
    return out


def build_stub(doc: Document) -> tuple[dict, list[dict]]:
    issues: list[dict] = []
    comps_out: list[dict] = []
    refs: dict[str, str] = {}
    seen: set[str] = set()
    by_name: dict[str, list[str]] = defaultdict(list)
    comps = [c for c in doc.components if c.kind != "invalid" and c.name and not (c.root and c.kind in ("virtual", "workspace") and doc.fmt == "uv.lock")]
    for c in comps:
        if c.root and doc.fmt in ("Cargo.lock",) and c.kind == "workspace" and doc.root is c:
            continue
        eco = c.ecosystem
        purl = c.purl or make_purl(eco, c.name, c.version)
        ref = purl or f"{eco}:{c.name}"
        base_ref = ref
        n = 2
        while ref in seen:
            ref = f"{base_ref}#{n}"
            n += 1
        seen.add(ref)
        refs[id(c)] = ref
        by_name[normalize_name(c.name, eco)].append(ref)
        entry: dict = {"type": "library", "bom-ref": ref, "name": c.name}
        if c.version:
            entry["version"] = c.version
        if purl:
            entry["purl"] = purl
        if c.hashes:
            uniq = []
            for h in c.hashes:
                hh = {"alg": h["alg"], "content": h["value"]}
                if hh not in uniq:
                    uniq.append(hh)
            entry["hashes"] = uniq[:10]
        lics = [x for x in c.licenses if isinstance(x, str) and x.strip()]
        if lics:
            le = _stub_licenses(lics)
            if le:
                entry["licenses"] = le
        srcs = _clean_sources(c)
        if srcs:
            entry["externalReferences"] = [{"type": "distribution", "url": s} for s in srcs[:3]]
        props = []
        if c.kind not in ("registry",):
            props.append({"name": "sbom-gate:source-kind", "value": c.kind})
        if doc.is_manifest and not c.version and c.spec:
            props.append({"name": "sbom-gate:version-constraint", "value": c.spec[:100]})
            issues.append(issue("SBS_RANGE_VERSION", "LOW", _loc(doc, c), f"{c.name}: manifest constraint '{c.spec[:60]}' is a range; component recorded without a resolved version.",
                                "Generate the SBOM from a lockfile for resolved versions."))
        if c.kind == "git":
            issues.append(issue("SBS_GIT_COMPONENT", "INFO", _loc(doc, c), f"{c.name}: git dependency included.", ""))
        if props:
            entry["properties"] = props
        for s in c.sources:
            if url_credential_kinds(s):
                issues.append(issue("SBS_CREDENTIALS_REMOVED", "INFO", _loc(doc, c), f"{c.name}: credentials removed from source URL in the generated SBOM.", ""))
        comps_out.append(entry)
    comps_out.sort(key=lambda e: (e["name"].lower(), e.get("version") or "", e["bom-ref"]))
    root = doc.root
    root_name = (root.name if root and root.name else "") or Path(doc.meta.get("display", "project")).stem or "project"
    root_entry: dict = {"type": "application", "bom-ref": f"root:{root_name}", "name": root_name}
    if root and root.version:
        root_entry["version"] = root.version
    if root and root.licenses:
        le = _stub_licenses(root.licenses)
        if le:
            root_entry["licenses"] = le
    digest = doc.meta.get("text_norm_sha256") or doc.meta.get("text_sha256", "")
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/voni1004-png/sbom-gate-mcp#" + digest)
    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(),
            "tools": {"components": [{"type": "application", "name": "sbom-gate-mcp", "version": __version__, "publisher": "voni1004-png"}]},
            "component": root_entry,
        },
        "components": comps_out,
    }
    # dependencies graph when the lockfile carries edges
    deps_out: list[dict] = []
    root_children: list[str] = []
    has_edges = any(c.deps for c in comps)
    if has_edges:
        for c in comps:
            ref = refs.get(id(c))
            if not ref:
                continue
            targets: list[str] = []
            for d in c.deps:
                for t in by_name.get(normalize_name(d, c.ecosystem), []):
                    if t != ref and t not in targets:
                        targets.append(t)
            deps_out.append({"ref": ref, "dependsOn": sorted(targets)})
        depended = {t for d in deps_out for t in d["dependsOn"]}
        root_children = sorted(refs[id(c)] for c in comps if id(c) in refs and refs[id(c)] not in depended)
        bom["dependencies"] = [{"ref": root_entry["bom-ref"], "dependsOn": root_children}] + sorted(deps_out, key=lambda d: d["ref"])
    return bom, issues


def sbom_generate_stub(path: str | None = None, content: str | None = None, format: str | None = None, filename_hint: str | None = None,
                       verbose: bool = False, max_issues: int | None = None) -> dict:
    import json as _json
    _limit(verbose, max_issues)
    doc = _parse(path, content, format, filename_hint=filename_hint, allowed=_STUB_FORMATS + ("auto",))
    if doc.is_sbom or doc.fmt == "go.sum":
        raise InputError("SBG_FORMAT_UNSUPPORTED", f"sbom_generate_stub expects a lockfile or manifest (detected: {doc.fmt}).",
                         "Supported: package-lock.json, uv.lock, poetry.lock, requirements.txt, Cargo.lock, pyproject.toml, package.json.")
    bom, issues = build_stub(doc)
    text = _json.dumps(bom, ensure_ascii=False, indent=2)
    # self-validation
    vdoc = parse_document("generated.cdx.json", text, "cyclonedx")
    vissues: list[dict] = []
    _validate_cyclonedx(vdoc, vissues)
    vcounts = Counter(i["severity"] for i in vissues)
    score = _risk_score(issues)
    summary = {"headline": f"Generated CycloneDX 1.5 snapshot with {len(bom['components'])} component(s) from {doc.fmt}.", "score": score,
               "format": doc.fmt, "component_count": len(bom["components"]),
               "self_validation": {k.lower() + "_count": vcounts.get(k, 0) for k in SEVERITIES}}
    override = None
    status_issues = issues + [dict(i, code="SBS_SELF_" + i["code"]) for i in vissues if i["severity"] in ("HIGH", "CRITICAL")]
    nxt = "Validate the snapshot with sbom_validate and check licenses with sbom_check_licenses. Enrich licenses/hashes from authoritative metadata if missing."
    return envelope(T_STUB, status_issues, summary, {"sbom": bom, "sbom_json": text}, nxt, verbose, max_issues, False, override)
