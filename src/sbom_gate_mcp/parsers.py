"""Parsers and the normalized dependency model for sbom-gate-mcp.

Understands CycloneDX JSON (1.4/1.5/1.6), SPDX JSON (2.2/2.3) and common lockfiles /
manifests (package-lock.json, uv.lock, poetry.lock, requirements.txt, Cargo.lock, go.sum,
pyproject.toml, package.json) and converts them into a common list of components.
Pure standard library, fully offline.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

from .security import GateError, redact_url, url_credential_kinds, url_scheme

MAX_JSON_DEPTH = 64
MAX_COMPONENTS = 50_000
MAX_EDGES = 250_000
MAX_TOML_DEPTH_HINT = 200

SBOM_FORMATS = ("cyclonedx", "spdx")
LOCK_FORMATS = ("package-lock", "uv.lock", "poetry.lock", "requirements", "Cargo.lock", "go.sum", "pyproject", "package.json")
ALL_FORMATS = SBOM_FORMATS + LOCK_FORMATS


# ------------------------------------------------------------------ safe loading

def _json_depth_scan(text: str) -> int:
    depth = 0
    maxd = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > maxd:
                maxd = depth
                if maxd > MAX_JSON_DEPTH:
                    raise GateError("SBG_SIZE_LIMIT", f"JSON nesting exceeds the depth limit ({MAX_JSON_DEPTH}).")
        elif ch in "]}":
            depth -= 1
    return maxd


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise GateError("SBG_PARSE_ERROR", "JSON object contains duplicate keys.", "Remove duplicate keys; parsers disagree on which value wins.")
        out[k] = v
    return out


def _reject_const(name: str) -> Any:
    raise GateError("SBG_PARSE_ERROR", "JSON contains a non-standard constant (NaN/Infinity).")


def load_json(text: str) -> Any:
    _json_depth_scan(text)
    try:
        return json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_const, parse_float=_finite_float)
    except GateError:
        raise
    except json.JSONDecodeError as e:
        raise GateError("SBG_PARSE_ERROR", f"Invalid JSON at line {e.lineno}, column {e.colno}.", "Fix the JSON syntax.") from None
    except RecursionError:
        raise GateError("SBG_SIZE_LIMIT", "JSON nesting is too deep to process safely.") from None
    except ValueError:
        raise GateError("SBG_PARSE_ERROR", "JSON could not be parsed (number too long or invalid value).") from None


def _finite_float(s: str) -> float:
    import math
    if len(s) > 64:
        raise GateError("SBG_PARSE_ERROR", "JSON number is too long.")
    v = float(s)
    if not math.isfinite(v):
        raise GateError("SBG_PARSE_ERROR", "JSON contains a non-finite number.")
    return v


def _toml_depth(obj: Any, d: int = 0) -> int:
    if d > MAX_TOML_DEPTH_HINT:
        return d
    best = d
    if isinstance(obj, dict):
        for v in obj.values():
            best = max(best, _toml_depth(v, d + 1))
    elif isinstance(obj, list):
        for v in obj:
            best = max(best, _toml_depth(v, d + 1))
    return best


def _toml_prescan_depth(text: str) -> int:
    """Bracket nesting depth outside TOML strings and comments (handles ''' / \"\"\" and escapes)."""
    depth = 0
    maxd = 0
    i = 0
    n = len(text)
    state = None  # None | 'b' | 'l' | 'mb' | 'ml'
    while i < n:
        ch = text[i]
        if state is None:
            if ch == "#":
                j = text.find("\n", i)
                i = n if j < 0 else j
                continue
            if text.startswith('"""', i):
                state = "mb"; i += 3; continue
            if text.startswith("'''", i):
                state = "ml"; i += 3; continue
            if ch == '"':
                state = "b"; i += 1; continue
            if ch == "'":
                state = "l"; i += 1; continue
            if ch in "[{":
                depth += 1
                maxd = max(maxd, depth)
                if maxd > MAX_JSON_DEPTH:
                    raise GateError("SBG_SIZE_LIMIT", f"TOML nesting exceeds the depth limit ({MAX_JSON_DEPTH}).")
            elif ch in "]}":
                depth = max(0, depth - 1)
            i += 1
        elif state == "b":
            if ch == "\\":
                i += 2; continue
            if ch == '"' or ch == "\n":
                state = None
            i += 1
        elif state == "l":
            if ch == "'" or ch == "\n":
                state = None
            i += 1
        elif state == "mb":
            if ch == "\\":
                i += 2; continue
            if text.startswith('"""', i):
                state = None; i += 3; continue
            i += 1
        else:  # ml
            if text.startswith("'''", i):
                state = None; i += 3; continue
            i += 1
    return maxd


def load_toml(text: str) -> dict:
    _toml_prescan_depth(text)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise GateError("SBG_PARSE_ERROR", "Invalid TOML syntax.", "Fix the TOML syntax (line details are omitted for safety).") from None
    except RecursionError:
        raise GateError("SBG_SIZE_LIMIT", "TOML nesting is too deep to process safely.") from None
    try:
        if _toml_depth(data) > MAX_JSON_DEPTH:
            raise GateError("SBG_SIZE_LIMIT", "TOML structure is too deeply nested.")
    except RecursionError:
        raise GateError("SBG_SIZE_LIMIT", "TOML structure is too deeply nested.") from None
    return data


# ------------------------------------------------------------------ model

@dataclass
class Component:
    name: str
    version: str | None = None
    ecosystem: str = "generic"
    purl: str | None = None
    hashes: list[dict] = field(default_factory=list)  # {"alg": "SHA-256", "value": hex}
    licenses: list[str] = field(default_factory=list)
    ref: str | None = None
    sources: list[str] = field(default_factory=list)  # raw source / download URLs
    spec: str | None = None  # original version specifier (manifests)
    kind: str = "registry"  # registry | git | url | path | workspace | editable | virtual
    pin_ref: str | None = None  # git revision
    dev: bool = False
    root: bool = False
    location: str = ""
    deps: list[str] = field(default_factory=list)  # dependency names or refs

    def key(self) -> str:
        return f"{self.ecosystem}:{normalize_name(self.name, self.ecosystem)}"

    def label(self) -> str:
        return f"{self.name}@{self.version}" if self.version else self.name


@dataclass
class Document:
    fmt: str
    name: str  # display name of the input
    components: list[Component] = field(default_factory=list)
    raw: Any = None
    root: Component | None = None
    graph: dict[str, list[str]] = field(default_factory=dict)  # ref -> [refs]
    meta: dict = field(default_factory=dict)
    is_manifest: bool = False

    @property
    def is_sbom(self) -> bool:
        return self.fmt in SBOM_FORMATS


def normalize_name(name: str, ecosystem: str) -> str:
    n = (name or "").strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", n).lower()
    if ecosystem == "npm":
        return n.lower()
    if ecosystem == "cargo":
        return n.lower()
    return n


_HASH_ALGS = {
    "sha256": "SHA-256", "sha-256": "SHA-256", "sha512": "SHA-512", "sha-512": "SHA-512",
    "sha384": "SHA-384", "sha-384": "SHA-384", "sha1": "SHA-1", "sha-1": "SHA-1", "md5": "MD5",
    "sha3-256": "SHA3-256", "sha3-512": "SHA3-512", "blake2b-256": "BLAKE2b-256", "blake3": "BLAKE3",
}


def norm_alg(alg: str) -> str:
    a = (alg or "").strip().lower()
    return _HASH_ALGS.get(a, (alg or "").strip().upper())


_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def parse_integrity(value: str) -> list[dict]:
    """Parse npm SRI integrity ('sha512-<b64> sha256-<b64>') or 'sha256:<hex>' into hash dicts (hex)."""
    import base64
    out: list[dict] = []
    if not isinstance(value, str):
        return out
    for part in value.split():
        if "-" in part and ":" not in part.split("-", 1)[0]:
            alg, b64 = part.split("-", 1)
            b64 = b64.split("?", 1)[0]
            if not _B64_RE.match(b64) or len(b64) > 200:
                continue
            try:
                raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
            except Exception:
                continue
            out.append({"alg": norm_alg(alg), "value": raw.hex()})
        elif ":" in part:
            alg, hx = part.split(":", 1)
            if re.fullmatch(r"[0-9a-fA-F]{8,256}", hx):
                out.append({"alg": norm_alg(alg), "value": hx.lower()})
    return out


# ------------------------------------------------------------------ detection

def detect_format(display_name: str, text: str) -> str:
    base = display_name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        try:
            obj = load_json(text)
        except GateError:
            # Malformed JSON, duplicate keys, non-finite numbers: report the parse error itself.
            raise
        if isinstance(obj, dict):
            if obj.get("bomFormat") == "CycloneDX" or ("specVersion" in obj and ("components" in obj or "metadata" in obj) and "spdxVersion" not in obj):
                return "cyclonedx"
            if "spdxVersion" in obj or str(obj.get("SPDXID", "")) == "SPDXRef-DOCUMENT":
                return "spdx"
            if base == "package-lock.json" or base == "npm-shrinkwrap.json" or "lockfileVersion" in obj:
                return "package-lock"
            if base == "package.json" or any(k in obj for k in ("dependencies", "devDependencies", "peerDependencies")) and "name" in obj:
                return "package.json"
        if base.endswith(".json"):
            raise GateError("SBG_FORMAT_UNKNOWN", "JSON input is not a recognized SBOM, lockfile or manifest.",
                            "Supported: CycloneDX JSON, SPDX JSON, package-lock.json, package.json.")
    if base in ("uv.lock",):
        return "uv.lock"
    if base in ("poetry.lock",):
        return "poetry.lock"
    if base in ("cargo.lock",):
        return "Cargo.lock"
    if base == "go.sum":
        return "go.sum"
    if base == "pyproject.toml":
        return "pyproject"
    if base.startswith("requirements") and base.endswith((".txt", ".in")) or base in ("requirements",):
        return "requirements"
    if base.endswith(".toml"):
        try:
            data = load_toml(text)
        except GateError:
            data = {}
        if isinstance(data.get("package"), list) and any(isinstance(p, dict) and "source" in p and isinstance(p.get("source"), dict) for p in data["package"][:5]):
            return "uv.lock"
        if "metadata" in data and isinstance(data.get("package"), list):
            return "poetry.lock"
        if "package" in data and isinstance(data.get("package"), list):
            return "Cargo.lock"
        if "project" in data or "tool" in data:
            return "pyproject"
    if base.endswith(".cdx.json"):
        return "cyclonedx"
    if base.endswith(".spdx.json"):
        return "spdx"
    # content sniffing for inline input
    if re.search(r"(?m)^\s*\[\[package\]\]", text):
        if re.search(r"(?m)^\s*checksum\s*=", text) or re.search(r'(?m)^\s*source\s*=\s*"registry\+', text):
            return "Cargo.lock"
        if re.search(r"(?m)^\s*(?:sdist|wheels)\s*=", text) or re.search(r"(?m)^\s*source\s*=\s*\{\s*(?:registry|git|url|virtual|editable|directory)", text):
            return "uv.lock"
        return "poetry.lock"
    if re.search(r"(?m)^\S+\s+v\d\S*\s+h1:", text):
        return "go.sum"
    if re.search(r"(?m)^\s*\[(?:project|tool\.poetry|build-system)\]", text):
        return "pyproject"
    if re.search(r"(?m)^\s*[A-Za-z0-9][A-Za-z0-9._\-]*\s*(?:\[[^\]]*\])?\s*(?:===|==|>=|<=|~=|!=|>|<|$|;)", text) or "--hash" in text:
        return "requirements"
    raise GateError("SBG_FORMAT_UNKNOWN", "Input format could not be recognized.",
                    "Supported: CycloneDX JSON, SPDX JSON, package-lock.json, uv.lock, poetry.lock, requirements.txt, Cargo.lock, go.sum, pyproject.toml, package.json.")


# ------------------------------------------------------------------ PURL

PURL_RE = re.compile(
    r"^pkg:(?P<type>[a-z][a-z0-9.+-]*)/(?P<rest>[^\s#?]+)(?:\?(?P<qualifiers>[^#\s]*))?(?:#(?P<subpath>[^\s]*))?$"
)
_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def validate_purl(purl: object) -> str | None:
    """Return None if valid, else a short reason."""
    if not isinstance(purl, str) or not purl:
        return "purl is empty or not a string"
    if len(purl) > 1024:
        return "purl is too long"
    m = PURL_RE.match(purl)
    if not m:
        if purl.lower().startswith("pkg:") and purl != purl.lower().split("/", 1)[0] + purl[len(purl.split("/", 1)[0]):] and not purl.startswith("pkg:" + purl[4:].split("/", 1)[0].lower()):
            return "purl type must be lowercase"
        return "purl does not match pkg:<type>/<namespace>/<name>@<version>"
    rest = m.group("rest")
    if _PCT_RE.search(purl):
        return "purl contains an invalid percent-encoding"
    segs = [s for s in rest.split("/")]
    if any(s == "" for s in segs):
        return "purl contains an empty path segment"
    name = segs[-1]
    if name.startswith("@"):
        return "purl name is empty"
    if "@" in name:
        nm, ver = name.split("@", 1)
        if not nm:
            return "purl name is empty"
        if not ver:
            return "purl version is empty after '@'"
    return None


def purl_parts(purl: str) -> dict | None:
    m = PURL_RE.match(purl or "")
    if not m:
        return None
    from urllib.parse import unquote
    segs = m.group("rest").split("/")
    name = unquote(segs[-1])
    version = None
    if "@" in name[1:] or (name.startswith("@") is False and "@" in name):
        idx = name.rfind("@")
        if idx > 0:
            name, version = name[:idx], name[idx + 1:]
    ns = "/".join(unquote(s) for s in segs[:-1]) or None
    return {"type": m.group("type"), "namespace": ns, "name": name, "version": version}


def make_purl(ecosystem: str, name: str, version: str | None) -> str | None:
    from urllib.parse import quote
    if not name:
        return None
    if ecosystem == "npm":
        if name.startswith("@") and "/" in name:
            ns, nm = name.split("/", 1)
            path = quote(ns, safe="") + "/" + quote(nm, safe="")
        else:
            path = quote(name.lower(), safe="")
        p = "pkg:npm/" + path
    elif ecosystem == "pypi":
        p = "pkg:pypi/" + quote(normalize_name(name, "pypi"), safe="")
    elif ecosystem == "cargo":
        p = "pkg:cargo/" + quote(name, safe="")
    elif ecosystem == "golang":
        parts = name.split("/")
        p = "pkg:golang/" + "/".join(quote(s, safe="") for s in parts)
    else:
        p = "pkg:generic/" + quote(name, safe="")
    if version:
        p += "@" + quote(str(version), safe=".+-_")
    return p


# ------------------------------------------------------------------ version helpers

_EXACT_RE = re.compile(r"^[vV]?\d+(?:\.\d+)*(?:[-+._]?[0-9A-Za-z.\-+]+)?$")


def is_exact_version(v: object) -> bool:
    if not isinstance(v, str) or not v.strip():
        return False
    s = v.strip()
    if any(c in s for c in "^~*<>=|, ") or s.lower() in ("latest", "next", "*"):
        return False
    if s.startswith(("git", "http", "file:", "link:", "workspace:", "npm:", "github:")):
        return False
    return bool(_EXACT_RE.match(s))


def version_key(v: str | None) -> tuple | None:
    """Loose ordering key approximating SemVer / PEP 440 precedence.

    Returns (epoch, release_tuple, stage, stage_num, post_flag, post_num) or None if unparseable.
    Build metadata (+...) is ignored. Stages: dev=-3, alpha=-2, beta=-1, rc=-0.5, final=0.
    """
    if not isinstance(v, str) or not v:
        return None
    s = v.strip().lstrip("vV=").split("+", 1)[0].lower()
    epoch = 0
    m = re.match(r"^(\d+)!(.*)$", s)
    if m:
        epoch = int(m.group(1))
        s = m.group(2)
    m = re.match(r"^(\d+(?:[.\-_](?=\d)\d+)*)(.*)$", s.replace("-", ".").replace("_", "."))
    if not m:
        return None
    nums = tuple(int(x) for x in re.split(r"[.\-_]", m.group(1))[:8])
    nums = nums + (0,) * (4 - len(nums)) if len(nums) < 4 else nums
    rest = m.group(2).lstrip(".-_")
    stage, snum = 0.0, 0
    post_flag, post_num = 0, 0
    if rest:
        pm = re.search(r"(?:^|[.\-_])post\.?(\d*)", rest)
        if pm:
            post_flag, post_num = 1, int(pm.group(1) or 0)
            rest = rest[: pm.start()] + rest[pm.end():]
        dm = re.match(r"^\.?dev\.?(\d*)", rest)
        pre = re.match(r"^(a|alpha|b|beta|c|rc|pre|preview)\.?(\d*)", rest)
        if dm and not pre:
            stage, snum = -3.0, int(dm.group(1) or 0)
        elif pre:
            kind = pre.group(1)
            stage = {"a": -2.0, "alpha": -2.0, "b": -1.0, "beta": -1.0, "c": -0.5, "rc": -0.5, "pre": -0.5, "preview": -0.5}[kind]
            snum = int(pre.group(2) or 0)
            if re.search(r"dev\.?\d*", rest[pre.end():]):
                stage -= 0.1
        elif rest:
            return None
    return (epoch, nums, stage, snum, post_flag, post_num)


def compare_versions(a: str | None, b: str | None) -> str:
    """Compare a (base) -> b (head): 'upgrade' | 'downgrade' | 'changed' | 'same'."""
    if a == b:
        return "same"
    ka, kb = version_key(a), version_key(b)
    if ka is None or kb is None:
        return "changed"
    if ka == kb:
        return "same"
    return "upgrade" if kb > ka else "downgrade"


_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def is_commit_sha(ref: str | None) -> bool:
    return bool(ref) and bool(_FULL_SHA_RE.match(ref or ""))


# ------------------------------------------------------------------ CycloneDX / SPDX parsing

def _lic_from_cdx(lics: Any) -> list[str]:
    out: list[str] = []
    if isinstance(lics, dict):
        lics = [lics]
    if not isinstance(lics, list):
        return out
    for entry in lics:
        if isinstance(entry, str):
            out.append(entry)
            continue
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("expression"), str):
            out.append(entry["expression"])
            continue
        lic = entry.get("license")
        if isinstance(lic, dict):
            val = lic.get("id") or lic.get("name")
            if isinstance(val, str):
                out.append(val)
        elif isinstance(lic, str):
            out.append(lic)
    return out


def _cdx_components(items: Any, out: list[Component], loc_prefix: str, depth: int = 0) -> None:
    if not isinstance(items, list):
        return
    if depth > 16:
        raise GateError("SBG_SIZE_LIMIT", "CycloneDX nested components exceed the nesting limit (16).")
    for i, c in enumerate(items):
        if len(out) >= MAX_COMPONENTS:
            raise GateError("SBG_SIZE_LIMIT", f"SBOM contains more than {MAX_COMPONENTS} components.")
        if not isinstance(c, dict):
            out.append(Component(name="<invalid>", kind="invalid", location=f"{loc_prefix}[{i}]"))
            continue
        comp = Component(
            name=str(c.get("name")) if c.get("name") is not None else "",
            version=str(c.get("version")) if isinstance(c.get("version"), (str, int, float)) else None,
            location=f"{loc_prefix}[{i}]",
        )
        comp.ref = c.get("bom-ref") if isinstance(c.get("bom-ref"), str) else None
        comp.purl = c.get("purl") if isinstance(c.get("purl"), str) else None
        comp.meta_type = c.get("type")  # type: ignore[attr-defined]
        if comp.purl:
            pp = purl_parts(comp.purl)
            if pp:
                comp.ecosystem = pp["type"]
        for h in c.get("hashes") or [] if isinstance(c.get("hashes"), list) else []:
            if isinstance(h, dict) and isinstance(h.get("content"), str):
                comp.hashes.append({"alg": norm_alg(str(h.get("alg", ""))), "value": h["content"].lower()})
        comp.licenses = _lic_from_cdx(c.get("licenses"))
        for er in c.get("externalReferences") or [] if isinstance(c.get("externalReferences"), list) else []:
            if isinstance(er, dict) and isinstance(er.get("url"), str):
                comp.sources.append(er["url"])
        out.append(comp)
        if isinstance(c.get("components"), list):
            _cdx_components(c["components"], out, f"{loc_prefix}[{i}].components", depth + 1)


def parse_cyclonedx(obj: Any, name: str) -> Document:
    if not isinstance(obj, dict):
        raise GateError("SBG_PARSE_ERROR", "CycloneDX document must be a JSON object.")
    doc = Document(fmt="cyclonedx", name=name, raw=obj)
    comps: list[Component] = []
    _cdx_components(obj.get("components"), comps, "components")
    doc.components = comps
    svc_refs = []
    for s in obj.get("services") or [] if isinstance(obj.get("services"), list) else []:
        if isinstance(s, dict) and isinstance(s.get("bom-ref"), str):
            svc_refs.append(s["bom-ref"])
    doc.meta["service_refs"] = svc_refs
    meta = obj.get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("component"), dict):
        rc = meta["component"]
        doc.root = Component(name=str(rc.get("name") or ""), version=str(rc["version"]) if rc.get("version") is not None else None,
                             ref=rc.get("bom-ref") if isinstance(rc.get("bom-ref"), str) else None, root=True, location="metadata.component")
        for er in rc.get("externalReferences") or [] if isinstance(rc.get("externalReferences"), list) else []:
            if isinstance(er, dict) and isinstance(er.get("url"), str):
                doc.root.sources.append(er["url"])
    deps = obj.get("dependencies")
    if isinstance(deps, list):
        for d in deps:
            if isinstance(d, dict) and isinstance(d.get("ref"), str):
                on = d.get("dependsOn")
                doc.graph.setdefault(d["ref"], [])
                if isinstance(on, list):
                    doc.graph[d["ref"]].extend(x for x in on if isinstance(x, str))
    return doc


def parse_spdx(obj: Any, name: str) -> Document:
    if not isinstance(obj, dict):
        raise GateError("SBG_PARSE_ERROR", "SPDX document must be a JSON object.")
    doc = Document(fmt="spdx", name=name, raw=obj)
    pkgs = obj.get("packages")
    if isinstance(pkgs, list):
        if len(pkgs) > MAX_COMPONENTS:
            raise GateError("SBG_SIZE_LIMIT", f"SBOM contains more than {MAX_COMPONENTS} packages.")
        for i, p in enumerate(pkgs):
            if not isinstance(p, dict):
                doc.components.append(Component(name="<invalid>", kind="invalid", location=f"packages[{i}]"))
                continue
            comp = Component(
                name=str(p.get("name")) if p.get("name") is not None else "",
                version=str(p["versionInfo"]) if isinstance(p.get("versionInfo"), (str, int, float)) else None,
                ref=p.get("SPDXID") if isinstance(p.get("SPDXID"), str) else None,
                location=f"packages[{i}]",
            )
            for er in p.get("externalRefs") or [] if isinstance(p.get("externalRefs"), list) else []:
                if isinstance(er, dict) and str(er.get("referenceType", "")).lower() == "purl" and isinstance(er.get("referenceLocator"), str):
                    comp.purl = er["referenceLocator"]
                    pp = purl_parts(comp.purl)
                    if pp:
                        comp.ecosystem = pp["type"]
            for h in p.get("checksums") or [] if isinstance(p.get("checksums"), list) else []:
                if isinstance(h, dict) and isinstance(h.get("checksumValue"), str):
                    comp.hashes.append({"alg": norm_alg(str(h.get("algorithm", ""))), "value": h["checksumValue"].lower()})
            vals = [p.get(k).strip() for k in ("licenseConcluded", "licenseDeclared") if isinstance(p.get(k), str) and p.get(k).strip()]
            spec = [v for v in vals if v.upper() not in ("NOASSERTION", "NONE")]
            if spec:
                comp.licenses.append(spec[0])
            elif vals:
                comp.licenses.append(vals[0])
            dl = p.get("downloadLocation")
            if isinstance(dl, str) and "://" in dl:
                comp.sources.append(dl)
            doc.components.append(comp)
    rels = obj.get("relationships")
    if isinstance(rels, list):
        for r in rels:
            if not isinstance(r, dict):
                continue
            a, b, t = r.get("spdxElementId"), r.get("relatedSpdxElement"), str(r.get("relationshipType", "")).upper()
            if not isinstance(a, str) or not isinstance(b, str):
                continue
            if t == "DEPENDS_ON":
                doc.graph.setdefault(a, []).append(b)
            elif t == "DEPENDENCY_OF":
                doc.graph.setdefault(b, []).append(a)
            elif t == "DESCRIBES" and a == "SPDXRef-DOCUMENT":
                doc.meta.setdefault("describes", []).append(b)
    for coll in ("snippets",):
        for s in obj.get(coll) or [] if isinstance(obj.get(coll), list) else []:
            if isinstance(s, dict) and isinstance(s.get("SPDXID"), str):
                doc.meta.setdefault("extra_ids", []).append(s["SPDXID"])
    for e in obj.get("externalDocumentRefs") or [] if isinstance(obj.get("externalDocumentRefs"), list) else []:
        if isinstance(e, dict) and isinstance(e.get("externalDocumentId"), str):
            doc.meta.setdefault("external_docs", []).append(e["externalDocumentId"])
    if isinstance(obj.get("documentDescribes"), list):
        doc.meta["document_describes"] = [x for x in obj["documentDescribes"] if isinstance(x, str)]
    doc.meta["described_by"] = [
        r.get("spdxElementId") for r in (rels if isinstance(rels, list) else [])
        if isinstance(r, dict) and str(r.get("relationshipType", "")).upper() == "DESCRIBED_BY" and r.get("relatedSpdxElement") == "SPDXRef-DOCUMENT"
    ]
    return doc


# ------------------------------------------------------------------ graph cycles

def find_cycles(graph: dict[str, list[str]], max_cycles: int = 20) -> list[list[str]]:
    """Iterative DFS cycle detection; returns up to max_cycles cycles."""
    WHITE, GRAY, BLACK = 0, 1, 2
    color: dict[str, int] = {}
    cycles: list[list[str]] = []
    for start in list(graph.keys()):
        if color.get(start, WHITE) != WHITE:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        path: list[str] = [start]
        color[start] = GRAY
        while stack:
            node, idx = stack[-1]
            nbrs = graph.get(node, [])
            if idx < len(nbrs):
                stack[-1] = (node, idx + 1)
                nb = nbrs[idx]
                c = color.get(nb, WHITE)
                if c == GRAY:
                    if nb in path:
                        cyc = path[path.index(nb):] + [nb]
                        if cyc not in cycles:
                            cycles.append(cyc)
                            if len(cycles) >= max_cycles:
                                return cycles
                elif c == WHITE:
                    color[nb] = GRAY
                    stack.append((nb, 0))
                    path.append(nb)
            else:
                color[node] = BLACK
                stack.pop()
                path.pop()
    return cycles


# ------------------------------------------------------------------ lockfiles / manifests

def _npm_name_from_path(key: str) -> str:
    # node_modules/a/node_modules/@scope/b -> last segment
    parts = key.split("node_modules/")
    return parts[-1].strip("/") if len(parts) > 1 else key


def parse_package_lock(obj: Any, name: str) -> Document:
    if not isinstance(obj, dict):
        raise GateError("SBG_PARSE_ERROR", "package-lock.json must be a JSON object.")
    doc = Document(fmt="package-lock", name=name, raw=obj)
    lv = obj.get("lockfileVersion")
    doc.meta["lockfileVersion"] = lv
    pkgs = obj.get("packages")
    count = 0
    if isinstance(pkgs, dict):
        for key, p in pkgs.items():
            if not isinstance(p, dict):
                continue
            count += 1
            if count > MAX_COMPONENTS:
                raise GateError("SBG_SIZE_LIMIT", f"Lockfile contains more than {MAX_COMPONENTS} packages.")
            if key == "":
                doc.root = Component(name=str(p.get("name") or obj.get("name") or ""), version=p.get("version") if isinstance(p.get("version"), str) else None,
                                     ecosystem="npm", root=True, location="packages['']")
                doc.meta["root_entry"] = p
                continue
            if p.get("link") is True:
                kind = "workspace"
            elif p.get("bundled") is True or p.get("inBundle") is True:
                kind = "bundled"
            else:
                kind = "registry"
            nm = p.get("name") if isinstance(p.get("name"), str) else _npm_name_from_path(key)
            comp = Component(name=nm, version=p.get("version") if isinstance(p.get("version"), str) else None, ecosystem="npm",
                             dev=bool(p.get("dev")), location=f"packages[{key!r}]", kind=kind)
            res = p.get("resolved")
            if isinstance(res, str):
                comp.sources.append(res)
                if res.startswith(("git+", "git:", "github:")) or "git@" in res:
                    comp.kind = "git"
                    comp.pin_ref = res.rsplit("#", 1)[1] if "#" in res else None
                elif res.startswith(("file:", "../", "./")) or kind == "workspace":
                    comp.kind = "path" if kind != "workspace" else "workspace"
            integ = p.get("integrity")
            if isinstance(integ, str):
                comp.hashes = parse_integrity(integ)
            lic = p.get("license")
            if isinstance(lic, str):
                comp.licenses = [lic]
            elif isinstance(lic, list):
                comp.licenses = [x if isinstance(x, str) else (x.get("type", "") if isinstance(x, dict) else "") for x in lic]
            elif isinstance(lic, dict) and isinstance(lic.get("type"), str):
                comp.licenses = [lic["type"]]
            for dk in ("dependencies", "optionalDependencies"):
                if isinstance(p.get(dk), dict):
                    comp.deps.extend(str(k) for k in p[dk].keys())
            doc.components.append(comp)
    else:
        def walk(deps: Any, prefix: str, depth: int = 0) -> None:
            nonlocal count
            if not isinstance(deps, dict) or depth > 64:
                return
            for nm, p in deps.items():
                if not isinstance(p, dict):
                    continue
                count += 1
                if count > MAX_COMPONENTS:
                    raise GateError("SBG_SIZE_LIMIT", f"Lockfile contains more than {MAX_COMPONENTS} packages.")
                comp = Component(name=str(nm), version=p.get("version") if isinstance(p.get("version"), str) else None, ecosystem="npm",
                                 dev=bool(p.get("dev")), location=f"{prefix}[{nm!r}]")
                res = p.get("resolved")
                if isinstance(res, str):
                    comp.sources.append(res)
                    if res.startswith("git"):
                        comp.kind = "git"
                        comp.pin_ref = res.rsplit("#", 1)[1] if "#" in res else None
                if isinstance(p.get("integrity"), str):
                    comp.hashes = parse_integrity(p["integrity"])
                if isinstance(p.get("requires"), dict):
                    comp.deps.extend(str(k) for k in p["requires"].keys())
                doc.components.append(comp)
                walk(p.get("dependencies"), f"{prefix}[{nm!r}].dependencies", depth + 1)
        doc.root = Component(name=str(obj.get("name") or ""), version=obj.get("version") if isinstance(obj.get("version"), str) else None,
                             ecosystem="npm", root=True)
        walk(obj.get("dependencies"), "dependencies")
    return doc


def _hash_list_from(entries: Any) -> tuple[list[dict], list[str]]:
    hashes: list[dict] = []
    urls: list[str] = []
    if isinstance(entries, dict):
        entries = [entries]
    if isinstance(entries, list):
        for e in entries:
            if isinstance(e, dict):
                new = parse_integrity(e["hash"]) if isinstance(e.get("hash"), str) else []
                if isinstance(e.get("url"), str):
                    urls.append(e["url"])
                    for hsh in new:
                        hsh["kind"] = e["url"].rsplit("/", 1)[-1][:120]
                hashes.extend(new)
    return hashes, urls


def parse_uv_lock(data: dict, name: str) -> Document:
    doc = Document(fmt="uv.lock", name=name, raw=data)
    pkgs = data.get("package")
    if isinstance(pkgs, list):
        if len(pkgs) > MAX_COMPONENTS:
            raise GateError("SBG_SIZE_LIMIT", f"Lockfile contains more than {MAX_COMPONENTS} packages.")
        for i, p in enumerate(pkgs):
            if not isinstance(p, dict):
                continue
            src = p.get("source") if isinstance(p.get("source"), dict) else {}
            comp = Component(name=str(p.get("name") or ""), version=str(p["version"]) if p.get("version") is not None else None,
                             ecosystem="pypi", location=f"package[{i}]")
            if "registry" in src:
                comp.sources.append(str(src["registry"]))
            elif "git" in src:
                comp.kind = "git"
                g = str(src["git"])
                comp.sources.append(g)
                frag = g.split("#", 1)[1] if "#" in g else None
                q = g.split("?", 1)[1].split("#", 1)[0] if "?" in g else ""
                rev = None
                for kv in q.split("&"):
                    if kv.startswith("rev="):
                        rev = kv[4:]
                comp.pin_ref = frag or rev
            elif "url" in src:
                comp.kind = "url"
                comp.sources.append(str(src["url"]))
            elif any(k in src for k in ("path", "directory", "editable", "virtual")):
                comp.kind = "virtual" if "virtual" in src else ("editable" if "editable" in src else "path")
            hs, urls = _hash_list_from(p.get("sdist"))
            hw, urlw = _hash_list_from(p.get("wheels"))
            comp.hashes = hs + hw
            comp.sources.extend(urls + urlw)
            for d in p.get("dependencies") or [] if isinstance(p.get("dependencies"), list) else []:
                if isinstance(d, dict) and isinstance(d.get("name"), str):
                    comp.deps.append(d["name"])
            if comp.kind in ("virtual", "editable") and i == 0 or comp.kind == "virtual":
                if doc.root is None:
                    doc.root = comp
                    comp.root = True
                    continue
            doc.components.append(comp)
    return doc


def parse_poetry_lock(data: dict, name: str) -> Document:
    doc = Document(fmt="poetry.lock", name=name, raw=data)
    pkgs = data.get("package")
    if isinstance(pkgs, list):
        if len(pkgs) > MAX_COMPONENTS:
            raise GateError("SBG_SIZE_LIMIT", f"Lockfile contains more than {MAX_COMPONENTS} packages.")
        for i, p in enumerate(pkgs):
            if not isinstance(p, dict):
                continue
            comp = Component(name=str(p.get("name") or ""), version=str(p["version"]) if p.get("version") is not None else None,
                             ecosystem="pypi", location=f"package[{i}]")
            if isinstance(p.get("license"), str):
                comp.licenses = [p["license"]]
            src = p.get("source")
            if isinstance(src, dict):
                t = str(src.get("type", ""))
                if isinstance(src.get("url"), str):
                    comp.sources.append(src["url"])
                if t == "git":
                    comp.kind = "git"
                    comp.pin_ref = src.get("resolved_reference") if isinstance(src.get("resolved_reference"), str) else None
                    comp.spec = src.get("reference") if isinstance(src.get("reference"), str) else None
                elif t in ("url", "file"):
                    comp.kind = "url"
                elif t in ("directory",):
                    comp.kind = "path"
            files = p.get("files")
            if isinstance(files, list):
                for f in files:
                    if isinstance(f, dict) and isinstance(f.get("hash"), str):
                        new = parse_integrity(f["hash"])
                        for hsh in new:
                            if isinstance(f.get("file"), str):
                                hsh["kind"] = f["file"][:120]
                        comp.hashes.extend(new)
            meta = data.get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("files"), dict):
                for f in meta["files"].get(comp.name, []) or []:
                    if isinstance(f, dict) and isinstance(f.get("hash"), str):
                        new = parse_integrity(f["hash"])
                        for hsh in new:
                            if isinstance(f.get("file"), str):
                                hsh["kind"] = f["file"][:120]
                        comp.hashes.extend(new)
            if isinstance(p.get("dependencies"), dict):
                comp.deps.extend(str(k) for k in p["dependencies"].keys())
            doc.components.append(comp)
    return doc


_REQ_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[(?P<extras>[^\]]*)\])?\s*"
    r"(?:@\s*(?P<url>\S+)|(?P<specs>(?:===|==|~=|!=|<=|>=|<|>)[^;]*?))?\s*(?:;\s*(?P<marker>.*))?$"
)


def parse_requirements(text: str, name: str) -> Document:
    doc = Document(fmt="requirements", name=name, raw=text)
    logical: list[tuple[int, str]] = []
    buf = ""
    start = 0
    for n, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        logical.append((start, buf + line))
        buf = ""
    if buf:
        logical.append((start, buf))
    for n, line in logical:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = re.split(r"\s+#", s, maxsplit=1)[0].strip()
        if s.startswith("-"):
            opt = s.split(None, 1)
            flag = opt[0]
            val = opt[1].strip() if len(opt) > 1 else ""
            if "=" in flag:
                flag, val = flag.split("=", 1)
            if flag in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links"):
                doc.meta.setdefault("indexes", []).append((n, flag, val))
            elif flag in ("-e", "--editable"):
                comp = Component(name="<editable>", ecosystem="pypi", kind="editable", location=f"line {n}")
                comp.sources.append(val)
                egg = re.search(r"[#&]egg=([A-Za-z0-9._\-]+)", val)
                if egg:
                    comp.name = egg.group(1)
                if val.startswith(("git+", "git://")) or ".git" in val:
                    comp.kind = "git"
                    comp.pin_ref = val.split("#", 1)[0].rsplit("@", 1)[1] if "@" in val.split("#", 1)[0].split("://", 1)[-1] else None
                doc.components.append(comp)
            elif flag in ("-r", "--requirement", "-c", "--constraint"):
                doc.meta.setdefault("includes", []).append((n, val))
            elif flag == "--hash":
                if doc.components:
                    doc.components[-1].hashes.extend(parse_integrity(val))
            continue
        hashes = []
        if "--hash" in s:
            parts = s.split("--hash")
            s = parts[0].strip()
            for hp in parts[1:]:
                hashes.extend(parse_integrity(hp.strip().lstrip("=").strip()))
        m = _REQ_RE.match(s)
        if s.startswith(("git+", "git://", "hg+", "svn+", "bzr+", "http://", "https://")):
            comp = Component(name="<url>", ecosystem="pypi", location=f"line {n}")
            comp.sources.append(s.split(";", 1)[0].strip())
            comp.kind = "git" if s.startswith(("git+", "git://", "hg+", "svn+", "bzr+")) else "url"
            egg = re.search(r"[#&]egg=([A-Za-z0-9._\-]+)", s)
            if egg:
                comp.name = egg.group(1)
            if comp.kind == "git":
                ref = s.split("#", 1)[0].split(";", 1)[0]
                comp.pin_ref = ref.rsplit("@", 1)[1] if "@" in ref.split("://", 1)[-1] else None
            comp.hashes = hashes
            doc.components.append(comp)
            continue
        if not m:
            doc.meta.setdefault("unparsed", []).append(n)
            continue
        comp = Component(name=m.group("name"), ecosystem="pypi", location=f"line {n}")
        comp.hashes = hashes
        if m.group("url"):
            url = m.group("url").strip()
            comp.sources.append(url)
            comp.kind = "git" if url.startswith("git") else "url"
            if comp.kind == "git":
                ref = url.split("#", 1)[0]
                comp.pin_ref = ref.rsplit("@", 1)[1] if "@" in ref.split("://", 1)[-1] else None
        else:
            specs = (m.group("specs") or "").strip()
            comp.spec = specs or None
            if specs.startswith(("==", "===")) and "," not in specs and "*" not in specs:
                comp.version = specs.lstrip("=").strip()
        doc.components.append(comp)
    return doc


def parse_cargo_lock(data: dict, name: str) -> Document:
    doc = Document(fmt="Cargo.lock", name=name, raw=data)
    pkgs = data.get("package")
    if isinstance(pkgs, list):
        if len(pkgs) > MAX_COMPONENTS:
            raise GateError("SBG_SIZE_LIMIT", f"Lockfile contains more than {MAX_COMPONENTS} packages.")
        for i, p in enumerate(pkgs):
            if not isinstance(p, dict):
                continue
            comp = Component(name=str(p.get("name") or ""), version=str(p["version"]) if p.get("version") is not None else None,
                             ecosystem="cargo", location=f"package[{i}]")
            src = p.get("source")
            if isinstance(src, str):
                comp.sources.append(src)
                if src.startswith("git+"):
                    comp.kind = "git"
                    frag = src.rsplit("#", 1)[1] if "#" in src else None
                    # cargo records the resolved commit after '#'; the requested rev may precede '?'
                    comp.pin_ref = frag
            else:
                comp.kind = "workspace"
            if isinstance(p.get("checksum"), str):
                comp.hashes = [{"alg": "SHA-256", "value": p["checksum"].lower()}]
            if isinstance(p.get("dependencies"), list):
                comp.deps.extend(str(d).split(" ")[0] for d in p["dependencies"])
            if comp.kind == "workspace" and doc.root is None:
                doc.root = comp
                comp.root = True
                # keep workspace members as components too (they are project crates)
            doc.components.append(comp)
    md = data.get("metadata")
    if isinstance(md, dict):
        for k, v in md.items():
            if not isinstance(k, str) or not k.startswith("checksum ") or not isinstance(v, str):
                continue
            parts = k[len("checksum "):].split(" ")
            if len(parts) < 2:
                continue
            for comp in doc.components:
                if comp.name == parts[0] and (comp.version or "") == parts[1] and not comp.hashes and v.strip():
                    comp.hashes = [{"alg": "SHA-256", "value": v.lower()}]
    return doc


def parse_go_sum(text: str, name: str) -> Document:
    doc = Document(fmt="go.sum", name=name, raw=text)
    seen: dict[tuple[str, str], Component] = {}
    for n, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if len(parts) != 3:
            if line.strip():
                doc.meta.setdefault("unparsed", []).append(n)
            continue
        mod, ver, h = parts
        gomod = ver.endswith("/go.mod")
        ver_clean = ver[: -len("/go.mod")] if gomod else ver
        key = (mod, ver_clean)
        comp = seen.get(key)
        if comp is None:
            if len(seen) >= MAX_COMPONENTS:
                raise GateError("SBG_SIZE_LIMIT", f"go.sum contains more than {MAX_COMPONENTS} modules.")
            comp = Component(name=mod, version=ver_clean, ecosystem="golang", location=f"line {n}")
            comp.sources.append("https://proxy.golang.org")
            seen[key] = comp
            doc.components.append(comp)
        if h.startswith("h1:"):
            import base64
            kind = "go.mod" if gomod else "zip"
            try:
                hv = base64.b64decode(h[3:] + "=" * (-len(h[3:]) % 4)).hex()
                alg = "GO-H1"
            except Exception:
                hv, alg = h[3:], "H1"
            prev = [x for x in comp.hashes if x.get("kind") == kind]
            if prev and any(x["value"] != hv for x in prev):
                doc.meta.setdefault("gosum_conflicts", []).append((n, mod, ver_clean, kind))
            comp.hashes.append({"alg": alg, "value": hv, "kind": kind})
        else:
            doc.meta.setdefault("bad_hash", []).append(n)
    return doc


def _pep508_split(req: str) -> tuple[str, str | None, str | None]:
    m = _REQ_RE.match(req.strip())
    if not m:
        return req.strip(), None, None
    if m.group("url"):
        return m.group("name"), None, m.group("url").strip()
    return m.group("name"), (m.group("specs") or "").strip() or None, None


def parse_pyproject(data: dict, name: str) -> Document:
    doc = Document(fmt="pyproject", name=name, raw=data, is_manifest=True)
    proj = data.get("project") if isinstance(data.get("project"), dict) else {}
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) and isinstance(data.get("tool", {}).get("poetry"), dict) else {}
    root_name = proj.get("name") or poetry.get("name") or ""
    root_ver = proj.get("version") or poetry.get("version")
    doc.root = Component(name=str(root_name), version=str(root_ver) if root_ver is not None else None, ecosystem="pypi", root=True)
    lic = proj.get("license") or poetry.get("license")
    if isinstance(lic, str):
        doc.root.licenses = [lic]
    elif isinstance(lic, dict) and isinstance(lic.get("text"), str):
        doc.root.licenses = [lic["text"]]
    reqs: list[tuple[str, str]] = []
    if isinstance(proj.get("dependencies"), list):
        reqs += [(str(r), "project.dependencies") for r in proj["dependencies"] if isinstance(r, str)]
    opt = proj.get("optional-dependencies")
    if isinstance(opt, dict):
        for g, lst in opt.items():
            if isinstance(lst, list):
                reqs += [(str(r), f"project.optional-dependencies.{g}") for r in lst if isinstance(r, str)]
    bs = data.get("build-system")
    if isinstance(bs, dict) and isinstance(bs.get("requires"), list):
        reqs += [(str(r), "build-system.requires") for r in bs["requires"] if isinstance(r, str)]
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for g, lst in groups.items():
            if isinstance(lst, list):
                reqs += [(str(r), f"dependency-groups.{g}") for r in lst if isinstance(r, str)]
    for r, loc in reqs:
        nm, specs, url = _pep508_split(r)
        comp = Component(name=nm, ecosystem="pypi", spec=specs, location=loc)
        if url:
            comp.sources.append(url)
            comp.kind = "git" if url.startswith("git") else "url"
            if comp.kind == "git":
                ref = url.split("#", 1)[0]
                comp.pin_ref = ref.rsplit("@", 1)[1] if "@" in ref.split("://", 1)[-1] else None
        elif specs and specs.startswith(("==", "===")) and "," not in specs and "*" not in specs:
            comp.version = specs.lstrip("=").strip()
        doc.components.append(comp)
    pgroups = [(poetry.get("dependencies"), "tool.poetry.dependencies"), (poetry.get("dev-dependencies"), "tool.poetry.dev-dependencies")]
    if isinstance(poetry.get("group"), dict):
        for gname, gval in poetry["group"].items():
            if isinstance(gval, dict):
                pgroups.append((gval.get("dependencies"), f"tool.poetry.group.{gname}.dependencies"))
    for pdeps, ploc in pgroups:
      if isinstance(pdeps, dict):
            for nm, spec in pdeps.items():
                if nm.lower() == "python":
                    continue
                comp = Component(name=str(nm), ecosystem="pypi", location=ploc)
                if isinstance(spec, str):
                    comp.spec = spec
                    if re.fullmatch(r"=?\s*\d[\w.\-+!]*", spec.strip()):
                        comp.version = spec.strip().lstrip("=").strip()
                elif isinstance(spec, dict):
                    if isinstance(spec.get("version"), str):
                        comp.spec = spec["version"]
                        if re.fullmatch(r"=?\s*\d[\w.\-+!]*", spec["version"].strip()):
                            comp.version = spec["version"].strip().lstrip("=").strip()
                    if isinstance(spec.get("git"), str):
                        comp.kind = "git"
                        comp.sources.append(spec["git"])
                        comp.pin_ref = spec.get("rev") if isinstance(spec.get("rev"), str) else None
                    elif isinstance(spec.get("url"), str):
                        comp.kind = "url"
                        comp.sources.append(spec["url"])
                    elif isinstance(spec.get("path"), str):
                        comp.kind = "path"
                doc.components.append(comp)
    for src in poetry.get("source", []) if isinstance(poetry.get("source"), list) else []:
        if isinstance(src, dict) and isinstance(src.get("url"), str):
            doc.meta.setdefault("indexes", []).append((0, "tool.poetry.source", src["url"]))
    uv = data.get("tool", {}).get("uv", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(uv, dict):
        for idx in uv.get("index", []) if isinstance(uv.get("index"), list) else []:
            if isinstance(idx, dict) and isinstance(idx.get("url"), str):
                doc.meta.setdefault("indexes", []).append((0, "tool.uv.index", idx["url"]))
    return doc


def parse_package_json(obj: Any, name: str) -> Document:
    if not isinstance(obj, dict):
        raise GateError("SBG_PARSE_ERROR", "package.json must be a JSON object.")
    doc = Document(fmt="package.json", name=name, raw=obj, is_manifest=True)
    doc.root = Component(name=str(obj.get("name") or ""), version=obj.get("version") if isinstance(obj.get("version"), str) else None,
                         ecosystem="npm", root=True)
    lic = obj.get("license")
    if isinstance(lic, str):
        doc.root.licenses = [lic]
    elif isinstance(lic, dict) and isinstance(lic.get("type"), str):
        doc.root.licenses = [lic["type"]]
    elif isinstance(obj.get("licenses"), list):
        ids = [x.get("type") for x in obj["licenses"] if isinstance(x, dict) and isinstance(x.get("type"), str)]
        if ids:
            doc.root.licenses = ["(" + " OR ".join(ids) + ")"]
    for dk in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        d = obj.get(dk)
        if not isinstance(d, dict):
            continue
        for nm, spec in d.items():
            comp = Component(name=str(nm), ecosystem="npm", spec=str(spec) if spec is not None else None, location=dk, dev=(dk != "dependencies"))
            s = str(spec or "").strip()
            if is_exact_version(s):
                comp.version = s
            if s.startswith(("git", "github:", "bitbucket:", "gitlab:")) or "://" in s and not s.startswith(("http://", "https://")):
                comp.kind = "git"
                comp.sources.append(s)
                comp.pin_ref = s.rsplit("#", 1)[1] if "#" in s else None
            elif s.startswith(("http://", "https://")):
                comp.kind = "url"
                comp.sources.append(s)
            elif s.startswith(("file:", "link:", "workspace:", "portal:")):
                comp.kind = "path"
            doc.components.append(comp)
    for key in ("publishConfig",):
        pc = obj.get(key)
        if isinstance(pc, dict) and isinstance(pc.get("registry"), str):
            doc.meta.setdefault("indexes", []).append((0, "publishConfig.registry", pc["registry"]))
    return doc


def parse_document(display_name: str, text: str, fmt: str | None = None) -> Document:
    doc = _parse_document_inner(display_name, text, fmt)
    edges = sum(len(v) for v in doc.graph.values()) + sum(len(c.deps) for c in doc.components)
    if edges > MAX_EDGES:
        raise GateError("SBG_SIZE_LIMIT", f"Dependency graph has more than {MAX_EDGES} edges.")
    return doc


def _parse_document_inner(display_name: str, text: str, fmt: str | None = None) -> Document:
    fmt = fmt or detect_format(display_name, text)
    if fmt == "cyclonedx":
        return parse_cyclonedx(load_json(text), display_name)
    if fmt == "spdx":
        return parse_spdx(load_json(text), display_name)
    if fmt == "package-lock":
        return parse_package_lock(load_json(text), display_name)
    if fmt == "package.json":
        return parse_package_json(load_json(text), display_name)
    if fmt == "uv.lock":
        return parse_uv_lock(load_toml(text), display_name)
    if fmt == "poetry.lock":
        return parse_poetry_lock(load_toml(text), display_name)
    if fmt == "Cargo.lock":
        return parse_cargo_lock(load_toml(text), display_name)
    if fmt == "pyproject":
        return parse_pyproject(load_toml(text), display_name)
    if fmt == "requirements":
        return parse_requirements(text, display_name)
    if fmt == "go.sum":
        return parse_go_sum(text, display_name)
    raise GateError("SBG_FORMAT_UNKNOWN", "Unsupported format.")
