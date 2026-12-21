"""SPDX license expression parser, normalization and policy evaluation (offline)."""

from __future__ import annotations

import re

MAX_EXPR_LEN = 2000
MAX_EXPR_DEPTH = 32

# Canonical SPDX identifiers we recognize (subset covering common ecosystems).
_KNOWN = [
    "MIT", "MIT-0", "Apache-2.0", "Apache-1.1", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear", "0BSD", "ISC",
    "Unlicense", "CC0-1.0", "Zlib", "Python-2.0", "PSF-2.0", "BSL-1.0", "PostgreSQL", "X11", "NCSA", "WTFPL",
    "Artistic-2.0", "Artistic-1.0", "MPL-2.0", "MPL-1.1", "MPL-2.0-no-copyleft-exception", "EPL-1.0", "EPL-2.0",
    "CDDL-1.0", "CDDL-1.1", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later",
    "SSPL-1.0", "EUPL-1.1", "EUPL-1.2", "OSL-3.0", "CPAL-1.0", "RPL-1.5", "Sleepycat", "QPL-1.0", "BUSL-1.1",
    "CC-BY-4.0", "CC-BY-SA-4.0", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "OFL-1.1", "Unicode-DFS-2016", "Unicode-3.0",
    "BlueOak-1.0.0", "HPND", "AFL-3.0", "MS-PL", "MS-RL", "Ruby", "Beerware", "JSON", "curl", "OpenSSL", "Libpng",
    "bzip2-1.0.6", "FTL", "IJG", "ICU", "TCL", "W3C", "UPL-1.0", "LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "GPL-2.0", "GPL-3.0",
]
KNOWN_LOWER = {k.lower(): k for k in _KNOWN}

ALIASES = {
    "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache2": "Apache-2.0", "apache2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
    "apache-2.0 license": "Apache-2.0", "asl 2.0": "Apache-2.0",
    "mit license": "MIT", "mit licence": "MIT", "the mit license": "MIT", "expat": "MIT",
    "bsd-3": "BSD-3-Clause", "bsd 3-clause": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause", "3-clause bsd": "BSD-3-Clause", "bsd-2": "BSD-2-Clause", "bsd 2-clause": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause", "freebsd": "BSD-2-Clause",
    "isc license": "ISC", "isc license (iscl)": "ISC",
    "gplv2": "GPL-2.0-only", "gpl-2": "GPL-2.0-only", "gpl v2": "GPL-2.0-only", "gpl2": "GPL-2.0-only",
    "gplv2+": "GPL-2.0-or-later", "gpl-2+": "GPL-2.0-or-later", "gpl v2+": "GPL-2.0-or-later",
    "gplv3": "GPL-3.0-only", "gpl-3": "GPL-3.0-only", "gpl v3": "GPL-3.0-only", "gpl3": "GPL-3.0-only",
    "gplv3+": "GPL-3.0-or-later", "gpl-3+": "GPL-3.0-or-later", "gpl v3+": "GPL-3.0-or-later",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only", "gnu general public license v2 (gplv2)": "GPL-2.0-only",
    "agplv3": "AGPL-3.0-only", "agpl-3": "AGPL-3.0-only", "agpl v3": "AGPL-3.0-only", "agpl3": "AGPL-3.0-only",
    "agplv3+": "AGPL-3.0-or-later", "gnu affero general public license v3": "AGPL-3.0-only",
    "lgplv2": "LGPL-2.0-only", "lgplv2.1": "LGPL-2.1-only", "lgpl-2.1": "LGPL-2.1-only", "lgplv3": "LGPL-3.0-only",
    "lgpl-3": "LGPL-3.0-only", "lgplv3+": "LGPL-3.0-or-later", "lgplv2+": "LGPL-2.0-or-later",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mpl 2.0": "MPL-2.0", "mpl2": "MPL-2.0", "mpl-2": "MPL-2.0",
    "psf": "PSF-2.0", "python software foundation license": "PSF-2.0", "python": "Python-2.0",
    "public domain": "CC0-1.0", "zlib/libpng": "Zlib", "boost": "BSL-1.0",
    "boost software license 1.0 (bsl-1.0)": "BSL-1.0", "the unlicense": "Unlicense",
}

UNSPECIFIED = {"", "noassertion", "none", "unknown", "n/a", "na", "unspecified", "(none)"}
# npm "UNLICENSED" means proprietary / no license granted (NOT the public-domain "Unlicense").
PROPRIETARY = {"unlicensed", "proprietary", "commercial", "closed source", "see license in license", "see license in license.txt",
               "see license in license.md", "see license in copying"}
AMBIGUOUS = {"bsd", "bsd license", "apache", "gpl", "lgpl", "agpl", "gnu", "gnu gpl", "gnu lgpl"}

PERMISSIVE = {
    "MIT", "MIT-0", "Apache-2.0", "Apache-1.1", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear", "0BSD", "ISC",
    "Unlicense", "CC0-1.0", "Zlib", "Python-2.0", "PSF-2.0", "BSL-1.0", "PostgreSQL", "X11", "NCSA", "WTFPL",
    "Artistic-2.0", "CC-BY-4.0", "BlueOak-1.0.0", "HPND", "UPL-1.0", "Unicode-DFS-2016", "Unicode-3.0", "curl",
    "Libpng", "bzip2-1.0.6", "FTL", "IJG", "ICU", "W3C", "OpenSSL", "Beerware", "JSON", "zlib",
}
WEAK_COPYLEFT = {
    "MPL-2.0", "MPL-1.1", "MPL-2.0-no-copyleft-exception", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1",
    "LGPL-2.0", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later", "MS-PL", "MS-RL", "Ruby", "Artistic-1.0", "AFL-3.0",
}
STRONG_COPYLEFT_PREFIX = ("GPL-", "AGPL-", "SSPL", "EUPL-", "OSL-", "CPAL-", "RPL-", "Sleepycat", "QPL-")
NETWORK_OR_PROPRIETARY = {"BUSL-1.1", "CC-BY-NC-4.0", "CC-BY-NC-SA-4.0"}
WITH_ALLOWED = {
    "classpath-exception-2.0": ("GPL-2.0", "GPL-3.0"),
    "gcc-exception-3.1": ("GPL-3.0",), "gcc-exception-2.0": ("GPL-2.0",),
    "autoconf-exception-3.0": ("GPL-3.0",), "autoconf-exception-2.0": ("GPL-2.0",),
    "bison-exception-2.2": ("GPL-2.0", "GPL-3.0"), "bison-exception-1.24": ("GPL-2.0",),
    "llvm-exception": ("Apache-2.0",),
    "openjdk-assembly-exception-1.0": ("GPL-2.0",),
    "gpl-3.0-linking-exception": ("GPL-3.0",), "gpl-3.0-linking-source-exception": ("GPL-3.0",),
    "universal-foss-exception-1.0": ("GPL-2.0", "GPL-3.0"),
    "ocaml-lgpl-linking-exception": ("LGPL-2.1", "LGPL-2.0", "OGASL"),
    "qt-lgpl-exception-1.1": ("LGPL-2.1",), "qt-gpl-exception-1.0": ("GPL-3.0",),
    "wxwindows-exception-3.1": ("LGPL-2.0", "GPL-2.0"), "bootloader-exception": ("GPL-2.0", "GPL-3.0"),
    "linux-syscall-note": ("GPL-2.0",), "fltk-exception": ("LGPL-2.0", "GPL-2.0"),
    "freertos-exception-2.0": ("GPL-2.0",), "swift-exception": ("Apache-2.0",),
    "gnu-compiler-exception": ("GPL-2.0", "GPL-3.0"), "libtool-exception": ("GPL-2.0",),
}

POLICIES = ("no-strong-copyleft", "permissive-only", "custom")


def is_unspecified(value: object) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return True
    return value.strip().strip("()").strip().lower() in UNSPECIFIED


def normalize_license(value: str) -> tuple[str, bool]:
    """Return (normalized expression, changed?) for common non-SPDX spellings."""
    v = " ".join(value.strip().split())
    low = v.lower()
    if low in AMBIGUOUS:
        return v, False
    if low in ALIASES:
        return ALIASES[low], True
    if low in KNOWN_LOWER:
        canon = KNOWN_LOWER[low]
        return canon, canon != v
    # legacy "A/B" dual licensing
    if "/" in v and not v.lower().startswith("licenseref") and "://" not in v:
        parts = [p.strip() for p in v.split("/")]
        if len(parts) > 1 and all(p.lower() in ALIASES or p.lower() in KNOWN_LOWER for p in parts):
            return "(" + " OR ".join(normalize_license(p)[0] for p in parts) + ")", True
    return v, False


def classify_id(lic: str) -> str:
    """permissive | weak | strong | restricted | custom | unknown"""
    base = lic.rstrip("+")
    canon = KNOWN_LOWER.get(base.lower(), base)
    if canon.lower().startswith(("licenseref-", "documentref-")):
        return "custom"
    if canon in PERMISSIVE:
        return "permissive"
    if canon in WEAK_COPYLEFT or canon.startswith(("LGPL-", "CC-BY-SA-", "BSD-4-Clause")):
        return "weak"
    if canon.startswith(STRONG_COPYLEFT_PREFIX):
        return "strong"
    if canon in NETWORK_OR_PROPRIETARY:
        return "restricted"
    return "unknown"


# ------------------------------------------------------------------ expression AST

class LicenseExprError(ValueError):
    pass


_TOKEN_RE = re.compile(r"\s*(\(|\)|[^\s()]+)")


def tokenize_expr(expr: str) -> list[str]:
    if len(expr) > MAX_EXPR_LEN:
        raise LicenseExprError("license expression is too long")
    toks: list[str] = []
    pos = 0
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            break
        toks.append(m.group(1))
        pos = m.end()
        if len(toks) > 500:
            raise LicenseExprError("license expression has too many tokens")
    return toks


_ID_RE = re.compile(r"^(?:DocumentRef-[A-Za-z0-9.\-]+:)?LicenseRef-[A-Za-z0-9.\-]+$|^[A-Za-z0-9][A-Za-z0-9.\-]*\+?$")


class _Parser:
    def __init__(self, toks: list[str]) -> None:
        self.toks = toks
        self.i = 0
        self.depth = 0

    def peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> str:
        t = self.toks[self.i]
        self.i += 1
        return t

    def parse(self):
        node = self.or_expr()
        if self.i != len(self.toks):
            raise LicenseExprError(f"unexpected token at position {self.i + 1}")
        return node

    def or_expr(self):
        node = self.and_expr()
        while (t := self.peek()) is not None and t == "OR":
            self.take()
            node = ("OR", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.with_expr()
        while (t := self.peek()) is not None and t == "AND":
            self.take()
            node = ("AND", node, self.with_expr())
        return node

    def with_expr(self):
        node = self.primary()
        t = self.peek()
        if t is not None and t == "WITH":
            self.take()
            ex = self.peek()
            if ex is None or ex in ("(", ")") or ex in ("AND", "OR", "WITH"):
                raise LicenseExprError("WITH must be followed by an exception identifier")
            self.take()
            if node[0] != "ID":
                raise LicenseExprError("WITH must apply to a single license identifier")
            node = ("WITH", node, ex)
        return node

    def primary(self):
        t = self.peek()
        if t is None:
            raise LicenseExprError("unexpected end of license expression")
        if t == "(":
            self.depth += 1
            if self.depth > MAX_EXPR_DEPTH:
                raise LicenseExprError("license expression nesting too deep")
            self.take()
            node = self.or_expr()
            if self.peek() != ")":
                raise LicenseExprError("missing closing parenthesis")
            self.take()
            self.depth -= 1
            return node
        if t == ")" or t in ("AND", "OR", "WITH"):
            raise LicenseExprError(f"unexpected token at position {self.i + 1}")
        self.take()
        if not _ID_RE.match(t):
            if t.lower() in ("and", "or", "with"):
                raise LicenseExprError("license operators must be uppercase (AND, OR, WITH)")
            raise LicenseExprError("invalid license identifier characters")
        if t.endswith("+") and "licenseref-" in t.lower():
            raise LicenseExprError("'+' is not allowed after a LicenseRef")
        return ("ID", t)


def parse_expression(expr: str):
    toks = tokenize_expr(expr)
    if not toks:
        raise LicenseExprError("empty license expression")
    return _Parser(toks).parse()


def ids_in(node) -> list[str]:
    if node[0] == "ID":
        return [node[1]]
    if node[0] == "WITH":
        return ids_in(node[1])
    return ids_in(node[1]) + ids_in(node[2])


# ------------------------------------------------------------------ policy

# outcome classes ordered from best to worst
_RANK = {"allowed": 0, "weak": 1, "unknown": 2, "custom": 2, "ambiguous": 2, "unspecified": 2, "restricted": 3, "strong": 3, "denied": 4}


def _id_outcome(lic: str, policy: str, allow: set[str], deny: set[str]) -> str:
    base = lic.rstrip("+")
    canon = KNOWN_LOWER.get(base.lower(), base)
    low = canon.lower()
    raw_low = base.lower()
    if raw_low in PROPRIETARY or raw_low.startswith("see license in"):
        if policy == "custom" and (raw_low in allow):
            return "allowed"
        return "restricted"
    if raw_low in UNSPECIFIED:
        return "unspecified"
    if raw_low in AMBIGUOUS:
        if policy == "custom" and raw_low in allow:
            return "allowed"
        return "ambiguous"
    if policy == "custom":
        if low in deny or raw_low in deny:
            return "denied"
        if low in allow or raw_low in allow:
            return "allowed"
        if allow:
            # An allow list is exhaustive: anything not listed is denied.
            return "denied"
    cls = classify_id(canon)
    if policy == "permissive-only":
        if cls == "permissive":
            return "allowed"
        if cls == "weak":
            return "weak"
        if cls == "strong":
            return "strong"
        if cls == "restricted":
            return "restricted"
        return "unknown" if cls == "unknown" else "custom"
    # no-strong-copyleft (default)
    if cls in ("permissive",):
        return "allowed"
    if cls == "weak":
        return "weak"
    if cls == "strong":
        return "strong"
    if cls == "restricted":
        return "restricted"
    return cls  # unknown / custom


def evaluate(node, policy: str, allow: set[str] | None = None, deny: set[str] | None = None) -> str:
    allow = allow or set()
    deny = deny or set()
    kind = node[0]
    if kind == "ID":
        return _id_outcome(node[1], policy, allow, deny)
    if kind == "WITH":
        inner = evaluate(node[1], policy, allow, deny)
        exc = str(node[2]).lower()
        base = str(node[1][1]).rstrip("+") if node[1][0] == "ID" else ""
        fam = WITH_ALLOWED.get(exc)
        if inner == "strong" and fam and any(base.startswith(f) for f in fam) and not base.startswith("AGPL"):
            # linking exceptions relax GPL to weak copyleft; permissive-only still rejects them.
            return "strong" if policy == "permissive-only" else "weak"
        return inner
    left = evaluate(node[1], policy, allow, deny)
    right = evaluate(node[2], policy, allow, deny)
    if kind == "OR":
        return left if _RANK[left] <= _RANK[right] else right
    # AND: worst
    return left if _RANK[left] >= _RANK[right] else right


def check_license_value(value: object, policy: str = "no-strong-copyleft", allow: set[str] | None = None,
                        deny: set[str] | None = None) -> dict:
    """Evaluate one license field. Returns dict(outcome, normalized, nonstandard, error, ids)."""
    if isinstance(value, str):
        low = " ".join(value.strip().strip("()").split()).lower()
        if low in PROPRIETARY or low.startswith("see license in"):
            return {"outcome": "restricted" if policy != "custom" or low not in (allow or set()) else "allowed",
                    "normalized": value.strip(), "nonstandard": False, "error": None, "ids": [], "proprietary": True}
        if low in AMBIGUOUS:
            return {"outcome": "ambiguous", "normalized": value.strip(), "nonstandard": True, "error": None, "ids": []}
    if is_unspecified(value):
        return {"outcome": "unspecified", "normalized": None, "nonstandard": False, "error": None, "ids": []}
    assert isinstance(value, str)
    norm, changed = normalize_license(value)
    try:
        node = parse_expression(norm)
    except LicenseExprError as e:
        return {"outcome": "invalid", "normalized": norm, "nonstandard": changed, "error": str(e), "ids": []}
    except RecursionError:
        return {"outcome": "invalid", "normalized": norm, "nonstandard": changed, "error": "license expression nesting too deep", "ids": []}
    outcome = evaluate(node, policy, allow, deny)
    return {"outcome": outcome, "normalized": norm, "nonstandard": changed, "error": None, "ids": ids_in(node)}


def is_copyleft_value(value: object) -> bool:
    if is_unspecified(value) or not isinstance(value, str):
        return False
    r = check_license_value(value)
    return r["outcome"] in ("strong", "weak")
