from __future__ import annotations

import copy
import json

import pytest

from conftest import (BAD_CDX, BAD_PACKAGE_LOCK, CARGO_LOCK, FAKE_PW, GO_SUM, GOOD_CDX, GOOD_SPDX, H64, PACKAGE_JSON,
                      PACKAGE_LOCK, POETRY_LOCK, PYPROJECT, REQUIREMENTS, UV_LOCK, codes, no_leak, run)
from sbom_gate_mcp import licenses as L
from sbom_gate_mcp.parsers import compare_versions, detect_format, parse_integrity, validate_purl


def cdx_text(obj=GOOD_CDX) -> str:
    return json.dumps(obj)


# ------------------------------------------------------------ validate

def test_validate_good_cyclonedx_passes():
    r = run("sbom_validate", sbom_content=cdx_text())
    assert r["status"] == "PASS" and r["summary"]["format"] == "cyclonedx" and r["summary"]["score"] == 100
    for k in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
        assert k in r


def test_validate_bad_cyclonedx_detects_problems():
    r = run("sbom_validate", sbom_content=cdx_text(BAD_CDX))
    c = codes(r)
    assert r["status"] == "FAIL"
    for code in ("SBV_DUPLICATE_REF", "SBV_PURL_INVALID", "SBV_HASH_MISSING", "SBV_LICENSE_MISSING", "SBV_URL_CREDENTIALS", "SBV_DANGLING_REF"):
        assert code in c, code
    no_leak(r)


def test_validate_spdx_good_and_describes_variants():
    r = run("sbom_validate", sbom_content=json.dumps(GOOD_SPDX))
    assert r["status"] in ("PASS", "WARN") and "SBV_DESCRIBES_MISSING" not in codes(r)
    alt = copy.deepcopy(GOOD_SPDX)
    alt["relationships"][0] = {"spdxElementId": "SPDXRef-app", "relationshipType": "DESCRIBED_BY", "relatedSpdxElement": "SPDXRef-DOCUMENT"}
    assert "SBV_DESCRIBES_MISSING" not in codes(run("sbom_validate", sbom_content=json.dumps(alt)))
    alt2 = copy.deepcopy(GOOD_SPDX)
    alt2["relationships"] = alt2["relationships"][1:]
    alt2["documentDescribes"] = ["SPDXRef-app"]
    assert "SBV_DESCRIBES_MISSING" not in codes(run("sbom_validate", sbom_content=json.dumps(alt2)))


def test_validate_spdx_missing_required_and_duplicates():
    bad = copy.deepcopy(GOOD_SPDX)
    del bad["documentNamespace"]
    bad["dataLicense"] = "MIT"
    bad["packages"][1]["SPDXID"] = "SPDXRef-app"
    bad["packages"][1]["licenseDeclared"] = "NOASSERTION"
    r = run("sbom_validate", sbom_content=json.dumps(bad))
    c = codes(r)
    assert "SBV_MISSING_FIELD" in c and "SBV_DUPLICATE_REF" in c and "SBV_LICENSE_MISSING" in c


def test_validate_cycles_self_and_multi():
    o = copy.deepcopy(GOOD_CDX)
    o["dependencies"] = [{"ref": "root", "dependsOn": ["pkg:pypi/requests@2.31.0"]},
                         {"ref": "pkg:pypi/requests@2.31.0", "dependsOn": ["pkg:npm/lodash@4.17.21"]},
                         {"ref": "pkg:npm/lodash@4.17.21", "dependsOn": ["pkg:pypi/requests@2.31.0"]}]
    r = run("sbom_validate", sbom_content=cdx_text(o))
    cyc = [i for i in r["issues"] if i["code"] == "SBV_DEPENDENCY_CYCLE"]
    assert cyc and cyc[0]["severity"] == "MEDIUM"
    o["dependencies"] = [{"ref": "pkg:npm/lodash@4.17.21", "dependsOn": ["pkg:npm/lodash@4.17.21"]}]
    cyc = [i for i in run("sbom_validate", sbom_content=cdx_text(o))["issues"] if i["code"] == "SBV_DEPENDENCY_CYCLE"]
    assert cyc and cyc[0]["severity"] == "HIGH"


def test_validate_nested_components_and_services_refs():
    o = copy.deepcopy(GOOD_CDX)
    o["components"][0]["components"] = [{"type": "library", "bom-ref": "nested", "name": "n", "version": "1", "purl": "pkg:pypi/n@1",
                                         "hashes": [{"alg": "SHA-256", "content": H64}], "licenses": [{"license": {"id": "MIT"}}]}]
    o["services"] = [{"bom-ref": "svc", "name": "api"}]
    o["dependencies"].append({"ref": "nested", "dependsOn": ["svc"]})
    r = run("sbom_validate", sbom_content=cdx_text(o))
    assert "SBV_DANGLING_REF" not in codes(r) and r["summary"]["component_count"] == 3


def test_validate_rejects_lockfile_and_spdx3():
    r = run("sbom_validate", sbom_content=UV_LOCK, format="auto")
    assert r["ok"] is False
    r = run("sbom_validate", sbom_content=json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}))
    assert r["ok"] is False and r["error"]["code"] == "SBG_FORMAT_UNSUPPORTED"


def test_validate_hash_length_and_weak():
    o = copy.deepcopy(GOOD_CDX)
    o["components"][0]["hashes"] = [{"alg": "SHA-256", "content": "abc"}, {"alg": "MD5", "content": "d" * 32}]
    c = codes(run("sbom_validate", sbom_content=cdx_text(o)))
    assert "SBV_HASH_INVALID" in c and "SBV_WEAK_HASH" in c


@pytest.mark.parametrize("purl,ok", [
    ("pkg:pypi/a@1.0", True), ("pkg:npm/%40scope/name@1.0", True), ("pkg:golang/github.com/o/r@v1.0.0", True),
    ("pkg:npm/lodash", True), ("pkg:npm/lodash@", False), ("pkg:NPM/x@1", False), ("pkg:pypi/x%ZZ", False), ("lodash@1", False),
])
def test_purl_validation(purl, ok):
    assert (validate_purl(purl) is None) is ok


def test_sri_base64_to_hex():
    import base64
    raw = bytes(range(64))
    hs = parse_integrity("sha512-" + base64.b64encode(raw).decode())
    assert hs == [{"alg": "SHA-512", "value": raw.hex()}]


# ------------------------------------------------------------ audit

@pytest.mark.parametrize("hint,content", [
    ("package-lock.json", json.dumps(PACKAGE_LOCK)), ("uv.lock", UV_LOCK), ("poetry.lock", POETRY_LOCK),
    ("Cargo.lock", CARGO_LOCK), ("go.sum", GO_SUM),
])
def test_audit_clean_lockfiles_pass(hint, content):
    r = run("sbom_audit_lockfile", lockfile_content=content, filename_hint=hint)
    assert r["status"] == "PASS", r["issues"]


def test_audit_bad_package_lock():
    r = run("sbom_audit_lockfile", lockfile_content=json.dumps(BAD_PACKAGE_LOCK), filename_hint="package-lock.json")
    c = codes(r)
    for code in ("SBL_GIT_UNPINNED", "SBL_HASH_CONFLICT", "SBL_INSECURE_SOURCE", "SBL_URL_CREDENTIALS", "SBL_HASH_MISSING"):
        assert code in c, code
    assert r["summary"]["component_count"] == 4  # v2 'dependencies' section is not double counted
    no_leak(r)


def test_audit_requirements_and_manifests():
    r = run("sbom_audit_lockfile", lockfile_content=REQUIREMENTS, filename_hint="requirements.txt")
    assert {"SBL_URL_CREDENTIALS", "SBL_UNPINNED", "SBL_HASH_MISSING"} <= set(codes(r))
    no_leak(r)
    r = run("sbom_audit_lockfile", lockfile_content=PYPROJECT, filename_hint="pyproject.toml")
    assert "SBL_RANGE_SPEC" in codes(r) and r["status"] == "WARN"
    r = run("sbom_audit_lockfile", lockfile_content=PACKAGE_JSON, filename_hint="package.json")
    sev = {i["message"].split(":")[0]: i["severity"] for i in r["issues"]}
    assert sev.get("left-pad") == "MEDIUM" and sev.get("lodash") == "LOW" and sev.get("react") == "INFO"


def test_audit_requirements_git_and_wildcards():
    txt = "git+https://github.com/x/y.git@main#egg=y\npkg==1.2.*\nfoo @ https://example.com/foo.whl\n"
    r = run("sbom_audit_lockfile", lockfile_content=txt, filename_hint="requirements.txt")
    c = codes(r)
    assert "SBL_GIT_UNPINNED" in c and "SBL_LINE_UNPARSED" not in c


def test_audit_rejects_sbom():
    r = run("sbom_audit_lockfile", lockfile_content=cdx_text())
    assert r["ok"] is False and r["error"]["code"] == "SBG_FORMAT_UNSUPPORTED"


def test_format_detection_by_name_and_content():
    assert detect_format("x/package-lock.json", json.dumps(PACKAGE_LOCK)) == "package-lock"
    assert detect_format("<inline>", UV_LOCK) == "uv.lock"
    assert detect_format("<inline>", POETRY_LOCK) == "poetry.lock"
    assert detect_format("<inline>", CARGO_LOCK) == "Cargo.lock"
    assert detect_format("<inline>", GO_SUM) == "go.sum"
    assert detect_format("a.spdx.json", json.dumps(GOOD_SPDX)) == "spdx"


# ------------------------------------------------------------ licenses

@pytest.mark.parametrize("expr,policy,outcome", [
    ("MIT", "no-strong-copyleft", "allowed"),
    ("GPL-3.0-only OR MIT", "no-strong-copyleft", "allowed"),
    ("GPL-3.0-only AND MIT", "no-strong-copyleft", "strong"),
    ("LGPL-2.1-only", "no-strong-copyleft", "weak"),
    ("LGPL-2.1-only", "permissive-only", "weak"),
    ("GPL-2.0-only WITH Classpath-exception-2.0", "no-strong-copyleft", "weak"),
    ("GPL-2.0-only WITH Classpath-exception-2.0", "permissive-only", "strong"),
    ("AGPL-3.0-only WITH Classpath-exception-2.0", "no-strong-copyleft", "strong"),
    ("GPL-3.0-only WITH LicenseRef-custom", "no-strong-copyleft", "strong"),
    ("UNLICENSED", "no-strong-copyleft", "restricted"),
    ("Unlicense", "no-strong-copyleft", "allowed"),
    ("BSD", "no-strong-copyleft", "ambiguous"),
    ("Apache 2.0", "no-strong-copyleft", "allowed"),
    ("MIT/Apache-2.0", "no-strong-copyleft", "allowed"),
    ("NOASSERTION", "no-strong-copyleft", "unspecified"),
    ("MIT or Apache-2.0", "no-strong-copyleft", "invalid"),
    ("mit OR apache-2.0", "no-strong-copyleft", "allowed"),
    ("(MIT OR GPL-3.0-only) WITH Classpath-exception-2.0", "no-strong-copyleft", "invalid"),
    ("LicenseRef-x+", "no-strong-copyleft", "invalid"),
])
def test_license_expression_outcomes(expr, policy, outcome):
    assert L.check_license_value(expr, policy)["outcome"] == outcome


def test_custom_policy_allow_deny():
    assert L.check_license_value("GPL-3.0-only", "custom", {"gpl-3.0-only"}, set())["outcome"] == "allowed"
    assert L.check_license_value("MIT", "custom", set(), {"mit"})["outcome"] == "denied"
    assert L.check_license_value("MIT", "custom", {"apache-2.0"}, set())["outcome"] in ("denied", "unknown")


def test_check_licenses_sbom_and_policies():
    o = copy.deepcopy(GOOD_CDX)
    o["components"][1]["licenses"] = [{"license": {"id": "AGPL-3.0-only"}}]
    r = run("sbom_check_licenses", content=cdx_text(o))
    assert r["status"] == "FAIL" and "SBC_STRONG_COPYLEFT" in codes(r)
    r = run("sbom_check_licenses", content=cdx_text(o), policy="custom", allow_licenses=["MIT", "Apache-2.0", "AGPL-3.0-only"])
    assert "SBC_STRONG_COPYLEFT" not in codes(r)
    r = run("sbom_check_licenses", content=cdx_text(o), policy="custom")
    assert r["ok"] is False and r["error"]["code"] == "SBG_INPUT_INVALID"
    r = run("sbom_check_licenses", content=POETRY_LOCK, filename_hint="poetry.lock")
    assert "SBC_STRONG_COPYLEFT" in codes(r)


def test_check_licenses_without_license_metadata_single_warning():
    for hint, c in (("uv.lock", UV_LOCK), ("Cargo.lock", CARGO_LOCK), ("pyproject.toml", PYPROJECT), ("package.json", PACKAGE_JSON)):
        r = run("sbom_check_licenses", content=c, filename_hint=hint)
        assert codes(r) == ["SBC_NO_LICENSE_DATA"], (hint, codes(r))


def test_expression_depth_limit():
    expr = "(" * 200 + "MIT" + ")" * 200
    assert L.check_license_value(expr)["outcome"] == "invalid"


# ------------------------------------------------------------ diff

def _lock(versions: dict, hashes: dict | None = None, licenses: dict | None = None) -> str:
    pkgs = {"": {"name": "app"}}
    for n, v in versions.items():
        e = {"version": v, "resolved": f"https://registry.npmjs.org/{n}/-/{n}-{v}.tgz"}
        if hashes is None or n in hashes:
            e["integrity"] = "sha512-" + (hashes or {}).get(n, "q" * 86) + "=="
        if licenses and n in licenses:
            e["license"] = licenses[n]
        pkgs[f"node_modules/{n}"] = e
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": pkgs})


def test_diff_added_removed_upgrade_downgrade():
    base = _lock({"a": "1.0.0", "b": "2.0.0", "c": "1.0.0"})
    head = _lock({"a": "1.1.0", "b": "1.9.0", "d": "0.1.0"})
    r = run("sbom_diff_release", base_content=base, head_content=head, base_format="package-lock", head_format="package-lock")
    s = r["summary"]
    assert s["upgraded_count"] == 1 and s["downgraded_count"] == 1 and s["added_count"] == 1 and s["removed_count"] == 1
    assert s["verdict"] == "INCREASED" and "SBD_DOWNGRADE" in codes(r)


def test_diff_hash_removed_and_changed():
    base = _lock({"a": "1.0.0", "b": "1.0.0"})
    head = _lock({"a": "1.0.0", "b": "1.0.0"}, hashes={"b": "w" * 86})
    r = run("sbom_diff_release", base_content=base, head_content=head, base_format="package-lock", head_format="package-lock")
    assert "SBD_HASH_REMOVED" in codes(r) and "SBD_HASH_CHANGED" in codes(r) and r["summary"]["verdict"] == "INCREASED"


def test_diff_new_copyleft_and_license_change():
    base = cdx_text()
    o = copy.deepcopy(GOOD_CDX)
    o["components"][1]["licenses"] = [{"license": {"id": "GPL-3.0-only"}}]
    o["components"].append({"type": "library", "bom-ref": "x", "name": "newgpl", "version": "1.0", "purl": "pkg:pypi/newgpl@1.0",
                            "licenses": [{"license": {"id": "AGPL-3.0-only"}}]})
    r = run("sbom_diff_release", base_content=base, head_content=cdx_text(o))
    c = codes(r)
    assert "SBD_NEW_COPYLEFT" in c and "SBD_LICENSE_CHANGED" in c and r["status"] == "FAIL"


def test_diff_unchanged():
    r = run("sbom_diff_release", base_content=cdx_text(), head_content=cdx_text())
    assert r["status"] == "PASS" and r["summary"]["verdict"] == "UNCHANGED"


def test_diff_multiversion_kept_separate():
    base = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/chalk": {"version": "4.1.2", "integrity": "sha512-" + "a" * 86 + "=="},
                                                         "node_modules/x/node_modules/chalk": {"version": "5.0.0", "integrity": "sha512-" + "b" * 86 + "=="}}})
    head = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/chalk": {"version": "4.1.2", "integrity": "sha512-" + "a" * 86 + "=="},
                                                        "node_modules/x/node_modules/chalk": {"version": "5.0.0", "integrity": "sha512-" + "c" * 86 + "=="}}})
    r = run("sbom_diff_release", base_content=base, head_content=head, base_format="package-lock", head_format="package-lock")
    assert "SBD_HASH_CHANGED" in codes(r)


def test_version_compare():
    assert compare_versions("1.0.0", "1.1.0") == "upgrade"
    assert compare_versions("1.0.0-rc.1", "1.0.0") == "upgrade"
    assert compare_versions("1.0.0+a", "1.0.0+b") == "same"
    assert compare_versions("1!1.0", "9.0") == "downgrade"
    assert compare_versions("1.0.dev1", "1.0a1") == "upgrade"
    assert compare_versions("abc", "1.0") == "changed"


# ------------------------------------------------------------ stub

@pytest.mark.parametrize("hint,content", [
    ("package-lock.json", json.dumps(PACKAGE_LOCK)), ("uv.lock", UV_LOCK), ("poetry.lock", POETRY_LOCK),
    ("requirements.txt", REQUIREMENTS), ("Cargo.lock", CARGO_LOCK), ("pyproject.toml", PYPROJECT), ("package.json", PACKAGE_JSON),
])
def test_stub_generation_all_formats(hint, content):
    r = run("sbom_generate_stub", content=content, filename_hint=hint)
    assert r["ok"] is True, r
    bom = r["data"]["sbom"]
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5" and bom["serialNumber"].startswith("urn:uuid:")
    assert bom["components"], hint
    for c in bom["components"]:
        assert validate_purl(c["purl"]) is None, c
    v = run("sbom_validate", sbom_content=r["data"]["sbom_json"])
    assert not any(i["severity"] in ("HIGH", "CRITICAL") for i in v["issues"]), v["issues"]
    assert "requests@" not in "" and "[REDACTED_EMAIL]" not in r["data"]["sbom_json"]
    no_leak(r)


def test_stub_deterministic_and_credentials_removed():
    a = run("sbom_generate_stub", content=json.dumps(BAD_PACKAGE_LOCK), filename_hint="package-lock.json")
    b = run("sbom_generate_stub", content=json.dumps(BAD_PACKAGE_LOCK), filename_hint="package-lock.json")
    assert a["data"]["sbom_json"] == b["data"]["sbom_json"]
    blob = a["data"]["sbom_json"]
    assert FAKE_PW not in blob and "[REDACTED]" not in blob and "http://evil.example/evil.tgz" in blob
    assert "SBS_CREDENTIALS_REMOVED" in codes(a)


def test_stub_scoped_npm_and_graph():
    r = run("sbom_generate_stub", content=json.dumps(PACKAGE_LOCK), filename_hint="package-lock.json")
    purls = {c["purl"] for c in r["data"]["sbom"]["components"]}
    assert "pkg:npm/%40scope/pkg@2.0.0" in purls
    u = run("sbom_generate_stub", content=UV_LOCK, filename_hint="uv.lock")
    deps = {d["ref"]: d["dependsOn"] for d in u["data"]["sbom"]["dependencies"]}
    assert deps["pkg:pypi/requests@2.31.0"] == ["pkg:pypi/urllib3@2.0.7"]


def test_stub_rejects_sbom_and_gosum():
    assert run("sbom_generate_stub", content=cdx_text())["ok"] is False
    assert run("sbom_generate_stub", content=GO_SUM, filename_hint="go.sum")["ok"] is False
