"""Regression tests for issues found in the Gemini R2 review."""

from __future__ import annotations

import copy
import json

from conftest import GOOD_CDX, GOOD_SPDX, PACKAGE_LOCK, UV_LOCK, codes, run
from sbom_gate_mcp import security as sec

P = "s3cretpw" + "XYZ99"


def test_purl_qualifier_credentials_not_leaked_in_data():
    p1 = "pkg:pypi/internal@1.0.0?download_url=https%3A%2F%2Fuser%3A" + P + "%40pypi.corp%2Fx.whl"
    p2 = "pkg:pypi/internal2@1.0.0?token=" + P
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": "internal", "version": "1.0.0", "bom-ref": p1, "purl": p1},
        {"type": "library", "name": "internal2", "version": "1.0.0", "purl": p2}]}
    r = run("sbom_validate", sbom_content=json.dumps(cdx))
    assert P not in json.dumps(r)
    assert "SBV_URL_CREDENTIALS" in codes(r)


def test_percent_encoded_password_chars_masked():
    for u in ("https://user:p%40" + P + "@private.corp/pkg.tgz", "https://user%3Ap%2F" + P + "@reg.corp/a.tgz", "https://u:p@h%40" + P + "@host.example/x"):
        red = sec.redact_url(u)
        assert P not in red, (u, red)
        assert "url_userinfo_password" in sec.url_credential_kinds(u)


def test_npm_auth_token_masked():
    s = "//registry.example/:_auth" + "Token=" + P
    assert P not in sec.sanitize_text(s)


def test_uuid_and_url_user_not_damaged_by_pii_masking():
    s = sec.sanitize_text("urn:uuid:aaaaaaaa-1234-5678-9012-bbbbbbbbbbbb git+ssh://git@github.com/x/y")
    assert "urn:uuid:aaaaaaaa-1234-5678-9012-bbbbbbbbbbbb" in s and "git@github.com" in s


GS = ("github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n"
      "github.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n")


def test_gosum_conflict_detected():
    r = run("sbom_audit_lockfile", lockfile_content=GS + "github.com/pkg/errors v0.9.1 h1:AAAAA1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\n", filename_hint="go.sum")
    assert "SBL_HASH_CONFLICT" in codes(r) and codes(r).count("SBL_HASH_CONFLICT") == 1
    ok = run("sbom_audit_lockfile", lockfile_content=GS, filename_hint="go.sum")
    assert "SBL_HASH_CONFLICT" not in codes(ok)


def test_gosum_partial_hash_change_in_diff():
    r = run("sbom_diff_release", base_content=GS, head_content=GS.replace("FEBLx1zS", "XEBLx1zS"), base_format="go.sum", head_format="go.sum")
    assert "SBD_HASH_CHANGED" in codes(r) and r["summary"]["verdict"] == "INCREASED"


def test_uv_wheel_hash_change_in_diff():
    uv1 = UV_LOCK.replace('hash = "sha256:' + "a" * 64 + '" }', 'hash = "sha256:' + "a" * 64 + '" }\nwheels = [{ url = "https://f/requests-2.31.0-py3-none-any.whl", hash = "sha256:' + "b" * 64 + '" }]', 1)
    assert "wheels" in uv1
    uv2 = uv1.replace("b" * 64, "e" * 64)
    r = run("sbom_diff_release", base_content=uv1, head_content=uv2, base_format="uv.lock", head_format="uv.lock")
    assert "SBD_HASH_CHANGED" in codes(r)


def test_permissive_only_rejects_weak_copyleft():
    o = copy.deepcopy(GOOD_CDX)
    o["components"][0]["licenses"] = [{"license": {"id": "MPL-2.0"}}]
    r = run("sbom_check_licenses", content=json.dumps(o), policy="permissive-only")
    assert r["status"] == "FAIL"


def test_custom_allow_list_is_exhaustive():
    for lic in ("BUSL-1.1", "Apache-2.0"):
        o = copy.deepcopy(GOOD_CDX)
        o["components"][0]["licenses"] = [{"license": {"id": lic}}]
        r = run("sbom_check_licenses", content=json.dumps(o), policy="custom", allow_licenses=["MIT", "lodash-placeholder"])
        assert "SBC_LICENSE_DENIED" in codes(r), lic


def test_manifest_root_license_checked():
    r = run("sbom_check_licenses", content=json.dumps({"name": "a", "license": "AGPL-3.0-only", "dependencies": {"lodash": "4.17.21"}}), filename_hint="package.json")
    assert "SBC_STRONG_COPYLEFT" in codes(r) and r["status"] == "FAIL"


def test_cyclonedx_multiple_licenses_combined_with_and():
    o = copy.deepcopy(GOOD_CDX)
    o["components"][0]["licenses"] = [{"license": {"id": "MIT"}}, {"license": {"id": "GPL-3.0-only"}}]
    r = run("sbom_check_licenses", content=json.dumps(o))
    assert "SBC_STRONG_COPYLEFT" in codes(r)


def test_compound_expression_special_tokens():
    from sbom_gate_mcp import licenses as L
    assert L.check_license_value("MIT AND UNLICENSED")["outcome"] == "restricted"
    assert L.check_license_value("MIT AND NOASSERTION")["outcome"] == "unspecified"
    assert L.check_license_value("CC-BY-SA-4.0")["outcome"] == "weak"


def test_toml_comment_and_quote_handling():
    r = run("sbom_audit_lockfile", lockfile_content="# don't stop\na = " + "[" * 150 + "]" * 150, filename_hint="uv.lock")
    assert r["error"]["code"] == "SBG_SIZE_LIMIT"
    r = run("sbom_audit_lockfile", lockfile_content="# note [0\n" * 70 + "[project]\nname = 'ok'\n", filename_hint="pyproject.toml")
    assert "error" not in r
    r = run("sbom_audit_lockfile", lockfile_content="s = \"\"\"\n" + "[" * 100 + "\n\"\"\"\n[project]\nname='ok'\n", filename_hint="pyproject.toml")
    assert "error" not in r
    r = run("sbom_audit_lockfile", lockfile_content=".".join(f"k{i}" for i in range(190)) + " = 1", filename_hint="pyproject.toml")
    assert r["error"]["code"] == "SBG_SIZE_LIMIT"


def test_diff_existing_component_upgrade_introduces_risks():
    b = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "resolved": "https://reg.corp/a-1.0.0.tgz", "integrity": "sha512-" + "q" * 86 + "=="}}})
    h = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.1.0", "resolved": "http://user:" + P + "@reg.corp/a-1.1.0.tgz", "integrity": "sha512-" + "q" * 86 + "==", "license": "AGPL-3.0-only"}}})
    r = run("sbom_diff_release", base_content=b, head_content=h, base_format="package-lock", head_format="package-lock")
    c = codes(r)
    assert {"SBD_NEW_COPYLEFT", "SBD_NEW_INSECURE_SOURCE", "SBD_NEW_URL_CREDENTIALS"} <= set(c)
    assert P not in json.dumps(r)


def test_git_sha_pinned_not_flagged_unpinned():
    r = run("sbom_audit_lockfile", lockfile_content="y @ git+https://github.com/x/y.git@" + "a" * 40 + "\n", filename_hint="requirements.txt")
    assert "SBL_UNPINNED" not in codes(r) and "SBL_GIT_UNPINNED" not in codes(r)
    r = run("sbom_audit_lockfile", lockfile_content='[project]\nname="a"\ndependencies = ["y @ git+https://github.com/x/y.git@' + "a" * 40 + '"]\n', filename_hint="pyproject.toml")
    assert "SBL_GIT_UNPINNED" not in codes(r)


def test_spdx_document_describes_and_document_id_duplicate():
    sp = copy.deepcopy(GOOD_SPDX)
    sp["relationships"] = sp["relationships"][1:]
    sp["documentDescribes"] = ["SPDXRef-app"]
    assert "SBV_DESCRIBES_MISSING" not in codes(run("sbom_validate", sbom_content=json.dumps(sp)))
    sp2 = copy.deepcopy(GOOD_SPDX)
    sp2["packages"][0]["SPDXID"] = "SPDXRef-DOCUMENT"
    assert "SBV_DUPLICATE_REF" in codes(run("sbom_validate", sbom_content=json.dumps(sp2)))


def test_cyclonedx_dangling_without_bom_refs():
    r = run("sbom_validate", sbom_content=json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "a"}],
                                                      "dependencies": [{"ref": "ghost1", "dependsOn": ["ghost2"]}]}))
    assert codes(r).count("SBV_DANGLING_REF") == 2


def test_stub_licenses_normalized_and_crlf_determinism():
    pl = copy.deepcopy(PACKAGE_LOCK)
    pl["packages"]["node_modules/lodash"]["license"] = "MIT License"
    pl["packages"]["node_modules/@scope/pkg"]["license"] = "Apache-2.0 OR BSD-3-Clause"
    txt = json.dumps(pl, indent=2)
    a = run("sbom_generate_stub", content=txt, filename_hint="package-lock.json")
    b = run("sbom_generate_stub", content=txt.replace("\n", "\r\n"), filename_hint="package-lock.json")
    lics = {c["name"]: c.get("licenses") for c in a["data"]["sbom"]["components"]}
    assert lics["lodash"] == [{"license": {"id": "MIT"}}]
    assert lics["@scope/pkg"] == [{"expression": "Apache-2.0 OR BSD-3-Clause"}]
    assert a["data"]["sbom"]["serialNumber"] == b["data"]["sbom"]["serialNumber"]
    assert a["summary"]["self_validation"]["low_count"] == 0


def test_stub_removes_query_token():
    pl = copy.deepcopy(PACKAGE_LOCK)
    pl["packages"]["node_modules/lodash"]["resolved"] = "https://reg.example/lodash.tgz?token=" + P
    r = run("sbom_generate_stub", content=json.dumps(pl), filename_hint="package-lock.json")
    assert P not in json.dumps(r) and "[REDACTED]" not in r["data"]["sbom_json"]


def test_r2_p2_cargo_metadata_checksums_and_poetry_groups():
    cargo = '[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[metadata]\n"checksum a 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)" = "' + "c" * 64 + '"\n'
    r = run("sbom_audit_lockfile", lockfile_content=cargo, filename_hint="Cargo.lock")
    assert "SBL_HASH_MISSING" not in codes(r), r["issues"]
    pp = '[tool.poetry]\nname = "x"\nversion = "0.1"\n\n[tool.poetry.group.dev.dependencies]\npytest = ">=7"\n\n[build-system]\nrequires = ["setuptools>=61"]\n'
    r = run("sbom_audit_lockfile", lockfile_content=pp, filename_hint="pyproject.toml")
    names = json.dumps(r["data"])
    assert "pytest" in names and "setuptools" in names


def test_r2_p2_nested_cdx_depth_not_silent():
    c = {"type": "library", "name": "deep"}
    for i in range(20):
        c = {"type": "library", "name": f"n{i}", "components": [c]}
    r = run("sbom_validate", sbom_content=json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [c]}))
    assert r.get("error", {}).get("code") == "SBG_SIZE_LIMIT"


def test_r2_p2_error_envelope_has_score():
    r = run("sbom_validate", sbom_path="does-not-exist.json")
    assert "score" in r["summary"]


def test_r3_encoded_purl_query_token_and_slash_password():
    for purl in ("pkg:pypi/internal@1.0.0?download_url=https%3A%2F%2Fpypi.corp%2Fx.whl%3Ftoken%3D" + P,
                 "pkg:pypi/internal@1.0.0?download_url=https%3A%2F%2Fuser%3Ap%2F" + P + "%40pypi.corp%2Fx.whl"):
        cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "internal", "version": "1.0.0", "purl": purl}]}
        r = run("sbom_validate", sbom_content=json.dumps(cdx))
        assert P not in json.dumps(r)
        assert "SBV_URL_CREDENTIALS" in codes(r)


def test_r3_norm_keeps_license_lists():
    from sbom_gate_mcp import server
    r = run("sbom_check_licenses", **server._norm({"content": json.dumps(GOOD_CDX), "policy": "custom", "allow_licenses": ["MIT", "Apache-2.0"]}))
    assert r["status"] == "PASS", r["issues"]
    r = run("sbom_check_licenses", **server._norm({"content": json.dumps(GOOD_CDX), "policy": "custom", "deny_licenses": ["Apache-2.0"]}))
    assert "SBC_LICENSE_DENIED" in codes(r)


def test_r3_root_component_external_reference_credentials():
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"type": "application", "name": "app",
           "externalReferences": [{"type": "vcs", "url": "https://user:" + P + "@git.corp/app.git"}]}}, "components": []}
    r = run("sbom_validate", sbom_content=json.dumps(cdx))
    assert "SBV_URL_CREDENTIALS" in codes(r) and P not in json.dumps(r)


def test_r3_stub_keeps_other_query_params():
    import copy
    from conftest import PACKAGE_LOCK
    pl = copy.deepcopy(PACKAGE_LOCK)
    pl["packages"]["node_modules/lodash"]["resolved"] = "https://reg.example/lodash.tgz?token=" + P + "&v=1"
    r = run("sbom_generate_stub", content=json.dumps(pl), filename_hint="package-lock.json")
    urls = [x.get("url") for c in r["data"]["sbom"]["components"] for x in c.get("externalReferences", [])]
    assert "https://reg.example/lodash.tgz?v=1" in urls and P not in json.dumps(r)


def test_r3b_encoded_second_query_param_masked_once():
    purl = "pkg:pypi/internal@1.0.0?download_url=https%3A%2F%2Fpypi.corp%2Fx.whl%3Fv%3D1%26token%3D" + P
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "internal", "version": "1.0.0", "purl": purl}]}
    r = run("sbom_validate", sbom_content=json.dumps(cdx))
    assert P not in json.dumps(r)
    assert codes(r).count("SBV_URL_CREDENTIALS") == 1
