from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from conftest import FAKE_GH, FAKE_PW, GOOD_CDX, codes, no_leak, run, write
from sbom_gate_mcp import security as sec


def test_path_traversal_and_outside_denied(ws: Path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "x.json").write_text(json.dumps(GOOD_CDX))
    for p in ("../outside/x.json", str(outside / "x.json"), "..", "sub/../../x.json"):
        r = run("sbom_validate", sbom_path=p)
        assert r["ok"] is False and r["error"]["code"] in ("SBG_PATH_DENIED", "SBG_PATH_INVALID"), (p, r)


@pytest.mark.parametrize("p,code", [
    ("file:///etc/passwd", "SBG_PATH_INVALID"), ("~/x.json", "SBG_PATH_INVALID"), ("//server/share/x.json", "SBG_PATH_INVALID"),
    ("good.cdx.json:stream", "SBG_PATH_INVALID"), ("bad\x00.json", "SBG_PATH_INVALID"),
])
def test_path_syntax_rejected(ws: Path, p, code):
    r = run("sbom_validate", sbom_path=p)
    assert r["ok"] is False and r["error"]["code"] == code


def test_symlink_blocked(ws: Path, tmp_path_factory):
    outside = tmp_path_factory.mktemp("out2")
    (outside / "secret.json").write_text(json.dumps(GOOD_CDX))
    os.symlink(outside / "secret.json", ws / "link.json")
    os.symlink(outside, ws / "linkdir")
    for p in ("link.json", "linkdir/secret.json"):
        r = run("sbom_validate", sbom_path=p)
        assert r["ok"] is False and r["error"]["code"] == "SBG_SYMLINK_BLOCKED", r


def test_size_limit(ws: Path):
    write(ws, "big.json", b'{"bomFormat":"CycloneDX","x":"' + b"a" * (2 * 1024 * 1024 + 10) + b'"}')
    r = run("sbom_validate", sbom_path="big.json")
    assert r["ok"] is False and r["error"]["code"] == "SBG_SIZE_LIMIT"
    r = run("sbom_validate", sbom_content=" " * (2 * 1024 * 1024 + 10))
    assert r["error"]["code"] == "SBG_SIZE_LIMIT"


def test_json_depth_limit_and_duplicates_and_nonfinite():
    deep = "[" * 2000 + "]" * 2000
    r = run("sbom_validate", sbom_content='{"bomFormat":"CycloneDX","components":' + deep + "}")
    assert r["ok"] is False and r["error"]["code"] == "SBG_SIZE_LIMIT"
    r = run("sbom_validate", sbom_content='{"bomFormat":"CycloneDX","bomFormat":"x"}')
    assert r["error"]["code"] == "SBG_PARSE_ERROR"
    for bad in ('{"bomFormat":"CycloneDX","version":NaN}', '{"bomFormat":"CycloneDX","version":1e500}'):
        r = run("sbom_validate", sbom_content=bad)
        assert r["ok"] is False and r["error"]["code"] == "SBG_PARSE_ERROR", bad


def test_toml_depth_limit():
    txt = "a = " + "[" * 500 + "]" * 500
    r = run("sbom_audit_lockfile", lockfile_content=txt, filename_hint="uv.lock")
    assert r["ok"] is False and r["error"]["code"] == "SBG_SIZE_LIMIT"


def test_parse_error_does_not_echo_content():
    r = run("sbom_validate", sbom_content='{"bomFormat": "CycloneDX", "secret_marker_zzz": ')
    assert r["ok"] is False and "secret_marker_zzz" not in json.dumps(r)
    r = run("sbom_audit_lockfile", lockfile_content="[unclosed = 'toml_marker_qqq'", filename_hint="uv.lock")
    assert r["ok"] is False and "toml_marker_qqq" not in json.dumps(r)


def test_binary_and_missing(ws: Path):
    write(ws, "bin.json", b"\x00\x01\x02")
    assert run("sbom_validate", sbom_path="bin.json")["error"]["code"] == "SBG_PARSE_ERROR"
    assert run("sbom_validate", sbom_path="nope.json")["error"]["code"] == "SBG_FILE_NOT_FOUND"


def test_invalid_options():
    assert run("sbom_validate", sbom_content="{}", sbom_path="x")["error"]["code"] == "SBG_INPUT_INVALID"
    assert run("sbom_validate")["error"]["code"] == "SBG_INPUT_INVALID"
    assert run("sbom_validate", sbom_content="{}", max_issues=0)["error"]["code"] == "SBG_INPUT_INVALID"
    assert run("sbom_validate", sbom_content="{}", verbose="yes")["error"]["code"] == "SBG_INPUT_INVALID"
    assert run("sbom_check_licenses", content="{}", policy="bogus")["error"]["code"] == "SBG_INPUT_INVALID"
    assert run("sbom_audit_lockfile", lockfile_content="{}", format="nope")["error"]["code"] == "SBG_INPUT_INVALID"
    assert run("sbom_audit_lockfile", lockfile_content="x", filename_hint="../uv.lock")["error"]["code"] == "SBG_INPUT_INVALID"


def test_cycle_bomb_graph_is_iterative():
    n = 5000
    comps = [{"type": "library", "bom-ref": f"r{i}", "name": f"p{i}", "version": "1"} for i in range(n)]
    deps = [{"ref": f"r{i}", "dependsOn": [f"r{(i + 1) % n}"]} for i in range(n)]
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps, "dependencies": deps}
    r = run("sbom_validate", sbom_content=json.dumps(doc))
    assert "SBV_DEPENDENCY_CYCLE" in codes(r)


def test_url_credential_detection_and_redaction():
    cases = {
        f"https://user:{FAKE_PW}@pypi.internal/simple": "url_userinfo_password",
        f"https://{FAKE_GH}@github.com/x/y": "url_userinfo_token",
        "https://user%3A" + FAKE_PW + "%40host/x": "url_userinfo_password",
        f"https://h/x?token={FAKE_PW}": "url_query_credential",
    }
    for url, kind in cases.items():
        assert kind in sec.url_credential_kinds(url), url
        red = sec.redact_url(url)
        assert FAKE_PW not in red and FAKE_GH not in red, red
    for safe in ("git+ssh://git@github.com/x/y", "https://" + "$" + "{NPM_TOKEN}@h/x", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"):
        assert sec.url_credential_kinds(safe) == [], safe


def test_sanitizer_keeps_purls_masks_emails():
    s = sec.sanitize_text("pkg:pypi/requests@2.31.0 pkg:npm/lodash@4.17.21 mail bob@example.com")
    assert "pkg:pypi/requests@2.31.0" in s and "pkg:npm/lodash@4.17.21" in s and "bob@example.com" not in s


def _cdx_with_creds() -> str:
    o = json.loads(json.dumps(GOOD_CDX))
    o["components"][0]["purl"] = f"pkg:pypi/requests@2.31.0?download_url=https://user:{FAKE_PW}@h/x"
    o["components"][0]["externalReferences"] = [{"type": "distribution", "url": f"https://{FAKE_GH}@h/x"}]
    return json.dumps(o)


def test_zero_leak_across_tools():
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"},
            "node_modules/a": {"version": "1.0.0", "resolved": f"https://user:{FAKE_PW}@reg.example/a.tgz"},
            "node_modules/b": {"version": "1.0.0", "resolved": f"git+https://{FAKE_GH}@github.com/x/b.git#abc"}}}
    txt = json.dumps(lock)
    no_leak(run("sbom_audit_lockfile", lockfile_content=txt, filename_hint="package-lock.json"))
    no_leak(run("sbom_generate_stub", content=txt, filename_hint="package-lock.json"))
    no_leak(run("sbom_check_licenses", content=txt, filename_hint="package-lock.json"))
    no_leak(run("sbom_diff_release", base_content=json.dumps({"lockfileVersion": 3, "packages": {"": {}}}), head_content=txt,
                base_format="package-lock", head_format="package-lock"))
    no_leak(run("sbom_validate", sbom_content=_cdx_with_creds()))
    no_leak(run("sbom_check_licenses", content=_cdx_with_creds()))
    req = f"--index-url https://{FAKE_GH}@pypi.example/simple\nfoo==1.0\n"
    no_leak(run("sbom_audit_lockfile", lockfile_content=req, filename_hint="requirements.txt"))


def test_purl_qualifier_credentials_flagged():
    r = run("sbom_validate", sbom_content=_cdx_with_creds())
    assert "SBV_URL_CREDENTIALS" in codes(r)
    no_leak(r)


def test_no_network_or_subprocess_imports():
    import sbom_gate_mcp
    root = Path(sbom_gate_mcp.__file__).parent
    banned = ("import socket", "import urllib.request", "import subprocess", "import http.client", "import requests", "from urllib.request", "os.system", "os.popen")
    for f in root.glob("*.py"):
        src = f.read_text()
        for b in banned:
            assert b not in src, (f.name, b)
