from __future__ import annotations

import json
from pathlib import Path

import pytest

# Runtime-assembled, fake credential values (never real secrets).
FAKE_PW = "s3cr" + "etpw" + "XYZ"
FAKE_GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1L2M3N4O5P6Q7R8"
SECRETS = [FAKE_PW, FAKE_GH]

H64 = "a" * 64

GOOD_CDX = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "metadata": {"timestamp": "2026-01-01T00:00:00Z", "component": {"type": "application", "bom-ref": "root", "name": "app", "version": "1.0.0"}},
    "components": [
        {"type": "library", "bom-ref": "pkg:pypi/requests@2.31.0", "name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0",
         "hashes": [{"alg": "SHA-256", "content": H64}], "licenses": [{"license": {"id": "Apache-2.0"}}]},
        {"type": "library", "bom-ref": "pkg:npm/lodash@4.17.21", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21",
         "hashes": [{"alg": "SHA-512", "content": "b" * 128}], "licenses": [{"license": {"id": "MIT"}}]},
    ],
    "dependencies": [{"ref": "root", "dependsOn": ["pkg:pypi/requests@2.31.0", "pkg:npm/lodash@4.17.21"]}],
}

BAD_CDX = {
    "bomFormat": "CycloneDX", "specVersion": "1.5",
    "metadata": {"component": {"type": "application", "bom-ref": "dup", "name": "app"}},
    "components": [
        {"type": "library", "bom-ref": "dup", "name": "a", "version": "1.0", "purl": "pkg:npm/a@"},
        {"bom-ref": "dup", "name": "b", "purl": "pkg:NPM/b@1.0", "licenses": [{"license": {"id": "GPL-3.0-only"}}]},
        {"type": "library", "name": "c", "version": "1", "externalReferences": [
            {"type": "distribution", "url": "https://user:" + FAKE_PW + "@private.example/c.tgz"}]},
    ],
    "dependencies": [{"ref": "dup", "dependsOn": ["b-x"]}, {"ref": "b-x", "dependsOn": ["dup"]}, {"ref": "ghost", "dependsOn": []}],
}
BAD_CDX["dependencies"][0]["dependsOn"] = ["dup2"]
BAD_CDX["components"][1]["bom-ref"] = "dup2"
BAD_CDX["dependencies"][1]["dependsOn"] = ["dup"]

GOOD_SPDX = {
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "app",
    "documentNamespace": "https://example.com/spdx/app-1",
    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
    "packages": [
        {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1.0", "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
         "licenseConcluded": "MIT", "licenseDeclared": "MIT"},
        {"SPDXID": "SPDXRef-requests", "name": "requests", "versionInfo": "2.31.0", "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
         "licenseConcluded": "NOASSERTION", "licenseDeclared": "Apache-2.0",
         "checksums": [{"algorithm": "SHA256", "checksumValue": H64}],
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.31.0"}]},
    ],
    "relationships": [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
        {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-requests"},
    ],
}

PACKAGE_LOCK = {
    "name": "app", "version": "1.0.0", "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"lodash": "^4.17.21"}},
        "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                                "integrity": "sha512-" + "q" * 86 + "==", "license": "MIT"},
        "node_modules/@scope/pkg": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
                                    "integrity": "sha512-" + "w" * 86 + "==", "license": "Apache-2.0"},
    },
}

BAD_PACKAGE_LOCK = {
    "name": "app", "lockfileVersion": 2,
    "packages": {
        "": {"name": "app"},
        "node_modules/evil": {"version": "1.0.0", "resolved": "http://user:" + FAKE_PW + "@evil.example/evil.tgz"},
        "node_modules/gitdep": {"version": "1.0.0", "resolved": "git+https://" + FAKE_GH + "@github.com/x/gitdep.git#main"},
        "node_modules/chalk": {"version": "4.1.2", "integrity": "sha512-" + "a" * 86 + "=="},
        "node_modules/x/node_modules/chalk": {"version": "4.1.2", "integrity": "sha512-" + "b" * 86 + "=="},
    },
    "dependencies": {"evil": {"version": "1.0.0"}},
}

UV_LOCK = '''version = 1
requires-python = ">=3.11"

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "urllib3" },
]
sdist = { url = "https://files.pythonhosted.org/packages/x/requests-2.31.0.tar.gz", hash = "sha256:''' + H64 + '''" }

[[package]]
name = "urllib3"
version = "2.0.7"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://files.pythonhosted.org/packages/y/urllib3-2.0.7.whl", hash = "sha256:''' + "c" * 64 + '''" },
]
'''

POETRY_LOCK = '''[[package]]
name = "requests"
version = "2.31.0"
license = "Apache-2.0"

[[package]]
name = "gplpkg"
version = "1.0.0"
license = "GPL-3.0-or-later"

[metadata]
lock-version = "2.0"

[metadata.files]
requests = [{file = "requests-2.31.0.tar.gz", hash = "sha256:''' + H64 + '''"}]
gplpkg = [{file = "gplpkg-1.0.0.tar.gz", hash = "sha256:''' + "d" * 64 + '''"}]
'''

REQUIREMENTS = "requests==2.31.0 --hash=sha256:" + H64 + "\nflask>=2.0\n--extra-index-url https://user:" + FAKE_PW + "@pypi.internal/simple\n"

CARGO_LOCK = '''version = 3

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "''' + "e" * 64 + '''"
'''

GO_SUM = "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\ngithub.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n"

PYPROJECT = '''[project]
name = "app"
version = "0.1.0"
license = "MIT"
dependencies = ["requests>=2.0", "flask==3.0.0"]
'''

PACKAGE_JSON = json.dumps({"name": "app", "version": "1.0.0", "license": "MIT", "dependencies": {"lodash": "^4.17.21", "left-pad": "*"},
                           "peerDependencies": {"react": ">=17"}})


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("SBOMGATE_ALLOWED_DIRS", str(tmp_path))
    files = {
        "good.cdx.json": json.dumps(GOOD_CDX), "bad.cdx.json": json.dumps(BAD_CDX), "good.spdx.json": json.dumps(GOOD_SPDX),
        "package-lock.json": json.dumps(PACKAGE_LOCK), "uv.lock": UV_LOCK, "poetry.lock": POETRY_LOCK,
        "requirements.txt": REQUIREMENTS, "Cargo.lock": CARGO_LOCK, "go.sum": GO_SUM, "pyproject.toml": PYPROJECT,
        "package.json": PACKAGE_JSON,
    }
    for n, c in files.items():
        (tmp_path / n).write_text(c, encoding="utf-8")
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "package-lock.json").write_text(json.dumps(BAD_PACKAGE_LOCK), encoding="utf-8")
    return tmp_path


def write(ws: Path, name: str, content: str | bytes) -> Path:
    p = ws / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p


def codes(res: dict) -> list[str]:
    return [i["code"] for i in res["issues"]]


def run(fn_name: str, **kw) -> dict:
    from sbom_gate_mcp import service as svc
    kw.setdefault("verbose", True)
    return svc.run_guarded(fn_name, getattr(svc, fn_name), **kw)


def no_leak(res: dict) -> None:
    blob = json.dumps(res, ensure_ascii=False)
    for v in SECRETS:
        assert v not in blob, v
