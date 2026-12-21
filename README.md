# sbom-gate-mcp

[![smithery badge](https://smithery.ai/badge/sbom-gate-mcp)](https://smithery.ai/server/sbom-gate-mcp)
[![Glama](https://glama.ai/mcp/servers/voni1004-png/sbom-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/sbom-gate-mcp)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-sbom-gate-mcp-ec0b78c6/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-sbom-gate-mcp-ec0b78c6)


Offline MCP server and CLI for dependency, **SBOM** and **license** supply-chain checks. It validates CycloneDX JSON (1.4/1.5/1.6) and SPDX JSON (2.2/2.3) SBOMs, audits lockfiles and manifests (`package-lock.json`, `uv.lock`, `poetry.lock`, `requirements.txt`, `Cargo.lock`, `go.sum`, `pyproject.toml`, `package.json`) for unpinned versions, missing hashes, non-HTTPS sources and embedded credentials, checks SPDX license expressions against policies, compares supply-chain risk between releases, and generates deterministic CycloneDX 1.5 snapshots. It never contacts a registry or vulnerability API, never runs subprocesses and never uses the network.

mcp-name: io.github.voni1004-png/sbom-gate-mcp

## For AI Agents

- **Discovery files**: [`llms.txt`](llms.txt), [`skills/sbom-gate/SKILL.md`](skills/sbom-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json).
- **Run from GitHub (works now, before PyPI publication)**:
  ```bash
  uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate-mcp
  ```
- **Run from PyPI (after publication)**: `uvx sbom-gate-mcp`
- **Machine-friendly output**: every tool returns a JSON envelope with `schema_version`, `ok`, `status` (PASS/WARN/FAIL), `summary`, `issues[]` (`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`; structured error codes (`SBG_*`) tell the agent what to fix next. Use `max_issues` / `verbose` to control token usage.
- **Inputs**: pass a file inside `SBOMGATE_ALLOWED_DIRS` (default: current directory; in GUI MCP clients whose working directory is the app folder, set it to the absolute project path), or inline `*_content`. Formats are auto-detected; for inline content pass `format` or `filename_hint` (e.g. `uv.lock`).

### MCP client configuration
```json
{
  "mcpServers": {
    "sbom-gate": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/sbom-gate-mcp.git", "sbom-gate-mcp"],
      "env": { "SBOMGATE_ALLOWED_DIRS": "." }
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `sbom_validate` | CycloneDX/SPDX structure and metadata (`bomFormat`/`specVersion`, `spdxVersion`, `dataLicense`, `documentNamespace`, `creationInfo`), required component fields, PURL syntax, duplicate `bom-ref`/`SPDXID`, invalid/weak hashes, missing hashes and licenses, dangling dependency references, DESCRIBES variants, self references and dependency cycles, credentials in URLs/PURL qualifiers. 0-100 score. |
| `sbom_audit_lockfile` | Unpinned versions and manifest ranges, git dependencies not pinned to a commit SHA, missing or weak integrity hashes, non-HTTPS and SSH sources, embedded credentials in private index/registry URLs (always masked), duplicate versions and same-version hash conflicts. |
| `sbom_check_licenses` | Parses SPDX license expressions (AND/OR/WITH, parentheses, `+`, `LicenseRef-`) and evaluates policies `no-strong-copyleft` (default), `permissive-only`, `custom` (allow/deny lists). Flags AGPL/GPL/SSPL, restricted/proprietary (`UNLICENSED`), ambiguous (`BSD`) and unspecified (NOASSERTION/NONE/missing) licenses. |
| `sbom_diff_release` | Baseline vs new release: added/removed components, upgrades/downgrades, new copyleft or unspecified licenses, license changes, hashes removed or changed for the same version, source host changes. Verdict `INCREASED` / `UNCHANGED` / `DECREASED`. |
| `sbom_generate_stub` | Deterministic minimal CycloneDX 1.5 JSON snapshot from a lockfile/manifest with name, version, PURL, hashes (SRI base64 converted to hex), licenses, sanitized URLs and a dependency graph when available. Returns `data.sbom` and `data.sbom_json`. |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate validate sbom.cdx.json --json
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate audit uv.lock --json
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate licenses poetry.lock --policy permissive-only --json
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate diff release-1.cdx.json release-2.cdx.json --json
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate stub package-lock.json --sbom-only
```

`python -m sbom_gate_mcp` starts the MCP stdio server. Exit codes: `0` PASS/WARN, `1` FAIL, `3` input or security error.

## Response format

```json
{
  "schema_version": "1.0.0",
  "ok": false,
  "tool": "sbom_audit_lockfile",
  "status": "FAIL",
  "summary": { "headline": "...", "score": 52, "counts": { "high_count": 2 } },
  "issues": [
    { "code": "SBL_URL_CREDENTIALS", "severity": "HIGH", "location": "requirements.txt:line 3", "message": "...", "fix_hint": "..." }
  ],
  "data": {},
  "next_action": "...",
  "truncated": false
}
```

Status: FAIL if any CRITICAL/HIGH issue (or any MEDIUM/LOW with `strict=true`; INFO never fails); WARN if only MEDIUM/LOW; otherwise PASS. Issues are sorted by severity before truncation, and counts/status use the full list.

## Security defaults

- Fully offline static analysis; no registry, OSV/NVD or network access, no subprocesses.
- Paths are confined to `SBOMGATE_ALLOWED_DIRS`; `..`, symbolic links/junctions, UNC paths, URLs, `~`, reserved names and control characters are rejected.
- Limits: 2 MiB per file (`SBOMGATE_MAX_FILE_BYTES` can lower it), JSON/TOML nesting depth 64, duplicate JSON keys and NaN/Infinity rejected, 50,000 components, iterative cycle detection.
- Zero-leak: credentials in URLs (`user:password@`, token-only userinfo, percent-encoded userinfo, `?token=`) and PURL qualifiers are masked in findings and removed from generated SBOMs; emails, token patterns and host absolute paths are masked. Hashes are public integrity values and may be shown.

## Limitations

Offline only: no CVE/OSV matching and no license lookup from registries, so license checks rely on license metadata present in the input (`uv.lock`, `requirements.txt`, `Cargo.lock` and `go.sum` do not record licenses). SPDX 3.x JSON-LD, CycloneDX XML and SPDX tag-value are not supported. Version ordering approximates SemVer/PEP 440. Generated snapshots are minimal and should be enriched before formal distribution.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT
