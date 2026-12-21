---
name: sbom-gate
description: Validate CycloneDX/SPDX SBOMs, audit lockfiles and manifests for unpinned versions, missing hashes, insecure or credential-bearing sources, check SPDX license policies, diff supply-chain risk between releases, and generate deterministic CycloneDX 1.5 snapshots, using the sbom-gate-mcp MCP server or CLI.
---

# sbom-gate skill

Use this skill when a project has dependency files (package-lock.json, uv.lock, poetry.lock, requirements.txt, Cargo.lock, go.sum, pyproject.toml, package.json) or SBOMs (*.cdx.json, *.spdx.json) and you need to check them after changing dependencies, or before tagging a release.

## Start the server
```
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate-mcp
```
Set `SBOMGATE_ALLOWED_DIRS` to the project directory if it is not the working directory.

## Tools
| Tool | Use when |
|---|---|
| `sbom_audit_lockfile` | A dependency was added or updated: unpinned versions/ranges, git refs without commit SHA, missing hashes, http/git sources, credentials in index URLs, conflicting hashes |
| `sbom_check_licenses` | Check for AGPL/GPL/SSPL, restricted, ambiguous or unspecified licenses; policies no-strong-copyleft, permissive-only, custom |
| `sbom_generate_stub` | Produce a CycloneDX 1.5 snapshot from a lockfile or manifest before release |
| `sbom_validate` | Check a CycloneDX/SPDX SBOM for structural and metadata problems, duplicate refs, invalid PURLs, cycles |
| `sbom_diff_release` | Compare the previous release SBOM/lockfile with the new one |

## Workflow
1. Call `sbom_audit_lockfile` on the lockfile.
2. Call `sbom_generate_stub` and pass `data.sbom_json` to `sbom_validate`.
3. Call `sbom_check_licenses` on the SBOM (lockfiles without license metadata return `SBC_NO_LICENSE_DATA`).
4. Call `sbom_diff_release` with the previous release as base.
5. Fix HIGH findings, then repeat.

## Reading results
- `status`: PASS / WARN / FAIL. `ok=false` with `error` means an input or security error.
- `issues[]` sorted by severity; default max 20, use `verbose=true` for up to 200.
- Credentials in URLs are always masked; hash values are public and may appear.
- `next_action` suggests the next step.

## CLI
```
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate audit uv.lock --json
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate stub package-lock.json --sbom-only
```
