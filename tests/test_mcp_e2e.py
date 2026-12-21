"""Real MCP stdio client-server end-to-end tests for sbom-gate-mcp."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from conftest import BAD_CDX, no_leak

TOOLS = ["sbom_audit_lockfile", "sbom_check_licenses", "sbom_diff_release", "sbom_generate_stub", "sbom_validate"]


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(ws: Path) -> None:
    async def _run() -> None:
        env = dict(os.environ)
        env["SBOMGATE_ALLOWED_DIRS"] = str(ws)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        params = StdioServerParameters(command=sys.executable, args=["-m", "sbom_gate_mcp"], env=env, cwd=str(ws))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert sorted(t.name for t in tools.tools) == TOOLS
                for t in tools.tools:
                    assert t.description and t.inputSchema

                res = _payload(await session.call_tool("sbom_validate", {"sbom_path": "good.cdx.json"}))
                assert res["status"] == "PASS", res
                res = _payload(await session.call_tool("sbom_validate", {"sbom_path": "good.spdx.json"}))
                assert res["summary"]["format"] == "spdx"
                res = _payload(await session.call_tool("sbom_validate", {"sbom_content": json.dumps(BAD_CDX), "verbose": True}))
                assert res["status"] == "FAIL" and "SBV_DUPLICATE_REF" in [i["code"] for i in res["issues"]]
                no_leak(res)
                for key in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
                    assert key in res
                res = _payload(await session.call_tool("sbom_audit_lockfile", {"lockfile_path": "requirements.txt"}))
                assert "SBL_URL_CREDENTIALS" in [i["code"] for i in res["issues"]]
                no_leak(res)
                res = _payload(await session.call_tool("sbom_audit_lockfile", {"lockfile_path": "bad/package-lock.json"}))
                assert res["status"] == "FAIL"
                no_leak(res)
                res = _payload(await session.call_tool("sbom_check_licenses", {"path": "poetry.lock"}))
                assert res["status"] == "FAIL"
                res = _payload(await session.call_tool("sbom_diff_release", {"base_path": "good.cdx.json", "head_path": "bad.cdx.json"}))
                assert res["summary"]["verdict"] == "INCREASED"
                res = _payload(await session.call_tool("sbom_generate_stub", {"path": "uv.lock"}))
                assert res["data"]["sbom"]["specVersion"] == "1.5"
                res = _payload(await session.call_tool("sbom_validate", {"sbom_path": "../good.cdx.json"}))
                assert res["ok"] is False and [i["code"] for i in res["issues"]] == ["SBG_PATH_DENIED"]

    asyncio.run(_run())


def _cli(ws: Path, *args):
    env = dict(os.environ)
    env["SBOMGATE_ALLOWED_DIRS"] = str(ws)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    return subprocess.run([sys.executable, "-m", "sbom_gate_mcp.cli", *args], cwd=ws, env=env, capture_output=True, text=True)


def test_cli_exit_codes_and_json(ws: Path) -> None:
    p = _cli(ws, "validate", "good.cdx.json", "--json")
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["status"] == "PASS"
    p = _cli(ws, "validate", "bad.cdx.json", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["status"] == "FAIL"
    p = _cli(ws, "audit", "uv.lock", "--json")
    assert p.returncode == 0
    p = _cli(ws, "audit", "requirements.txt", "--json")
    assert p.returncode == 1
    p = _cli(ws, "licenses", "poetry.lock", "--json")
    assert p.returncode == 1
    p = _cli(ws, "licenses", "good.cdx.json", "--policy", "permissive-only", "--json")
    assert p.returncode == 0
    p = _cli(ws, "diff", "good.cdx.json", "bad.cdx.json", "--json")
    assert p.returncode == 1 and json.loads(p.stdout)["summary"]["verdict"] == "INCREASED"
    p = _cli(ws, "stub", "package-lock.json", "--sbom-only")
    assert p.returncode == 0 and json.loads(p.stdout)["bomFormat"] == "CycloneDX"
    p = _cli(ws, "validate", "../good.cdx.json", "--json")
    assert p.returncode == 3
    p = _cli(ws, "validate", "good.cdx.json")
    assert p.returncode == 0 and "[PASS]" in p.stdout
    p = _cli(ws, "--version")
    assert "0.1.0" in p.stdout
    p = _cli(ws, "--help")
    assert "licenses" in p.stdout and "stub" in p.stdout
