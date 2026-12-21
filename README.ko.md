# sbom-gate-mcp

[![Glama](https://glama.ai/mcp/servers/voni1004-png/sbom-gate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/sbom-gate-mcp)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-sbom-gate-mcp-ec0b78c6/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-sbom-gate-mcp-ec0b78c6)


의존성·**SBOM**·**라이선스** 공급망을 레지스트리/OSV API 호출·서브프로세스·네트워크 없이 오프라인으로 점검하는 MCP 서버 겸 CLI입니다. CycloneDX JSON(1.4/1.5/1.6)·SPDX JSON(2.2/2.3) SBOM을 검증하고, lockfile·매니페스트(`package-lock.json`, `uv.lock`, `poetry.lock`, `requirements.txt`, `Cargo.lock`, `go.sum`, `pyproject.toml`, `package.json`)의 버전·해시 미고정, 비HTTPS 소스, URL 내 인증정보를 감사하며, SPDX 라이선스 식 정책 검사, 릴리스 간 공급망 리스크 비교, 결정적 CycloneDX 1.5 스냅샷 생성을 제공합니다.

mcp-name: io.github.voni1004-png/sbom-gate-mcp

## AI 에이전트용

- 탐색 파일: [`llms.txt`](llms.txt), [`skills/sbom-gate/SKILL.md`](skills/sbom-gate/SKILL.md), [`server.json`](server.json), [`smithery.yaml`](smithery.yaml), [`mcp.json`](mcp.json), [`.mcp.json`](.mcp.json)
- GitHub에서 바로 실행(PyPI 등록 전에도 동작):
  ```bash
  uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate-mcp
  ```
- PyPI 등록 후: `uvx sbom-gate-mcp`
- 모든 툴은 `schema_version`, `ok`, `status`(PASS/WARN/FAIL), `summary`, `issues[]`(`code`, `severity`, `location`, `message`, `fix_hint`), `next_action`, `truncated`를 담은 JSON을 반환합니다.
- 입력: `SBOMGATE_ALLOWED_DIRS`(기본 현재 디렉터리) 안의 파일, 또는 `*_content` 인라인 텍스트. 형식은 자동 감지하며 인라인 입력은 `format` 또는 `filename_hint`로 지정할 수 있습니다.

## 툴

| 툴 | 용도 |
|---|---|
| `sbom_validate` | CycloneDX/SPDX 구조·필수 메타데이터, PURL 형식, 중복 `bom-ref`/`SPDXID`, 해시·라이선스 누락, 끊긴 참조, 의존성 순환을 검증합니다. |
| `sbom_audit_lockfile` | 버전·해시 미고정, 커밋 SHA 미고정 git 의존성, 비HTTPS 소스, 프라이빗 인덱스 URL 인증정보(항상 마스킹), 중복·충돌 버전을 감사합니다. |
| `sbom_check_licenses` | SPDX 라이선스 식(AND/OR/WITH)을 파싱해 `no-strong-copyleft`, `permissive-only`, `custom` 정책으로 AGPL/GPL/SSPL·제한적·미지정 라이선스를 점검합니다. |
| `sbom_diff_release` | 기준선 대비 추가·제거·업그레이드·다운그레이드, 신규 copyleft·미지정 라이선스, 해시 제거·변경을 비교하고 INCREASED/UNCHANGED/DECREASED를 판정합니다. |
| `sbom_generate_stub` | lockfile/매니페스트에서 PURL·버전·해시·라이선스를 담은 결정적 CycloneDX 1.5 스냅샷을 생성합니다(인증정보 제거). |

## CLI

```bash
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate audit uv.lock --json
uvx --from git+https://github.com/voni1004-png/sbom-gate-mcp.git sbom-gate stub package-lock.json --sbom-only
```

종료 코드: `0` PASS/WARN, `1` FAIL, `3` 입력·보안 오류.

## 보안 기본값

- 완전 오프라인 정적 분석이며 레지스트리·OSV/NVD 호출, 서브프로세스 실행을 하지 않습니다.
- 경로는 `SBOMGATE_ALLOWED_DIRS`로 제한되고 `..`, 심볼릭 링크/정션, UNC, URL, `~` 등은 거부됩니다.
- 파일 2 MiB, JSON/TOML 중첩 깊이 64, 중복 JSON 키·NaN/Infinity 거부, 컴포넌트 50,000개 상한, 반복문 기반 순환 탐지.
- Zero-Leak: URL 인증정보(`user:password@`, 토큰 단독 userinfo, 퍼센트 인코딩, `?token=`)와 PURL qualifier 인증정보는 결과에서 마스킹되고 생성 SBOM에서 제거되며, 이메일·토큰 패턴·호스트 절대경로도 마스킹합니다.

## 한계

오프라인 전용이므로 CVE 매칭이나 레지스트리 라이선스 조회는 하지 않습니다. 라이선스 검사는 입력에 기록된 라이선스 메타데이터에 의존합니다(`uv.lock`, `requirements.txt`, `Cargo.lock`, `go.sum`에는 라이선스가 없음). SPDX 3.x JSON-LD, CycloneDX XML, SPDX tag-value는 지원하지 않습니다. 버전 순서는 SemVer/PEP 440을 근사합니다.

## 라이선스

MIT
