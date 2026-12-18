"""Regression and coverage tests for v0.3.4 (Dec 18, 2026 Hunt.io & live-telemetry updates)."""

from __future__ import annotations

import re
from pathlib import Path

from artex_defense.detectors import (
    AI_MCP_DISCOVERY_PATH_RE,
    MALFORMED_LLM_BROWSER_UA_RE,
    SENSITIVE_WEB_PIVOT_RE,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_truncated_applewebkit_malformed_ua_detected_without_real_browser_fp() -> None:
    assert MALFORMED_LLM_BROWSER_UA_RE.search(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    )
    assert MALFORMED_LLM_BROWSER_UA_RE.search(
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
    )
    # Full legitimate Chrome / Safari UAs must never match
    assert not MALFORMED_LLM_BROWSER_UA_RE.search(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    assert not MALFORMED_LLM_BROWSER_UA_RE.search(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
    )


def test_expanded_ai_assistant_and_code_runner_paths_match_without_benign_fp() -> None:
    for path in (
        "/.claude/.credentials.json",
        "/.claude.json",
        "/.anthropic/config.json",
        "/.config/anthropic/credentials/default.json",
        "/cline_mcp_settings.json",
        "/.roo/mcp.json",
        "/.vscode/mcp.json",
        "/mcp_settings.json",
        "/.aider.conf.yml",
        "/.config/aider/aider.conf.yml",
        "/.env.anthropic",
        "/env.openai",
        "/.env.ollama",
        "/api/ai/settings",
        "/api/v1/code/blocks/exec/code",
        "/code/blocks/exec/start",
    ):
        assert SENSITIVE_WEB_PIVOT_RE.search(path), f"Expected SENSITIVE_WEB_PIVOT_RE match on {path}"

    for mcp_path in (
        "/.claude/.credentials.json",
        "/cline_mcp_settings.json",
        "/.roo/mcp.json",
        "/.aider.conf.yml",
    ):
        assert AI_MCP_DISCOVERY_PATH_RE.search(mcp_path)

    for benign in ("/docs/index.html", "/assets/app.js", "/api/v1/health", "/.env.example"):
        assert not SENSITIVE_WEB_PIVOT_RE.search(benign)


def test_v034_suricata_sigma_zeek_and_intel_artifacts_present() -> None:
    suricata = (REPO_ROOT / "rules/network/artex_edge_and_harness.rules").read_text(encoding="utf-8")
    assert "sid:9100030; rev:2;" in suricata
    assert "sid:9100040;" in suricata
    assert "alert tls !$HOME_NET any -> $HOME_NET any" in suricata
    assert "cline_mcp_settings" in suricata
    assert "code\\/blocks\\/exec\\/" in suricata

    pcre40 = re.search(r'pcre:"/(.+?)/i";[^\n]*sid:9100040;', suricata)
    assert pcre40 is not None
    pat40 = re.compile(pcre40.group(1), re.IGNORECASE)
    assert pat40.search("/api/v1/code/blocks/exec/code")
    assert pat40.search("/code/blocks/exec/start")
    assert not pat40.search("/api/v1/code/docs")

    sigma = (
        REPO_ROOT / "rules/sigma/aof_self_id_tripwire_and_llmjacking_probe.yml"
    ).read_text(encoding="utf-8")
    for token in ("cline_mcp_settings.json", "/.claude/.credentials.json", "/code/blocks/exec/code"):
        assert token in sigma

    intel = (REPO_ROOT / "rules/intel_hunting/enterprise_intel_hunt_queries.md").read_text(
        encoding="utf-8"
    )
    for token in (".hexstrike_api_key", "hexstrike-ai-config.yaml", "cairn-prompts", "findings.sarif"):
        assert token in intel
