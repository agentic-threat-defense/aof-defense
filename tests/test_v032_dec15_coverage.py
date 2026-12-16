"""Regression and coverage tests for v0.3.2 (Dec 13-15, 2026 AOF updates)."""

from __future__ import annotations

import json
from pathlib import Path

from artex_defense.detectors import SENSITIVE_WEB_PIVOT_RE, scan_telemetry_file

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_artex_07x_assessment_and_redcell_uas_detected_without_benign_fp(tmp_path: Path) -> None:
    tp_events = [
        {
            "timestamp": "2026-12-15T10:00:01Z",
            "source_host": "198.51.100.71",
            "actor": "198.51.100.71",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": "/openapi.json",
            "user_agent": "ARTEX-Assessment/1.0",
            "status_code": 200,
        },
        {
            "timestamp": "2026-12-15T10:01:01Z",
            "source_host": "198.51.100.72",
            "actor": "198.51.100.72",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "POST",
            "http_path": "/mcp",
            "user_agent": "RedCell/0.13.3",
            "status_code": 200,
        },
    ]
    p = tmp_path / "v032_uas.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in tp_events) + "\n", encoding="utf-8")
    cands = scan_telemetry_file(p)
    assert len(cands) == 2
    for cand in cands:
        assert "agentic_user_agent_burst" in cand.reasons
        assert cand.risk_score >= 70

    benign = [
        {
            "timestamp": f"2026-12-15T10:05:0{i}Z",
            "source_host": "198.51.100.88",
            "actor": "198.51.100.88",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": "/docs/index.html",
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            "status_code": 200,
        }
        for i in range(4)
    ]
    p_fp = tmp_path / "v032_benign.jsonl"
    p_fp.write_text("\n".join(json.dumps(e) for e in benign) + "\n", encoding="utf-8")
    assert scan_telemetry_file(p_fp) == []


def test_ai_gateway_secret_paths_match_sensitive_web_pivot() -> None:
    for path in ("/api/ai/config", "/api/llm/config", "/api/settings/ai", "/api/settings/llm"):
        assert SENSITIVE_WEB_PIVOT_RE.search(path), f"Expected pivot match for {path}"
    assert not SENSITIVE_WEB_PIVOT_RE.search("/api/public/health")


def test_v032_sigma_suricata_and_sql_artifacts_present() -> None:
    sigma_dir = REPO_ROOT / "rules" / "sigma"
    assert (sigma_dir / "aof_artex_07x_sandbox_and_redcell_host_execution.yml").exists()
    assert (sigma_dir / "aof_self_id_tripwire_and_llmjacking_probe.yml").exists()

    suricata = (REPO_ROOT / "rules" / "network" / "artex_edge_and_harness.rules").read_text(encoding="utf-8")
    for sid in ("sid:9100036;", "sid:9100037;", "sid:9100038;"):
        assert sid in suricata

    dbx_sql = (REPO_ROOT / "rules" / "queries" / "databricks_durable_aof_detections.sql").read_text(encoding="utf-8")
    for marker in ("is_jarm_or_alpn_probe", "internal_sni_pivot", "CVE-2026-146431", "|assessment|", "redcell/"):
        assert marker in dbx_sql
