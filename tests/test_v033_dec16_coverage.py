"""Regression and coverage tests for v0.3.3 (Dec 16, 2026 AOF updates)."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from artex_defense.detectors import scan_telemetry_file

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_zzz_notexist_canary_variant_detected_without_benign_fp(tmp_path: Path) -> None:
    tp_path = tmp_path / "tp_notexist.jsonl"
    tp_path.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-16T08:15:00Z",
                "source_host": "198.51.100.44",
                "actor": "198.51.100.44",
                "event_type": "http",
                "surface": "web_portal",
                "http_method": "GET",
                "http_path": "/zzz_notexist_9988/default.aspx",
                "status_code": 404,
                "user_agent": "curl/8.7.1",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    fp_path = tmp_path / "fp_benign.jsonl"
    fp_path.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-16T08:16:00Z",
                "source_host": "198.51.100.45",
                "actor": "198.51.100.45",
                "event_type": "http",
                "surface": "web_portal",
                "http_method": "GET",
                "http_path": "/assets/app.js",
                "status_code": 200,
                "user_agent": "Mozilla/5.0",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    tp_windows = scan_telemetry_file(tp_path)
    fp_windows = scan_telemetry_file(fp_path)

    assert any(
        "unit42_agentic_canary_probe" in w.reasons or "known_artex_artifact" in w.reasons
        for w in tp_windows
    ), "zzz_notexist canary probe must trigger unit42_agentic_canary_probe or known_artex_artifact"
    assert not fp_windows


def test_v033_sigma_suricata_and_siem_artifacts_present() -> None:
    k8s_rule = (REPO_ROOT / "rules/sigma/aof_k8s_artex_runner_pod_deployment.yml").read_text(
        encoding="utf-8"
    )
    assert "artex-runner" in k8s_rule
    assert "artex-worker-" in k8s_rule

    w3wp_rule = (
        REPO_ROOT / "rules/sigma/aof_iis_w3wp_agentic_post_exploit_and_lateral.yml"
    ).read_text(encoding="utf-8")
    for token in ("certutil", "ms-Mcs-AdmPwd", "TcpClient", "BeginConnect", "zzz_notexist"):
        assert token in w3wp_rule

    sandbox_rule = (
        REPO_ROOT / "rules/sigma/aof_artex_07x_sandbox_and_redcell_host_execution.yml"
    ).read_text(encoding="utf-8")
    for token in ("bwrap", "podman", "landlock"):
        assert token in sandbox_rule

    suricata = (REPO_ROOT / "rules/network/artex_edge_and_harness.rules").read_text(
        encoding="utf-8"
    )
    assert "sid:9100039;" in suricata
    assert "zzz[-_](?:nonexistent|notexist)" in suricata

    pcre_match = re.search(r'pcre:"/(.+?)/";[^\n]*sid:9100039;', suricata)
    assert pcre_match is not None
    pattern = re.compile(pcre_match.group(1))

    cmd_b64 = base64.b64encode(b"cmd /c whoami").decode("ascii")
    ps_b64 = base64.b64encode(b"powershell -nop -c hostname").decode("ascii")
    curl_flag_b64 = base64.b64encode(b"curl -s -o NUL http://198.51.100.1/").decode("ascii")
    curl_url_b64 = base64.b64encode(b"curl http://198.51.100.1/").decode("ascii")
    assert pattern.search(f"/handler.ashx?c={cmd_b64}") is not None
    assert pattern.search(f"/App.ASPX?qn={ps_b64}") is not None
    assert pattern.search(f"/handler.ashx?c={curl_flag_b64}") is not None
    assert pattern.search(f"/handler.ashx?c={curl_url_b64}") is not None
    assert pattern.search("/handler.ashx?id=1234567890abcdef") is None

    dbx_sql = (REPO_ROOT / "rules/queries/databricks_durable_aof_detections.sql").read_text(
        encoding="utf-8"
    )
    assert "UNBASE64" in dbx_sql
    assert "alert_decoded_webshell_cmd" in dbx_sql
    assert "zzz[-_](nonexistent|notexist)" in dbx_sql

    for rel_path in (
        "rules/queries/microsoft_mde_kql.kql",
        "rules/queries/crowdstrike_logscale_cql.cql",
        "rules/queries/sentinelone_s1ql.s1ql",
        "rules/queries/elastic_ech_eql.eql",
    ):
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "bwrap" in text and "ms-Mcs-AdmPwd" in text and "BeginConnect" in text
