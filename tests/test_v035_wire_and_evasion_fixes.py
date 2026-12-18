"""Regression tests for v0.3.5 real-wire Docker/KVM & adaptive stress-test fixes (Gaps #1-#5)."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import yaml

from artex_defense.detectors import scan_telemetry_file
from artex_defense.eval_harness import evaluate_sigma_rule_on_events

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_gap1_suricata_external_rules_use_not_home_net() -> None:
    suricata = (REPO_ROOT / "rules/network/artex_edge_and_harness.rules").read_text(encoding="utf-8")
    for sid in (9100037, 9100038, 9100040):
        line = next(ln for ln in suricata.splitlines() if f"sid:{sid};" in ln)
        assert "!$HOME_NET any -> $HOME_NET any" in line, f"sid:{sid} must use !$HOME_NET to avoid default EXTERNAL_NET:any LAN FPs"


def test_gap2_base64_webshell_engine_and_suricata_survive_leading_spaces_and_long_params(tmp_path: Path) -> None:
    suricata = (REPO_ROOT / "rules/network/artex_edge_and_harness.rules").read_text(encoding="utf-8")
    m = re.search(r'pcre:"/(.+?)/";[^\n]*sid:9100039;', suricata)
    assert m is not None
    pat = re.compile(m.group(1))

    evasive_cmds = [
        "  cmd /c whoami",
        "   powershell -nop -c hostname",
        " certutil -decode x.b64 y.ashx",
        "  curl -s -o NUL http://198.51.100.1/",
        "  curl http://198.51.100.1/",
    ]
    events = []
    for idx, cmd in enumerate(evasive_cmds):
        b64 = base64.urlsafe_b64encode(cmd.encode()).decode()
        uri = f"/app/handler.ashx?action={b64}"
        assert pat.search(uri) is not None, f"sid:9100039 missed {cmd!r}"
        events.append(
            {
                "timestamp": f"2026-12-18T12:00:{idx*10:02d}Z",
                "source_host": f"198.51.100.{20+idx}",
                "actor": f"198.51.100.{20+idx}",
                "event_type": "http",
                "surface": "web_portal",
                "http_method": "GET",
                "http_path": uri,
                "status_code": 200,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            }
        )

    p = tmp_path / "b64_ws.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    wins = scan_telemetry_file(p)
    assert len(wins) == len(evasive_cmds)
    assert all("base64_webshell_query_exec" in w.reasons and w.risk_score >= 90 for w in wins)

    # Benign ASP.NET query parameters (returnurl/token/non-shell Base64) must produce 0 FPs
    benign_b64 = base64.b64encode(b"https://portal.example.org/dashboard?tab=overview").decode()
    benign_events = [
        {
            "timestamp": "2026-12-18T12:05:00Z",
            "source_host": "198.51.100.90",
            "actor": "198.51.100.90",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": f"/app/login.aspx?returnurl={benign_b64}",
            "status_code": 200,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        },
        {
            "timestamp": "2026-12-18T12:05:05Z",
            "source_host": "198.51.100.90",
            "actor": "198.51.100.90",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": f"/app/report.ashx?custom={benign_b64}",
            "status_code": 200,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        },
    ]
    p_fp = tmp_path / "b64_benign.jsonl"
    p_fp.write_text("\n".join(json.dumps(e) for e in benign_events) + "\n", encoding="utf-8")
    assert scan_telemetry_file(p_fp) == []


def test_gap3_and_gap5_sigma_w3wp_encoded_ps_and_generic_ns_sandbox_recon() -> None:
    iis_rule = yaml.safe_load(
        (REPO_ROOT / "rules/sigma/aof_iis_w3wp_agentic_post_exploit_and_lateral.yml").read_text(encoding="utf-8")
    )
    assert evaluate_sigma_rule_on_events(
        iis_rule,
        [
            {
                "event_type": "process",
                "parent_process": r"C:\Windows\System32\inetsrv\w3wp.exe",
                "process": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "command_line": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA",
            }
        ],
    ) == 1
    assert evaluate_sigma_rule_on_events(
        iis_rule,
        [
            {
                "event_type": "process",
                "parent_process": r"C:\Windows\System32\services.exe",
                "process": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "command_line": "powershell.exe -NoP -EncodedCommand SQBFAFgA",
            }
        ],
    ) == 0

    sbx_rule = yaml.safe_load(
        (REPO_ROOT / "rules/sigma/aof_artex_07x_sandbox_and_redcell_host_execution.yml").read_text(encoding="utf-8")
    )
    assert evaluate_sigma_rule_on_events(
        sbx_rule,
        [
            {
                "event_type": "process",
                "process": "/usr/bin/unshare",
                "command_line": "unshare --user --pid --fork --mount-proc /bin/sh -c whoami; curl http://169.254.169.254/",
            }
        ],
    ) == 1
    assert evaluate_sigma_rule_on_events(
        sbx_rule,
        [
            {
                "event_type": "process",
                "process": "/usr/bin/unshare",
                "command_line": "unshare --user --pid --fork --mount-proc true",
            }
        ],
    ) == 0


def test_gap4_single_truncated_applewebkit_ua_with_4xx_burst_triggers_malformed_ua(tmp_path: Path) -> None:
    events = [
        {
            "timestamp": f"2026-12-18T12:10:{i:02d}Z",
            "source_host": "198.51.100.77",
            "actor": "198.51.100.77",
            "event_type": "http",
            "surface": "web_portal",
            "http_method": "GET",
            "http_path": f"/probe-{i}.json",
            "status_code": 404,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        }
        for i in range(6)
    ]
    p = tmp_path / "single_trunc.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    wins = scan_telemetry_file(p)
    assert wins and "malformed_llm_browser_ua_cluster" in wins[0].reasons
