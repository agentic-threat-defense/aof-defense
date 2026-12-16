# Contributing to AOF Defense (`aof-defense`)

Thank you for helping strengthen open defensive coverage against Agentic Offensive Frameworks (AOFs). Please review the scope, operational-safety rules, and validation checks below before opening an issue or pull request.

## 1. Defensive-Only & Operational Safety Rules (Strict)

This repository is **strictly defensive**. Contributions that violate any of the following rules will be closed immediately:

- **No Offensive Tooling or Weaponized Payloads:** Do not submit exploit code, active scanners, attack harnesses, or functional command-injection payloads. Represent malicious tradecraft through defensive behavioral telemetry, neutralized indicators, and synthetic test fixtures.
- **Zero Victim or Proprietary Telemetry:** Never submit real customer/victim IP addresses, internal hostnames, private SIEM catalog/table names, API keys, bearer tokens, canary secrets, or unredacted production logs. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.example` / `.invalid` hostnames in all fixtures and examples.
- **Defang Public Threat Indicators:** Defang malicious domains, URLs, and raw C2 IPs in Markdown documentation (e.g., `hxxps://`, `[.]`). Cite published primary-source advisories or public research for new indicators.
- **No Bare-Metal Exposure:** Never browse or pull live attacker infrastructure directly when gathering evidence. Follow [docs/quarantine_sop.md](docs/quarantine_sop.md) and [SECURITY.md](SECURITY.md).

## 2. What Makes a Great Contribution

- **Zero-IOC / Behavioral Detections:** Prefer durable behavioral patterns (TLS/HTTP cross-layer mismatches, think-time cadence, control-plane privilege pivots, process framing) over brittle static strings.
- **False-Positive Hardening:** Document realistic benign enterprise traffic patterns (CDNs, corporate SWGs, vulnerability scanners, CI/CD runners, EDR/IT automation) and add explicit false-positive guards alongside every new detection.
- **Paired Synthetic Tests:** Every new engine detector or Sigma rule must include at least:
  1. A **positive synthetic attack test** verifying detection, and
  2. A **negative benign traffic test** verifying zero false positives against realistic enterprise noise.
- **Cross-Platform Parity:** When adding or modifying Sigma rules in `rules/sigma/`, always regenerate all compiled SIEM/XDR packs in `rules/queries/compiled_sigma/`.

## 3. Local Development & Required Pre-PR Checks

```bash
git clone https://github.com/agentic-threat-defense/aof-defense.git
cd aof-defense

python3 -m venv .venv
.venv/bin/pip install -e ".[dev,sigma,docs]"

# 1. If you added or edited any Sigma rule in rules/sigma/, recompile all 8 packs:
.venv/bin/aof-hunt sigma-compile --rules-dir rules/sigma --export-dir rules/queries/compiled_sigma

# 2. Run the full offline test suite (must pass with 0 failures):
.venv/bin/pytest -v -m "not live"

# 3. Verify documentation builds cleanly with zero broken links or warnings:
.venv/bin/mkdocs build --strict -d /tmp/aof_docs_check && rm -rf /tmp/aof_docs_check
```

*(The legacy `artex-hunt` CLI alias remains available alongside `aof-hunt`.)*

## 4. Submitting a Pull Request

1. Fork the repository and create a focused branch from `main`.
2. Keep PRs scoped to a single detection theme, bug fix, or documentation update.
3. Complete every item in the pull request template checklist.
4. Ensure all GitHub Actions CI checks pass before requesting review.

## 5. Reporting Security Issues

Do **not** open a public issue for security vulnerabilities in parsers, Docker sandboxes, MCP tools, or lab templates—or if sensitive data was accidentally committed. Report privately via [GitHub Security Advisories](https://github.com/agentic-threat-defense/aof-defense/security/advisories/new) per [SECURITY.md](SECURITY.md).
