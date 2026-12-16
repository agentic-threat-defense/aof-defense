## Summary

<!-- Briefly describe what this PR adds, fixes, or tunes and why. -->

## Type of Change

- [ ] New detection rule / behavioral hunt
- [ ] False-positive guard or query optimization
- [ ] CLI / parser / Watchtower / test fix
- [ ] Documentation update

## Verification Checklist

- [ ] Ran `.venv/bin/pytest -v -m "not live"` locally (0 failures)
- [ ] If any Sigma rule in `rules/sigma/` changed, recompiled all 8 packs via `.venv/bin/aof-hunt sigma-compile --rules-dir rules/sigma --export-dir rules/queries/compiled_sigma` (0 failures)
- [ ] Ran `.venv/bin/mkdocs build --strict` cleanly (if docs changed)
- [ ] Added paired **positive synthetic attack** and **benign false-positive guard** tests (for new detections/parsers)

## Operational Safety & Defensive Scope Checklist

- [ ] Strictly defensive: contains no offensive exploit code, active scanners, or weaponized payloads
- [ ] Zero sensitive data: contains no victim/customer IPs, private hostnames, internal SIEM catalog/table names, API keys, or personal paths
- [ ] Public threat indicators in Markdown are defanged and cite primary-source references
