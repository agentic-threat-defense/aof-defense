# Agentic Offensive Frameworks (AOFs): Behavioral TTPs vs. MITRE ATT&CK v20

**Executive Summary**  
MITRE ATT&CK v20 introduced new Enterprise techniques for attacking AI systems, yet **85–90% of real-world Agentic Offensive Framework (AOF) intrusions** (ARTEX, BaaRai/ARTEX, ARTEX-Ultra, AntiFox, HexStrike, PentAGI, CAIRN, CyberStrikeAI, RedCell, ScopeWeaver, Strix, Xalgorix) still land on classic Enterprise ATT&CK IDs (`T1595`, `T1190`, `T1059`, `T1003`, `T1098`, `T1552`). Mapping alerts strictly to ATT&CK IDs makes an autonomous intrusion look identical to a human-led attack—except compressed from days into **under three hours**.

What cleanly separates AOFs from human operators and legacy static scanners is **how the LLM control loop executes those techniques**. Below are the **10 distinct behavioral TTPs** observed across live telemetry and incident response, mapped to ATT&CK v20 and actionable detection layers.

---

## 1. Distinct Behavioral TTPs of Agentic Offensive Frameworks

| # | AOF Behavioral TTP | ATT&CK Mapping | Distinguishing Agentic Signature | Primary Detection Layer |
| :--- | :--- | :--- | :--- | :--- |
| **1** | **Machine-Readable Spec & MCP Surface Harvesting** | `T1595.003` (Wordlist Scanning) | Prioritizes API contracts and agent protocols (`/openapi.json`, `/swagger.json`, `/.well-known/mcp*`, `/sse`, `POST /mcp`, `/api/ai/config`, `/api/llm/config`) so the LLM can auto-generate valid requests. | WAF / Edge Proxy, HTTP DPI |
| **2** | **Dynamic Spec-to-Exploit Synthesis & Vhost/Cursor Pivoting** | `T1190` (Exploit Public-Facing App) | Parses custom auth headers, internal hostnames, and pagination cursors from HTTP responses and replays them **5–8 seconds later** via `Host:` header pivots or synthesized JSON-RPC 2.0 `tools/call` payloads. | WAF / Reverse Proxy, Passive Canaries |
| **3** | **LLM Think-Time Cadence & Self-Correcting Error Loops** | `T1190` / `T1595` | Distinct **5–8s reasoning pauses** between turns followed by ~200ms micro-bursts mutating payloads/paths after `400`/`403`/`404` or WAF `BLOCK` events until achieving an `Origin 200 OK` bypass. | Decrypted WAF Logs, HTTP Telemetry |
| **4** | **Cross-Layer Client Impersonation & Multi-TLS Whiplash** | `T1071.001` (Web Protocols) | Spoofs browser User-Agents while omitting `Accept-Language`, sending `Accept-Encoding: identity`, and negotiating Python/Go/OpenSSL `JA4`—or cycling **3–10 distinct TLS stacks within 15 minutes** as the agent swaps tools (`curl`, `httpx`, `nuclei`, `playwright`). | TLS `JA4` + HTTP Correlation, WAF |
| **5** | **Programmatic Shell Framing (Intent-IDs & Echo Banners)** | `T1059` (Enterprise) / `T1701` (ICS v20) | Embeds per-turn intent-ID tokens and structured stdout boundary delimiters (e.g., `===SECTION===`) in shell one-liners so the LLM can reliably parse raw terminal output. | EDR Process Telemetry (MDE / CS / S1) |
| **6** | **Growing-Context "Sawtooth" LLM API Egress** | `T1071.001` (Web Protocols) | Outbound encrypted payload bytes grow linearly **3×–50×** across 8–60 turns (`Pearson r >= 0.75`) as tool outputs accumulate in the LLM context window, often paired with direct non-standard LLM API DNS lookups. | Passive NetFlow / TLS + Passive DNS |
| **7** | **Compressed Zero-Dwell Kill Chains (< 3h to Privileged Access)** | `T1087` -> `T1098` | Parallel multi-domain enumeration (auth, injection, SSRF, deserialization, exposure) and immediate credential-to-lateral pivots with no human dwell time between phases. | Bi-Directional Flow, EDR, SIEM |
| **8** | **Automated OAST / Blind-SSRF & Cloud IMDS Rebinding** | `T1552.005` / `T1041` | Automated outbound callbacks to OAST domains (`oast.*`, `interact.sh`, private Interactsh, async DNSLog OOB attribution) triggered minutes after inbound probing, plus wildcard-DNS or SSRF parameters resolving to `169.254.169.254`. | Passive DNS + Inbound-Triggered Flow |
| **9** | **ORB / Residential-Proxy `JA4` Teleportation & Ephemeral Burners** | `T1090.003` / `T1583` | Identical non-browser `(JA4_b, JA4_c)` client stack rotating across `>= 3` ASNs/IPs against a single target within 15 minutes, 0–1 day ephemeral VPS infrastructure, and raw-IP TLS fatal alert -> SNI retries. | Edge WAF (`JA4` + ASN), Passive DNS |
| **10** | **Cloud App-Plane & Service Principal Token Abuse** | `T1098.001` / `T1528` | Targets third-party/custom Entra App Registrations and Service Principals, exploits 60-minute unrevocable SP bearer tokens, strips `cp1` claims to bypass Continuous Access Evaluation (CAE), and pivots via Key Vault SP roles. | Cloud Identity / Entra / Okta Logs |

---

## 2. MITRE ATT&CK v20 / v20.1 — Truly New AI & Anti-Automation IDs

While ATT&CK v20 does not define a separate "AOF" sub-matrix, the following **newly added or expanded IDs** directly intersect with agentic operations and should be mapped alongside the behavioral TTPs above:

* **`T1699` — Direct Prompt Injection:** Adversarial prompts delivered directly to an LLM interface.
* **`T1698` — Indirect Prompt Injection:** Instructions embedded in web pages, documents, code, or tickets ingested by an AI agent.
* **`T1700` — AI-Enabled Exfiltration:** Steering an enterprise AI agent or MCP bridge to stage and exfiltrate sensitive data.
* **`T1608.007` — AI Result Poisoning:** Seeding web content to manipulate AI search and assistant outputs.
* **`T1685.007` — Impair Autonomous Defenses:** Tricking LLM-assisted SOC triage or malware analysis pipelines into truncating or skipping alerts.
* **`T1696.001` / `T1696.002` — Anti-Automation Evasion:** Automating or bypassing CAPTCHA/bot defenses.
* **`T1195.001` *(Updated)* — Compromise Software Dependencies & Dev Tools:** Expanded to cover IDE project files and AI coding-agent skill/config files.

---

## 3. Key Takeaway for Security Leadership & SOC Operations

* **ATT&CK IDs tell you *what* the adversary targeted** (`T1190`, `T1059`, `T1098`)—which looks identical on paper to human intrusions.
* **Behavioral wire and endpoint telemetry tells you *it is an autonomous agent***—via `JA4`/UA/`Accept-Language` contradictions, spec-to-MCP exploitation loops, 5–8s self-correction cadences, `===SECTION===` shell framing, and growing-context sawtooth traffic.
* **Operational Imperative:** Because AOFs compress reconnaissance-to-admin timelines to **under 3 hours** and outpace static IP blocklists via Day-0 burner IPs and residential proxies, defense must pair **zero-IOC behavioral detection** with **pre-authorized rapid containment** (including 90-minute Entra App/Service Principal isolation and credential rotation per Microsoft DART Dec 14 guidance).
