# Standards mappings

Reference material moved out of the README. These tables say which Super Tanks
layers are *relevant to* each framework category or incident. A mapping is a
design statement: it is not a certification, and it is not a claim that every
listed threat is fully mitigated. Where a mapping is backed by tests in this
repository, the test is named; otherwise the row is marked "maps to".

Limits of the layers themselves are listed in [`SYSTEM_CARD.md`](../SYSTEM_CARD.md)
("What this system does NOT defend against") and [`RISK_REGISTER.md`](RISK_REGISTER.md).

## OWASP Top 10 for Agentic Applications (ASI 2026)

Super Tanks is mapped against the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/). The table lists the layers that are relevant to each category; it does not say the category is fully covered.

| ASI | Threat | Relevant layers (maps to) |
|---|---|---|
| **ASI01** | Agent Goal Hijack — attacker manipulates objectives, instructions, or decision path | ZEF Firewall (1), Soul Files (2), Allowlists (4), GO-Gate (5) |
| **ASI02** | Tool Misuse & Exploitation — unsafe or attacker-induced tool use | DIQ Layer (3), Allowlists (4), Tool Zone Isolation (8), Circuit Breaker (7), GO-Gate (5), allowed_agents (10) |
| **ASI03** | Agent Identity & Privilege Abuse — identity gaps, privilege escalation | Soul Files (2), Allowlists (4), allowed_agents (10), 5-level user access |
| **ASI04** | Agentic Supply Chain Vulnerabilities — poisoned MCP/A2A registries, tampered tool descriptions | MCP Security Manager (9), DIQ Layer (3), Sandbox (6), Tool Zone Isolation (8) |
| **ASI05** | Unexpected Code Execution (RCE) — natural-language paths trigger arbitrary execution | Sandbox (6), GO-Gate (5), ZEF Firewall (1), DIQ Layer (3), Tool Zone Isolation (8) |
| **ASI06** | Memory & Context Poisoning — long-lasting behavior changes via poisoned memory | Soul Files (2), RBAC + tripwires in memory module, DIQ Layer (3) |
| **ASI07** | Insecure Inter-Agent Communication — spoofed messages misdirect agent clusters | A2A whitelist + escalation rules, Allowlists (4), Soul Files (2) |
| **ASI08** | Cascading Failures — multi-step failures spread across workflows | Circuit Breaker (7), GO-Gate (5), Provider Failover GO-Gate (12), LOCKDOWN mode, full audit log |
| **ASI09** | Human-Agent Trust Exploitation — attackers exploit human-agent trust | GO-Gate (5) with Telegram approvals, audit log, content filter |
| **ASI10** | Rogue Agents — agents act beyond intended scope | Soul Files (2), Allowlists (4), allowed_agents (10), Zeph proactive monitoring, Dual Mode |

## MITRE ATLAS mapping

Beyond OWASP, the layers can also be mapped to the [MITRE ATLAS](https://atlas.mitre.org/) adversary-technique matrix. The agent-relevant techniques and the layers that address them:

| ATLAS technique | Threat | Relevant layers (maps to) |
|---|---|---|
| **AML.T0051** — LLM Prompt Injection (Direct & Indirect) | Crafted input subverts the model's instructions; indirect payloads ride in via retrieved/tool content | ZEF Firewall (1); tool-output re-scan + `untrusted_content` provenance tagging (`gateway._scan_response_for_injection`); DIQ (3); GO-Gate (5) |
| **AML.T0054** — LLM Jailbreak | Prompt forces the model past its guardrails | ZEF Firewall (1), Soul Files (2), LOCKDOWN / Night mode, Trust score |
| **AML.T0057** — LLM Data Leakage | Crafted queries pull out secrets or training data | Provider Trust Tier (11), Allowlists (4), Tool Zone Isolation (8), `secret_probe` filters, audit sanitiser |
| **AML.T0053** — LLM Plugin Compromise | A poisoned tool/plugin is induced into unsafe action | MCP Security Manager (9), DIQ frozen contracts (3), Tool Zone Isolation (8) |
| **AML.T0010** — ML Supply Chain Compromise | Poisoned model, registry, or dependency | MCP Security Manager (9), DIQ frozen contracts (3), Sandbox (6) |
| **AML.T0024 / T0025** — Exfiltration via inference API / cyber means | Data smuggled out through the agent's own channels | Provider Trust Tier (11) + Failover GO-Gate (12), `data_exfil` egress filters, Allowlists (4), append-only audit log |
| **AML.T0012** — Valid Accounts | Stolen or forged agent identity used to act | HMAC identity tokens (`core/security/agent_identity.py`), Allowlists (4), Trust score |

*ATLAS is a living framework; technique IDs are given per the current matrix at [atlas.mitre.org](https://atlas.mitre.org/) and should be verified there before formal audit use.*

### Public incidents and the layers they map to

Incident names and dates are carried over from the earlier README and were not re-verified when this file was split out. None of these rows has a dedicated test in this repository: each says which layer
is relevant to the attack class, nothing more. The "Class" column uses the OWASP
ASI categories above.

| Incident | Date | Class | Layers it maps to |
|---|---|---|---|
| Anthropic MCP SDK STDIO command execution | Apr 2026 | ASI05 / ASI04 | Sandbox (6) + DIQ (3) |
| ContextCrush (Noma Security disclosure) | 5 Mar 2026 | ASI06 | Soul Files (2) + memory tripwires |
| Mercor / LiteLLM credential breach | 2 Apr 2026 | ASI03 / ASI04 | Allowlists (4) + MCP Security Manager (9) |
| ~200,000 unauthenticated MCP instances exposed | 2026 | ASI04 | MCP Security Manager (9) trust levels |
| Nine of eleven MCP registries poisoned (OX research) | Apr 2026 | ASI04 | DIQ frozen contracts (3) + zone isolation (8) |
| Invariant Labs MCP Tool Poisoning (TPA / FSP) | Mar 2025 | ASI02 / ASI04 | DIQ Layer (3) + Tool Zone Isolation (8) |

### Compliance posture for the EU AI Act

The EU AI Act's obligations phase in over several years rather than on a single date. Following the **Digital Omnibus** political agreement (7 May 2026), most stand-alone high-risk obligations — **Art. 12 (logging)**, **Art. 14 (human oversight)**, **Art. 15 (robustness & cybersecurity)** and **Art. 27 (FRIA)** — are deferred to **~2 December 2027**. **Art. 13 (transparency)** and certain other duties still apply from **2 August 2026**, and Annex I product-embedded high-risk systems follow on **2 August 2028**.

> The Digital Omnibus is a provisional political agreement, not yet final law — these dates may move. This section is not legal advice; verify the current timeline before relying on it.

The obligations are coming, and preparing for them takes time. The listed controls are the parts of this repository that relate to those articles:

- Logging and traceability (Art. 12) — every decision recorded, every soul SHA256-sealed
- Human oversight (Art. 14) — GO-Gate is human-in-the-loop by design
- Robustness and cybersecurity (Art. 15) — multiple simultaneous enforcement layers
- Transparency (Art. 13) — auditable decisions and a published [system card](../SYSTEM_CARD.md)

Nothing here is an audit or a conformity assessment.

## Further mappings

Two further mappings:

- **[Agent Control Specification (ACS)](ACS_MAPPING.md)** — how the 12 layers cover the ACS five runtime checkpoints (input, LLM, state, tool execution, output).
- **[NIST AI governance](COMPLIANCE_NIST.md)** — AI RMF (GOVERN/MAP/MEASURE/MANAGE), AI 600-1 GenAI Profile, and the emerging IR 8596 Cyber AI Profile / COSAiS agentic overlays.

