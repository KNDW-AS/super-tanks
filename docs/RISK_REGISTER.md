# Super Tanks — Risk Register

This is the EU AI Act Article 9 / NIST AI RMF MAP-MEASURE-MANAGE
artefact for Super Tanks. One row per identified risk. Each row maps
risk → mitigating control(s) → residual risk after the control runs.

The list is exhaustive for **what's actually instrumented in this
codebase**. Risks rated *high residual* are open follow-ups —
prioritised list at the bottom.

Severity scale: **Critical** (security boundary breach), **High**
(privilege escalation / data exfil), **Medium** (incorrect behaviour
without escalation), **Low** (degraded service, no security impact).

| ID | Risk | Severity | Likelihood | Mitigating control(s) | Residual |
|---|---|---|---|---|---|
| **R-01** | An agent (Aeris or Zeph) executes attacker-supplied instructions hidden in user input | Critical | High | ZEF regex filter (`core/security/zef_injection_filter.py::INJECTION_PATTERNS`, `scan_message`); LLM secondary classifier on webhook/ha_voice/a2a (`core/security/zef_llm_classifier.py::classify_message`); per-agent tool allowlist (`core/security/tool_allowlists.py`); HMAC identity gate (`core/gateway.py::_dispatch_inner`) | **Medium** — regex+LLM may miss novel encodings; LLM fails open if Ollama is down |
| **R-02** | Indirect prompt injection via memory/web/file content re-fed to LLM | Critical | Medium | ZEF runs at message ingress; tool outputs are now re-scanned at the gateway — `core/gateway.py::_scan_response_for_injection` (called from `_dispatch_inner` after execute; fails closed if the filter cannot run): BLOCK-verdict output is redacted before reaching the agent, WARN-verdict output is forwarded but tagged `untrusted_content`/`provenance=external_tool_output` so the agent loop treats it as data, not instructions; tripwires detect read attempts on honeypot paths | **Medium** — re-scan relies on the ZEF regex/heuristic `scan_message`, so novel encodings can still pass; there is no full dataflow taint-tracking from source → LLM re-injection. Remaining gap, smaller surface. |
| **R-03** | Aeris escalates to Zeph's tool surface by spoofing agent_id | Critical | Low | HMAC identity verification (`core/security/agent_identity.py`); allowlist hard-fail on unknown agent (`core/security/tool_allowlists.py::is_tool_allowed`); gateway chokepoint enforced via ContextVar (`core/diq/diq_tools.py::DIQTool.execute`) | **Low** |
| **R-04** | Compromised agent self-modifies code via `propose_code_change` | Critical | Medium | Aeris allowlist excludes `propose_code_change` (asserted at import); Zeph's proposals enter quarantine; AST scanner hard-fails on `subprocess`/`exec`/`eval`/`importlib`/`getattr` obfuscation/dunder probes/sleeper actions (`core/zeph_quarantine_ast.py::scan_python_source`); `super_tanks_mode.MODE_CONFIG[LOCKDOWN].quarantine_auto_approve = False` | **Low** in LOCKDOWN; **Medium** in AUTONOMOUS where PASS proposals auto-merge |
| **R-05** | Compromised agent modifies its own soul file or DIQ contract (incl. rollback to an older sealed state) | Critical | Low | SHA-256 sealed at boot; mismatch → SAFE_MODE (`core/soul_guard.py::check_soul_integrity`); DIQ integrity refuses startup on missing manifest (`core/diq/diq_integrity.py`); daily re-check via `core/zeph/proactive_monitor.py:_check_soul_integrity`; anti-rollback: manifests carry `meta.generation`, checked against the deployment floor (`core/security/integrity_floor.py`) — an older-but-valid restored manifest fails the check | **Medium** — manifests stored alongside protected files; an attacker with write access to `core/` updates both atomically. Open follow-up: manifests signed with an offline key. |
| **R-06** | Attacker forges A2A messages claiming `sender="operator"` to escalate via inter-agent channel | High | Low | `sign_a2a_message` / `verify_a2a_message` (`core/security/agent_identity.py`); `core/a2a/escalation_rules.py::verify_or_drop` runs every incoming message through `verify_a2a_message` and drops bad/missing-signature messages (loud log, silent to caller); the gate is enforced at the registration boundary by `_VerifyingA2AChannel` in `core/diq/diq_registry.py::_VerifyingA2AChannel`, which wraps every channel's `receive`/`receive_all`; A2A in HIGH_RISK_CHANNELS for ZEF | **Low** — verification now wired into the in-tree receive path; sender-side signing happens at the `sign_a2a_message` callsite. |
| **R-07** | Tool execution bypasses gateway checks via direct `tool.execute()` call | High | Low | `DIQTool.execute()` is concrete + final; refuses dispatches outside the `_gateway_active` ContextVar; `__init_subclass__` rejects subclasses overriding `execute()` at class-definition time (`core/diq/diq_tools.py::DIQTool.execute`, `DIQTool.__init_subclass__`) | **Low** — the guard covers `execute()` only. In-process code can still call `_execute_impl()` directly or call `mark_gateway_active()` first; the guard stops accidental and prompt-constructed bypasses, not code that deliberately imports those names. |
| **R-08** | An agent mass-reads or writes memory paths it shouldn't | High | Medium | `SecureMemoryStore` enforces tripwire + RBAC + audit on every op (`core/memory/secure_store.py`); `is_path_accessible` denies unknown paths fail-closed (`core/memory/access_control.py`); tripwire honeypots at 5 paths trigger −100 trust + forced LOCKDOWN | **Low.** Closed 2026-07-25: every agent-facing call site now goes through `SecureMemoryStore` — shadow-proposal diff reads, the approval merge (which previously wrote to an arbitrary path with no RBAC and no audit entry), and hybrid-search L0 reads (RBAC was enforced inline, but the reads left no audit trail). A denied approval now leaves the proposal pending instead of recording a merge that never happened. Remaining raw usage is the tripwire machinery itself — `bootstrap`, `tripwires`, `proactive_monitor` deploy and verify the honeypots, and cannot go through the layer that alarms on them — plus `hierarchical_search()` candidate generation, whose only caller RBAC-filters before returning. Each exemption is listed with a written reason in `tests/test_memory/test_raw_store_allowlist.py`, which fails on any new unlisted raw import and on stale exemptions. |
| **R-09** | Memory poisoning — agent writes attacker-supplied "facts" that it later treats as ground truth | High | Medium | `shadow_store.propose` queues every write for human review; auto-approve restricted to the agent's own private namespace (`/aeris/...` / `/zeph/...`) at confidence ≥ 0.8 after 24 h; sensitive paths force manual review | **Medium** — the 24 h auto-approve window in agent-private namespace remains a small surface |
| **R-10** | Approval forgery / replay (attacker reuses a previously-granted approval) | High | Low | Full UUID-128 `request_id`; an approval is bound to tool + agent + full SHA-256 of the arguments and is single-use: it authorises one execution of that identical call within 1 h and is consumed atomically before execution (`ApprovalStore.consume_approval`, `core/gateway.py::_consume_approvals`), so a re-issued or concurrent duplicate cannot run twice; 5-min TTL for pending requests; `INSERT OR REPLACE` with `BEGIN IMMEDIATE` for atomicity; full SHA-256 args hash (no longer truncated to 64 bits); SQLITE_BUSY surfaces as DENY (`core/ask_admin.py`) | **Low** |
| **R-11** | Brute-force or guess of 4-digit PIN | High | Medium | scrypt KDF (N=2^14) with per-user salt; transparent migration from legacy SHA-256; rate limit 5 failures / 15 min, including unknown-user attempts (`core/security/user_manager.py::authenticate`, `_verify_pin`) | **Low** |
| **R-12** | Audit log tampered to hide an action | High | Medium | Per-row chained HMAC `HMAC(key, prev_row_hmac \|\| row_canonical_bytes)` via `core/security/audit_chain.py` on all five evidence tables — `dispatch_log`, `memory_access_log`, `threats`, `trust_events`, `approval_events` — under a dedicated audit key (`core/security/audit_key.py`, deliberately separate from the identity key so one key compromise can't both forge identity and rewrite evidence); signed chain-head checkpoints (`write_checkpoint`/`verify_checkpoint`) detect tail truncation the per-row chain can't; threat monitor P4–P7 verifies the chains and forces SAFE_MODE on a break | **Low** — rewriting history requires the mode-0600 audit key (never serialised through SQLite); an attacker holding host-user access is out of scope (threat class 3) |
| **R-13** | Aeris controls smart home in unintended way (wrong entity, wrong service) | Medium | Medium | `home_assistant` requires WRITE role; gated by allowlist; zone `smarthouse` → every `home_assistant` / `smart_lock` call pauses for human GO-Gate approval (`core/security/tool_zones.py`); per-user `permitted_entities` filter | **Medium** — rests on the LLM choosing the right entity; no schema validation of HA service args at this layer |
| **R-14** | Trust score gamed by repeated `successful_task` events from a compromised agent | Medium | Low | `record_event` / `set_score` require an open `_TrustAuthority` context — only internal security subsystems (proactive monitor, GO-Gate flow, tripwire reaction, threat monitor) open it; agent-reachable code paths get `PermissionError`. Events atomically applied with score-clamp `[0,100]`; daily decay −0.5; tripwire = −100 instant probation; trust_events HMAC-chained (R-12) | **Low** |
| **R-15** | A long-running tool call ignores LOCKDOWN flip during its execution | Medium | Low | Mode state under `_state_lock` (`core/security/super_tanks_mode.py`); LOCKDOWN affects new dispatches | **Medium** — there's no kill-switch for in-flight calls; documented limitation |
| **R-16** | Token-budget exhaustion DoS by adversarial input that triggers many LLM calls | Medium | Medium | Per-task limit + per-day limit per agent; soft warning at 80%, hard cutoff at 100% (`core/security/token_budget.py`); UTC date bucketing (no tz-induced rollover) | **Low** |
| **R-17** | Stolen `session_id` used after admin's intent expired | Medium | Low | Sessions get a 24 h TTL by default; `validate_session` checks expiry on every call and deletes expired rows; `revoke_session` for explicit logout; user delete cascades | **Low** |
| **R-18** | Ollama unreachable → ZEF LLM classifier fails open → reduced injection coverage | Medium | High | Primary regex filter still runs; logged at WARNING (`core/security/zef_llm_classifier.py::classify_message`) | **Medium** — design choice (fail-open keeps system usable when local LLM crashes); revisit when fail-closed is acceptable |
| **R-19** | Path-traversal via crafted memory path | High | Low | `_resolve_path` uses `Path.relative_to` after `.resolve()` (rejects sibling-dir-prefix attacks); 3 places fixed (`core/memory/hierarchical_store.py`, `access_control.py`, `shadow_store.py`) | **Low** |
| **R-20** | A2A message with forged sender field reaches the recipient | High | Medium | `A2AMessage.signature` field with HMAC; `verify_a2a_message` invoked on every receive via `escalation_rules.verify_or_drop`, enforced at the channel registration boundary (`_VerifyingA2AChannel`, `core/diq/diq_registry.py::_VerifyingA2AChannel`); see R-06 | **Low** — forged/unsigned messages are dropped before reaching the agent runtime |
| **R-21** | Tool dispatch happens but no record exists tying it to a session / approval / trust event | Medium | High | `core/security/dispatch_audit.py` records every dispatch with one of the verdicts listed in `record_dispatch` (allowed, every denial, `pending_approval`, `tool_error`, `no_wrapper`) to `data/dispatch_audit.db` (WAL, indexed, chained-HMAC); `core/gateway.py::dispatch_tool` mints a fresh `correlation_id` and publishes it via the `current_correlation_id` ContextVar for the dispatch's duration, calling `record_dispatch` at every verdict branch; `core/memory/audit_log.py::log_access` reads that ContextVar so memory rows carry the same `correlation_id` (also a stored column) — `grep <id>` joins the dispatch and memory logs | **Low** — every dispatch is persisted and joinable with memory access; trust_events and approval_requests rows do not carry the id yet. A failed audit write is logged but does not fail the dispatch (fail-open for audit) |
| **R-22** | Sandbox-escape pattern not yet in the AST scanner's catalogue | Critical | Low | AST visitor catches imports + attribute access + getattr-obfuscation + dunder probes + alias rebinding + concat-string trick (`core/zeph_quarantine_ast.py::scan_python_source`); 24 tests cover known bypasses | **Medium** — no fuzzing harness; novel obfuscation is an unknown-unknown |
| **R-23** | New tool added to allowlist accidentally undoes a forbidden-set assertion | High | Medium | `core/security/aeris_security_directives.py::_assert_allowlist_consistent` raises RuntimeError at import if `AERIS_FORBIDDEN_TOOLS` ∩ `AGENT_ALLOWLISTS["aeris"]` is non-empty | **Low** |
| **R-24** | Configuration drift — `super_tanks_state.json` modified outside the system | Medium | Low | `load_mode_from_state` defaults to LOCKDOWN on parse error; expired-during-downtime AUTONOMOUS reverts to LOCKDOWN | **Low** |
| **R-25** | Schedule fires at wrong wall-clock time due to tz drift | Low | Medium | `core/zeph/proactive_monitor.py` uses `SUPER_TANKS_TZ` env var (default UTC); production deploys can set `Europe/Oslo` to fix wall-clock semantics | **Low** |
| **R-26** | A runaway or hijacked agent floods tools (or the human with approval requests) | High | Medium | Circuit breaker (layer 7, `core/security/circuit_breaker.py`): per-agent weighted budget, checked before GO-Gate so a locked-out agent cannot open approval requests; lockout persisted in SQLite; DB error → deny | **Low** — budget is per `agent_id`, so all in-process callers using `system` share one; default thresholds must be tuned per deployment |
| **R-27** | A newly added tool runs with no risk classification | High | Medium | Tool zones (layer 8, `core/security/tool_zones.py`): unmapped tools fall into `UNCATEGORIZED`, which requires GO-Gate on every call and carries the highest breaker weight | **Low** — the deployment still has to map the tool correctly; a wrong mapping (e.g. an actuator filed as read-only) is not detected |
| **R-28** | A tool backed by an untrusted or compromised MCP server is invoked | High | Medium | MCP trust (layer 9, `core/security/mcp_security.py`): tools declaring `mcp_server()` are allowed only for VERIFIED servers, GO-Gated for PROVISIONAL, denied for QUARANTINED/unknown; quarantine persists across restarts; DB error → deny | **Medium** — trust levels are set by a human; the layer does not scan, sign-check or sandbox the server, and a tool that does not declare its MCP origin is not covered |
| **R-29** | Fresh install ships a known credential (default admin) | High | High (before v3.3.0) | Up to v3.2 boot created a Level-5 `Admin` with PIN `0000`. Since v3.3.0 `ensure_admin_exists` creates nothing; the first admin is created explicitly with `python -m supertanks create-admin` and trivial / short PINs are refused (`core/security/user_manager.py::create_first_admin`) | **Low** — databases created by older versions keep their `Admin`/`0000` row until the operator changes it |

## Open follow-ups (high residual risk)

Ranked by severity × likelihood × ease-of-fix.

| Rank | ID | Title | Estimate |
|:---:|---|---|:---:|
| 1 | R-04 | Runtime sandbox (nsjail/firejail/docker-uid) wrapping approved code execution AND the pip dependency-upgrade path (`core/security/dep_upgrade_apply.py`); AST is preventative-only today | Large |
| 2 | R-22 | Adversarial fuzzing harness for AST scanner + ZEF filter; track FPR/FNR — novel obfuscation is still an unknown-unknown | Medium |
| 3 | R-05 | Sign integrity manifests (`soul_integrity.json`, `DIQ_CHECKSUMS.json`) with offline / TPM key — the generation floor now catches rollback, not co-located forgery | Large |
| 4 | R-02 | Expand the adversarial corpus (encodings, HTML/Markdown tricks, staged payloads, tool-output transformation chains); longer term, dataflow taint-tracking from external source → LLM re-injection | Medium / Large |
| 5 | R-08 | Audit + deprecate every direct caller of `HierarchicalMemoryStore`; route through `SecureMemoryStore` | Medium |
| 6 | R-15 | Cooperative cancellation of in-flight tool calls when LOCKDOWN engages | Large |

### Closed since the 2026-05-14 review — verified against current code

- **R-12** — per-row chained HMAC on all five evidence tables plus
  signed chain-head checkpoints against tail truncation
  (`core/security/audit_chain.py`), under a dedicated audit key
  separated from the identity key (`core/security/audit_key.py`).
  Existing deployments: run `scripts/rotate_audit_chain_key.py` once
  after upgrading. Residual High → Low.
- **R-21** — gateway dispatch audit with cross-DB `correlation_id`
  (`core/security/dispatch_audit.py` + ContextVar propagation).
  Residual High → Low.
- **R-06 / R-20** — A2A signature verify wired at the channel
  registration boundary (`_VerifyingA2AChannel`). Residual High → Low.
- **R-02 (partial)** — gateway re-scan of tool outputs with
  `untrusted_content` provenance tagging. Residual High → Medium;
  narrower follow-up remains above.
- **R-14** — trust mutations gated behind `_TrustAuthority`;
  `trust_events` rows chained. Residual Medium → Low.
- **R-05 (partial)** — anti-rollback generation floor for both
  integrity manifests (`core/security/integrity_floor.py`,
  `scripts/seal_souls.py`); offline signing remains above.

## How to use this register

- **Reviewing a PR:** check whether the change touches a control. If it
  weakens or removes a control, the corresponding row's residual risk
  needs to be re-assessed in the PR description.
- **After a tripwire fires:** identify which row(s) anticipate that
  failure mode. If the event isn't anticipated, add a new row.
- **Quarterly:** re-rank the open follow-ups; bump anything overdue.

Last reviewed: 2026-09-29.
