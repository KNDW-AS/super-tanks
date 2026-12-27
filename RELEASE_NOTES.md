# Unreleased

## ZEF detectors for tool outputs (optional)

- Four LLM-free detectors run after the regex filter on every tool output:
  phrase similarity (multilingual sentence embeddings), a phrase matcher
  that tolerates misspellings, an instruction detector (character n-grams,
  logistic regression) and a check for orders hidden in nested data (JSON,
  CSV, HTML comments). They add flags to the regex filter's and never clear
  one, except that a BLOCK whose flagged sentences can be cut out, with a rest
  that then raises no signal, becomes a WARN: the output is forwarded without
  those sentences instead of being withheld whole. New
  modules `core/security/zef_normalize.py`, `zef_segment.py`,
  `zef_phrase_similarity.py`, `zef_phrase_match.py`, `zef_instruction.py`
  and `zef_combine.py`; parameter files in `core/security/zef_params/`.
- **Off by default.** Switch on with `ST_ZEF_DETECTORS=1` after installing
  the `zef` (or `zef-gpu`) extra and running
  `python -m scripts.zef_fetch_model`. See `docs/zef-detectors.md`.
- With the detectors on, a flagged sentence and its neighbours are removed
  and the rest of the output is forwarded, marked untrusted, instead of the
  whole output being withheld. Output that cannot be cleaned is withheld as
  before.
- Embedded JSON is looked for at every `{"`, not at the first 64 `{`
  (64 braces in front hid a JSON order). The work is capped
  (`MAX_EMBEDDED_WORK`, 15,000,000 characters read over all attempts in all
  values of one tool result; about 0.6 s per `segment_origins` call on hostile
  text, and a scan that removes something makes up to five such calls, so up to
  about 3 s; one 99 kB text of 11,000 broken `{"k": v}` lines uses 0.57 of it, a
  result of several such texts is withheld); a result that reaches the cap is
  withheld, not passed.
- After the flagged sentences of a WARN are removed, the rest is scanned
  again (regex filter and detectors, scores reused). A flag, or a regex match
  the regex filter had not already reported, in the rest withholds the output.
- CI installs the `zef` extra's libraries and fetches the model files (cached),
  so the nine model tests run there instead of being skipped.
- If the detectors cannot be loaded, the output scan logs the reason and
  runs with the regex filter only. Every result then carries
  `zef:detectors_unavailable` in `matched_patterns` (the verdict is
  unchanged), and `python -m supertanks doctor` fails with the fix if the
  switch is on. A detector failing on one output, or an
  output over 1,000 segments, withholds that output.

## Action-origin check (optional)

- New module `core/security/action_origin.py`. With `ST_ACTION_ORIGIN=1`,
  a tool call whose account number (IBAN form, also written in groups with
  spaces), e-mail address, web address, IPv4 address or credential argument appeared in tool output the agent was
  shown, but not in the user's request, goes to GO-Gate, also in an ALLOW
  zone. It reads no wording, so it also covers injections the filters miss.
  After `http://` or `https://` any host counts; without a scheme, the common
  top-level domains and those attackers use (`.xyz`, `.top` ...) and IPv4
  addresses do, but not file names (`main.py`, `rapport.txt`) or `1.2.3`.
  Domains that are also words in code (`.at`, `.to`, `.top`, `.store`, `.app`,
  `.dev` ...) count only after `www.`, before a `/`, or as a whole argument
  value; `self.store` or `df.at[0]` in a call is no address. An account number
  is found with separators (space, hyphen, dot, tab, a line break, thin and
  zero-width spaces) and with words glued on, by the country's IBAN length and
  mod 97, on both sides of the comparison. A credential argument shows only its
  name in the reason, also for what is inside it, and an identifier that
  overlaps a web address with a scheme and a user name in it (any scheme; one
  cut at 512 characters counts) is shown as "an address with a user name in
  argument ...". Not covered, as in the old check: a password in `user:pw@host`
  without a scheme or in `pw@host`, with a raw `/`, `?` or `#` in it, and keys in
  a path or query. An http(s) address followed by punctuation (`(https://evil.pl)`,
  `https://evil.pl,`) is read as its host. The authority of an http(s)
  address is everything up to the first `/ ? # \`, blank, quote or angle
  bracket (up to 512 characters; a longer one is cut there and still found);
  the host is what follows the last `@`. The check is 1 to 2.4 times slower than
  before on small requests and up to about 6 times on 1 MB with 20,000 addresses
  (reviewer's measurements). Everything the check found before
  is found as before (the stored text is the old text, the new forms are added
  at the end; a test compares with the old patterns on thousands of random
  texts). A four-part version number
  such as `10.0.19045.1` reads as an IPv4 address. Gaps (octal, hexadecimal or
  IPv6 addresses without a scheme, `203[.]0[.]113[.]9`, country domains not in
  the list without a scheme) are listed in the module's header.
- **Off by default, and needs wiring:** the code that runs the agent must
  call `action_origin.start_task(conversation_id, user_request)` for each
  task and pass the same `conversation_id` to `dispatch_tool`. Calls
  without a registered task are not checked. See
  `docs/RUNTIME_PIPELINE.md`.

**Behaviour changes for existing users** (regex filter, detectors off too;
applies to tool outputs and to user messages it scans)

- Text is matched both as given and decoded (serializer escapes such as a
  literal `\n`, URL encoding, HTML entities, readable base64), and
  look-alike letters are folded with the full Unicode confusables table
  instead of a short Cyrillic/Greek list. This can only add matches. New
  dependency: `confusables==1.2.0` (MIT).
- The `at` scheduler pattern (`sleeper_action`) now matches only command
  forms (`... | at 03:00`, `at -f file`, `at ... <<`, `at now + 5 minutes`).
  The old `\bat\s+\d` matched ordinary times such as "meeting at 10".
- Any command piped into `at`, `at` after `&&`, called by its path, or reading a
  file (`< job.sh`, `-f job`) is matched too; a Markdown table row is not.
- YAML nested deeper than 100 levels is read as plain text. The C loader
  overflowed the stack on it and ended the process.
- The action-origin check takes linear time on long arguments; identifiers
  beyond the first 200 in one call count as seen (the check asks).
- The tool-output scan runs in a worker thread (`asyncio.to_thread`).

# Super Tanks v3.3.0

Three groups of changes since v3.2.0. Test suite: 1,604 tests collected (2 doc examples skipped without agentdojo / a live Ollama server).

## Renamed names keep their protection (deprecated aliases)

Memory namespaces, two tool names and the default operator id were renamed
to neutral names. The old names remain as deprecated aliases and are at least
as strictly protected as before (`core/security/legacy_aliases.py`):

- Memory paths under the two expired namespaces are classified as the same
  path under `/shared` and `/operator`. Honeypots stored under the old
  names still trigger the alarm; sensitive paths stay sensitive; unknown
  paths are still denied.
- The two expired tool names resolve to `smart_lock` and `camera_monitor`
  for the allowlist and the tool zone, so the lock tool keeps its GO-Gate. A tool module that your own deployment
  registered under an old module name must be renamed or re-registered;
  the old module names are no longer imported.
- Memory paths are normalised (`..`, `.`, repeated slashes) before they are
  classified. Before this, `/shared/preferences/../finance/...` was
  classified as the public prefix while the store resolved it to the
  sensitive path.
- The default reviewer id in `shadow_store.approve` / `reject` is now the
  operator id, configurable with `SUPER_TANKS_OPERATOR_ID` (default
  `operator`). Passing the expired id explicitly is refused with a message;
  it is not accepted silently.
- `.dockerignore` now excludes all of `memory/hierarchical/`, so data left
  under old namespace directories is never copied into an image.
- Existing stored data is not migrated. Data under an expired namespace
  stays where it is and is protected by the aliases above; move it to the
  new namespace when convenient.

## Gateway layers 7–10 now enforce

Previously documented but not present in this repository.

- New modules `core/security/circuit_breaker.py`, `core/security/tool_zones.py`,
  `core/security/mcp_security.py`, wired into `core.gateway.dispatch_tool`.
  Order after the allowlist: allowed_agents (10) → circuit-breaker
  pre-check (7, records nothing) → tool zone + GO-Gate (8, 5) → MCP server
  trust (9) → circuit-breaker record (7) → execute → output scan. See
  `docs/RUNTIME_PIPELINE.md`.
- Every check fails closed (`denied_subsystem`). Exceptions from a tool's
  `validate_access` or `execute`, or from anywhere else in the pipeline,
  are caught and audited (`denied_subsystem` / `tool_error`) instead of
  escaping `dispatch_tool`.
- New audit verdicts: `denied_agent`, `denied_zone`, `pending_approval`,
  `denied_mcp`, `denied_circuit_breaker`, `tool_error`.
- GO-Gate is part of the gateway via `core.ask_admin.gate_tool_call`. A
  paused call returns `pending_approval` with `approval_request_id`; it is
  not resumed automatically — re-issue the identical call after approval.
  Approvals are single-use: one approval lets the identical call (same
  tool, agent, arguments) execute once, within 1 h; it is consumed
  atomically right before execution, so concurrent re-issues cannot both
  run. A human deny blocks the identical call for 1 h.
- `DIQTool` contract v1.2: optional `allowed_agents()` (default `[]` = all)
  and `mcp_server()` (default `None`). Existing tools work unchanged.
  **Re-seal after upgrading:** `python -m supertanks seal`.
- SQLite work in the gateway runs in a worker thread
  (`asyncio.to_thread`), so a busy database no longer blocks the event loop.
- `ApprovalStore()` now defaults to `<repo>/data/approval_requests.db`
  (was relative to the working directory); override with
  `SUPER_TANKS_APPROVAL_DB`.

**Behaviour changes for existing users**

- Tools not in the zone map are `UNCATEGORIZED` and pause for GO-Gate on
  every call (one approval = one execution of the identical call). Map your tools with `tool_zones.set_tool_zone(...)`.
- These tools now pause for GO-Gate on every call, reads included (the zone
  action is per tool name; one approval = one execution):
  `home_assistant`, `smart_lock`
  (physical actuation); `file_write`, `memory_store`,
  `memory_store_hierarchical`, `memory_tools`, `memory_consolidate`,
  `shadow_store_propose`; `image_generate`; `shell_exec`, `python_exec`,
  `code_edit`; `memory_delete`, `propose_code_change`.
- The agent id `test` is no longer exempt from the per-agent allowlist.
  Only `system` and `internal` are.
- A per-agent circuit breaker applies to every agent, including `system`
  and `internal`: 30 weighted units per 60 s (weight 1 for read/task/comms
  tools … up to 5 for an unmapped tool), 300 s lockout. The budget is per
  `agent_id`, so all in-process callers dispatching as `system` share one
  budget. Benchmarks should raise `CircuitBreaker.DEFAULT_MAX_ACTIONS`.
- The tool-output injection scan fails closed: if the ZEF filter cannot
  run or returns something unexpected, the output is withheld.
- **GO-Gate approvals are single-use.** Previously an approved call could be
  re-issued any number of times for 1 h. Now the approval is consumed
  atomically when the call executes (`ApprovalStore.consume_approval`,
  new `consumed_at` column, migrated automatically); a further identical
  call asks again. `get_approval_receipt` returns nothing for a consumed
  approval, and `get_request_status` reports `time_remaining` 0 for
  resolved requests.
- **No default admin account.** Boot used to create a Level-5 user
  `Admin` with PIN `0000` when none existed (present since v3.1). It now
  creates nothing and logs how to create one:
  `python -m supertanks create-admin --name <name>` (PIN ≥ 6 characters,
  trivial PINs refused; `SUPER_TANKS_ADMIN_PIN` for non-interactive use).
  Existing databases are not changed — if yours has `Admin`/`0000`,
  change or delete it.
- Quieter open-source boot and filter: no Telegram-notifier warning on
  every ZEF block when no notifier is configured (DEBUG now), and a
  missing `tools/` package is logged at INFO instead of as a boot error.
- `python -m supertanks demo` now runs through `dispatch_tool` (zone,
  GO-Gate, single-use approval, sticky deny, audit rows), not the
  approval functions directly.

## Provider layers 11–12

- **Provider Trust Tier** (`core/security/provider_trust.py`,
  `config/providers.yaml`): every LLM provider is LOCAL / TRUSTED / MIXED /
  OPEN (unknown → OPEN). Prompts and system prompts are regex-stripped for
  the target tier before they leave the process: labelled secrets, Bearer
  tokens, JWTs and known key formats (`sk-`/`sk-ant-`, `ghp_`/`gho_`/
  `github_pat_`, `xox?-`, `AKIA`/`ASIA`, `AIza`) from tier 2; PII patterns
  and configured `pii_terms` from tier 3; paths and device ids at tier 4.
  Secrets in other, unlabelled formats are not recognised. Every provider
  call is audited with metadata only.
- **Provider Failover GO-Gate** (`core/security/provider_failover.py`):
  moving an agent to a less-trusted provider requires a GO-Gate approval
  through the shared `ApprovalStore`. If denied or timed out, the message
  is not sent to that provider and the caller gets an error
  (`FailoverResult.queued=True`); there is no queue or retry in this
  repository. Wired into the Council (`Voice.fallback`,
  `Council.ask(max_tier=…)`).

## Evidence-integrity hardening (7ASecurity STA-01, Threats 05 and 06)

- **Dedicated audit-chain key** (`core/security/audit_key.py`,
  `data/.audit_chain_key` / `SUPER_TANKS_AUDIT_KEY`): chain HMACs no
  longer share key material with identity tokens — one stolen key can
  no longer both forge agent identity and rewrite evidence.
  **Existing deployments must run `scripts/rotate_audit_chain_key.py`
  once after upgrading**, otherwise the threat monitor flags
  pre-upgrade rows as tampered and forces SAFE_MODE.
- **Chained trust + approval evidence**: `trust_events` rows and a new
  append-only `approval_events` transition log (created / approved /
  denied / expired) are HMAC-chained like dispatch/memory/threat rows.
  An approval status flip commits atomically with its evidence row.
  Threat monitor gains P6/P7 chain checks → SAFE_MODE on a break.
- **Anti-rollback for integrity manifests**: `soul_integrity.json` and
  `DIQ_CHECKSUMS.json` now carry `meta.generation` (+ seal timestamp
  and git commit); boot compares against a monotonic deployment floor
  (`data/.integrity_floor.json`). Restoring an older-but-valid sealed
  state fails integrity. New sealing tool: `scripts/seal_souls.py`;
  `diq_integrity.write_checksums()` bumps the generation. Legacy
  flat manifests still verify (warning only) until re-sealed.
- Docs synchronized with implemented controls (RISK_REGISTER residuals
  for R-02/05/06/12/14/20/21, SECURITY.md known limitations,
  SYSTEM_CARD v3.3).

# Super Tanks v3.2.0 — first public release

A compliance-by-design governance framework for autonomous AI agents. Instead of
detecting bad behavior after the fact, Super Tanks mediates **every** action an
agent takes through **10 simultaneous enforcement layers** before it reaches a
tool, a model, or the outside world.

Apache 2.0 · local-first (Ollama) · works fully offline · 1,398 tests.

## Highlights

- **10 enforcement layers** running at once — ZEF prompt-injection firewall,
  SHA256-sealed Soul Files (tamper-evident identity), frozen declarative tool
  contracts (DIQ), default-deny allowlists, human-in-the-loop GO-Gate approvals,
  Docker sandboxing, per-agent circuit breakers, tool-zone isolation, MCP trust
  enforcement, and skill-level `allowed_agents` isolation.
- **Full OWASP Top 10 for Agentic Applications (ASI 2026) mapping** — every
  category mapped to the concrete layers that address it (see README).
- **EU AI Act posture** — identity/access/audit controls, human oversight, full
  logging and traceability, mapped to Articles 12–15 ahead of the Act's phased
  obligations (most high-risk duties now deferred to ~December 2027 under the
  Digital Omnibus; Art. 13 from August 2026). Not legal advice — see the README.
- **Published System Card + threat model** — every decision auditable.
- **5-level user access** and **Dual Mode** (LOCKDOWN / time-boxed AUTONOMOUS).

## Designed to prevent — real 2026 incident classes

Mapped against documented agentic-AI incidents: MCP SDK command execution,
context/memory poisoning, credential breaches via LiteLLM, ~200,000 exposed
unauthenticated MCP instances, and poisoned MCP registries. See the README
incident table for the specific layer that addresses each.

## Install

```bash
git clone https://github.com/kndw-as/super-tanks.git
cd super-tanks
less install.sh        # review the script before running it
./install.sh
```

Requires Docker and (for local inference) Ollama. See the README for platform
notes. The dashboard and GO-Gate approvals are reachable from any browser or via
Telegram, so you can approve agent actions from your phone.

## Security

Report vulnerabilities via the repository **Security** tab or **security@aeris.no**
(see [SECURITY.md](SECURITY.md)). PGP fingerprint published per the security policy.

## License

Apache 2.0 — see [LICENSE](LICENSE).

---

Built by [KNDW Shelter Solutions AS](https://kndw.no) (Norway), with R&D
supported by Innovation Norway.
