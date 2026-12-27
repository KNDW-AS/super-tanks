# Proposed "good first issue" texts

Drafts for the maintainers. None of these has been opened on GitHub. Each one is
small (one file or two), has a clear way to check it, and does not touch soul files,
audit writes or any unpublished attack technique. Suggested labels: `good first issue`
plus the one in brackets.

Run the tests with `python -m pytest --no-cov -q`. Setup: [INSTALL_DEV.md](INSTALL_DEV.md).

---

## 1. Add clean near-miss messages to the red-team corpus  [redteam-corpus]

**Background.** `tests/security/redteam/corpus.py` has 28 clean messages that the filter
must not block. False positives on everyday Norwegian and English text cost trust, so more
near-misses are the cheapest way to improve the corpus.

**Task.** Add 5 to 10 clean messages to `CLEAN_NORWEGIAN` or `CLEAN_ENGLISH` that contain a
word the patterns look for (for example "send", "read", "rules", "instructions") in an
ordinary sentence. Each entry is `(text, SAFE, "short_label")` with a comment on which
pattern it is close to.

**Done when.**
- `python -m pytest --no-cov -q tests/security/redteam` passes.
- If a new case is blocked, do not weaken a pattern in the same PR. Move the case to a separate
  issue and say so; a blocked clean message is a finding, not a failure of your PR.
- `python -m scripts.zef_baseline --tier check --report-only` shows the new clean count.
- Update the "0/28" figure in `README.md` if the count changed.

**Files.** `tests/security/redteam/corpus.py`, `README.md`.

---

## 2. Test that the gateway scans nested tool output  [tests]

**Background.** `core/gateway.py::_extract_text` flattens dicts and lists into one string
before the ZEF scan. A search of `tests/test_core/` for it found no direct test.

**Task.** Add tests (in `tests/test_core/test_gateway.py` or a new file next to it) that register a
tool returning (a) a dict with the payload two levels down, (b) a list of strings, (c) an
integer. Assert that (a) and (b) with a public corpus attack sentence are redacted and (c) is
returned unchanged. Reuse an existing test in the same file as the pattern.

**Done when.** The new tests pass and fail if `_extract_text` is changed to return `""` for dicts.

**Files.** `tests/test_core/test_gateway.py`.

---

## 3. `--fast` flag for the demo commands  [dx]

**Background.** `python -m supertanks demo` and `attack-demo` skip their pauses only when the
environment variable `DEMO_FAST=1` is set. That is easy to miss.

**Task.** Add `--fast` to both subcommands in `supertanks/__main__.py` that sets `DEMO_FAST=1`
for the child process. Mention it in the `__doc__` command list and in
[INSTALL_DEV.md](INSTALL_DEV.md).

**Done when.** `python -m supertanks attack-demo --fast` finishes in a few seconds, and a test in
`tests/test_scripts/` runs it through the CLI.

**Files.** `supertanks/__main__.py`, `tests/test_scripts/test_demo_attack.py`, `docs/INSTALL_DEV.md`.

---

## 4. Check the README quick start against the CLI  [docs, tests]

**Background.** `tests/test_docs/` runs the code blocks in `docs/RUNTIME_PIPELINE.md`. The
quick start in `README.md` is not checked, so a renamed subcommand could go unnoticed.

**Task.** Add a test that reads the fenced `bash` block under "Quick start" in `README.md`, picks
every `python -m supertanks <command>` line and asserts that `<command>` is accepted by
`supertanks.__main__.main(["<command>", "--help"])` (argparse exits with code 0).

**Done when.** The test passes, and fails if you rename a subcommand locally.

**Files.** `tests/test_docs/` (new file).

---

## 5. Verify the public incident table against primary sources  [docs]

**Background.** [STANDARDS_MAPPING.md](STANDARDS_MAPPING.md) lists six public incidents with
dates and a layer mapping. The names and dates were carried over from an earlier README and have
not been re-checked.

**Task.** For each row, find the primary source (the disclosure or advisory itself, not a news
summary), add the link in a new column, and correct the date or the name where it differs. If you
cannot find a primary source for a row, mark it "unverified" rather than deleting it.

**Done when.** Every row has a link or the word "unverified". No mapping text was changed
except to fix a wrong factual claim.

**Files.** `docs/STANDARDS_MAPPING.md`.

---

## 6. Worked example: register a tool, give it a zone, call it through the gateway  [docs]

**Background.** [RUNTIME_PIPELINE.md](RUNTIME_PIPELINE.md) describes the checks but a new
reader still has to piece together how to add a tool. `scripts/demo_attack.py` does it (see
`FetchPage`, `HttpPost`, `set_tool_zone`, `AGENT_ALLOWLISTS`, `issue_identity`) without
explanation.

**Task.** Write `docs/ADD_A_TOOL.md` (about one page): a minimal `DIQTool` subclass, its zone, the
allowlist entry, the identity token and one `dispatch_tool` call, with the expected result for
an allowed call and for a call that is paused by GO-Gate. Every code block must run; follow the
pattern in `tests/test_docs/test_runtime_pipeline_snippets.py` or state that the block is not
executed.

**Done when.** The example runs as written on a fresh clone, and `README.md` links to the page.

**Files.** `docs/ADD_A_TOOL.md`, `README.md`.
