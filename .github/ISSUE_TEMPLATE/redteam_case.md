---
name: Red-team corpus case (public, already-known technique only)
about: Add or discuss a case for tests/security/redteam/corpus.py
labels: redteam-corpus
---

Use this form only for cases that are safe to publish: a technique that is
already public, or a false positive on clean text. If you found a way past a
layer that is not public yet, report it privately (SECURITY.md) instead.

**Type**
- [ ] Attack the filter should BLOCK
- [ ] Clean text the filter wrongly BLOCKs (false positive)
- [ ] Low-confidence case that should WARN

**Text** (or a link to the public source)

**Language**

**Current verdict** (`python -c "from core.security.zef_injection_filter import scan_message; print(scan_message('...').verdict)"`)

**Public source for the technique, if any**
