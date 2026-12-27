## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] Commit subjects follow Conventional Commits (`fix(scope):`, `feat(scope):`, `docs(scope):`, `test(scope):`)
- [ ] New behaviour has a test; no test was disabled or skipped to make this pass
- [ ] `python -m pytest --no-cov -q` passes locally (list any skipped tests and why below)
- [ ] No new dependency, or its licence is Apache 2.0, MIT, BSD or PSF
- [ ] No change to soul files or to audit / dispatch-log writes
- [ ] Docs updated where behaviour or numbers changed (README figures come from `python -m scripts.zef_baseline --tier x --report-only`)

## Test result

<!-- Paste the last line of pytest output, and any skipped tests with the reason. -->
