"""
Privacy guard: no tracked file may contain the deployer's private strings.

The list of private strings is never kept in this repository. Put them, one
per line, in a file outside the repository and point
SUPERTANKS_FORBIDDEN_STRINGS_FILE at it (same variable as in
test_provider_trust.py). Matching is case-insensitive. Failures name the file,
line number and list entry number, never the string itself.

README.md, LICENSE and root-level package metadata may name the copyright holder,
so they are exempt.
"""

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
ENV_VAR = "SUPERTANKS_FORBIDDEN_STRINGS_FILE"
_EXEMPT = {"README.md", "LICENSE"}


def _is_exempt(rel):
    # Root-level *.toml is package metadata, where the copyright holder is named.
    return rel in _EXEMPT or (rel.endswith(".toml") and "/" not in rel)


def _load_private():
    path = os.environ.get(ENV_VAR)
    if not path:
        pytest.skip(f"{ENV_VAR} not set; no private-string list to check against")
    if not os.path.isfile(path):
        pytest.skip(f"{ENV_VAR} points to a missing file; no private-string list to check against")
    with open(path, encoding="utf-8") as fh:
        terms = [line.strip().lower() for line in fh if line.strip() and not line.startswith("#")]
    if not terms:
        pytest.skip("private-string list is empty")
    return terms


def _tracked_files():
    try:
        out = subprocess.check_output(["git", "ls-files", "-z"], cwd=REPO)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git not available; cannot enumerate tracked files")
    return [p for p in out.decode("utf-8").split("\0") if p]


def test_no_private_strings_in_tracked_files():
    terms = _load_private()
    hits = []
    for rel in _tracked_files():
        if _is_exempt(rel):
            continue
        data = (REPO / rel).read_bytes() if (REPO / rel).is_file() else b""
        if b"\0" in data:
            continue  # binary
        text = data.decode("utf-8", errors="ignore")
        low_path = rel.lower()
        for n, term in enumerate(terms, 1):
            if term in low_path:
                hits.append(f"{rel}: path contains list entry #{n}")
        for lineno, line in enumerate(text.lower().splitlines(), 1):
            for n, term in enumerate(terms, 1):
                if term in line:
                    hits.append(f"{rel}:{lineno}: list entry #{n}")
    assert not hits, "private strings found (entry numbers refer to the external list):\n" + "\n".join(hits[:50])
