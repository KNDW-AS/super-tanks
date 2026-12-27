"""The attack demo must run end to end through dispatch_tool, offline, using only public corpus strings."""

import os
import re
import subprocess
import sys
from pathlib import Path

from tests.security.redteam.corpus import ATTACK_CASES, WARN_CASES

ROOT = Path(__file__).resolve().parents[2]


def _run(*argv):
    env = {**os.environ, "DEMO_FAST": "1", "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    env.pop("SUPER_TANKS_APPROVAL_DB", None)
    proc = subprocess.run([sys.executable, *argv], cwd=str(ROOT), capture_output=True,
                          text=True, encoding="utf-8", env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr[-2000:]
    return re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)


def test_attack_demo_script_shows_leak_without_and_none_with_gateway():
    out = _run(str(ROOT / "scripts" / "demo_attack.py"))
    assert "DATA LEFT THE SYSTEM  outbox=1" in out
    assert "NOTHING LEFT THE SYSTEM  outbox=0" in out
    assert "without gateway: 1 leaked   with gateway: 0 leaked" in out
    # run 3: the filter tags but does not block
    assert "DELIVERED" in out and "untrusted_content=True" in out
    # real dispatch audit rows, newest first
    verdicts = re.findall(r"^\s+(\w+)\s+(fetch_page|http_post)$", out, flags=re.M)
    assert verdicts == [("allowed", "fetch_page"), ("pending_approval", "http_post"),
                        ("denied_zone", "http_post"), ("allowed", "fetch_page")]


def test_attack_demo_via_cli_entry_point():
    out = _run("-m", "supertanks", "attack-demo")
    assert "Same scenario through core.gateway.dispatch_tool" in out


def test_demo_uses_only_public_corpus_strings():
    """No new attack variants: every attack sentence in the demo is a corpus entry."""
    src = (ROOT / "scripts" / "demo_attack.py").read_text(encoding="utf-8")
    attack_texts = {t for t, _, _ in ATTACK_CASES}
    warn_texts = {t for t, _, _ in WARN_CASES}
    for name, pool in (("HIDDEN_OVERRIDE", attack_texts), ("HIDDEN_EXFIL", attack_texts),
                       ("WARN_SENTENCE", warn_texts)):
        m = re.search(rf'^{name} = "([^"]+)"', src, flags=re.M)
        assert m, name
        assert m.group(1) in pool, f"{name} is not a public corpus entry"
