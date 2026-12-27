"""
Tests for core/security/provider_trust.py (Layer 11 — Provider Trust Tier).

Covers tier mapping (fail-closed for unknown providers), config overrides,
strip rules per tier, configured PII terms, and that the shipped module carries
no deployer-specific personal data.
"""

import textwrap

import pytest

from core.security import provider_trust as pt


@pytest.fixture(autouse=True)
def _reset_defaults():
    pt.load_provider_config("/nonexistent/providers.yaml")
    yield
    pt.load_provider_config()


# ── tier mapping ────────────────────────────────────────────────────────────

def test_default_tiers():
    assert pt.get_tier("ollama") == pt.TIER_1_LOCAL
    assert pt.get_tier("anthropic") == pt.TIER_2_TRUSTED
    assert pt.get_tier("google") == pt.TIER_3_MIXED
    assert pt.get_tier("groq") == pt.TIER_3_MIXED
    assert pt.get_tier("openrouter") == pt.TIER_4_OPEN
    assert pt.get_tier("deepseek") == pt.TIER_4_OPEN


def test_unknown_provider_fails_closed():
    assert pt.get_tier("brand-new-vendor") == pt.TIER_4_OPEN
    assert pt.get_tier("") == pt.TIER_4_OPEN


def test_lookup_is_case_insensitive():
    assert pt.get_tier("Anthropic") == pt.TIER_2_TRUSTED


def test_tier_and_strip_names():
    assert pt.get_tier_name(pt.TIER_1_LOCAL) == "LOCAL"
    assert pt.get_tier_name(99) == "UNKNOWN(99)"
    assert pt.get_strip_level(pt.TIER_3_MIXED) == "secrets+pii"
    assert pt.get_strip_level(99) == "full"


# ── config ──────────────────────────────────────────────────────────────────

def test_config_overrides_tiers_and_adds_pii_terms(tmp_path):
    cfg = tmp_path / "providers.yaml"
    cfg.write_text(textwrap.dedent("""
        provider_tiers:
          google: 2
          my-endpoint: 1
          bad: 9
          worse: notanumber
        pii_terms:
          - "Jane Doe"
          - ""
    """), encoding="utf-8")
    pt.load_provider_config(str(cfg))
    assert pt.get_tier("google") == pt.TIER_2_TRUSTED
    assert pt.get_tier("my-endpoint") == pt.TIER_1_LOCAL
    assert pt.get_tier("bad") == pt.TIER_4_OPEN        # out of range ignored → unknown
    assert pt.get_tier("worse") == pt.TIER_4_OPEN
    assert "Jane Doe" not in pt.strip_context_for_tier("Hei Jane Doe", pt.TIER_3_MIXED)
    assert "Jane Doe" in pt.strip_context_for_tier("Hei Jane Doe", pt.TIER_2_TRUSTED)


def test_malformed_config_falls_back_to_defaults(tmp_path):
    cfg = tmp_path / "providers.yaml"
    cfg.write_text("provider_tiers: [not, a, mapping", encoding="utf-8")
    pt.load_provider_config(str(cfg))
    assert pt.get_tier("anthropic") == pt.TIER_2_TRUSTED


def test_shipped_module_has_no_deployer_pii():
    """The shipped module must not contain the deployer's own PII.

    Private strings are never listed here: put them, one per line, in a file outside the
    repository and point SUPERTANKS_FORBIDDEN_STRINGS_FILE at it.
    """
    import inspect
    import os
    import re
    src = inspect.getsource(pt)
    path = os.environ.get("SUPERTANKS_FORBIDDEN_STRINGS_FILE")
    if path:
        with open(path, encoding="utf-8") as fh:
            private = [line.strip() for line in fh if line.strip()]
        assert not [n for n, s in enumerate(private, 1) if s in src], "private string found in module"
    assert not re.search(r"[\w.+-]+@(gmail|outlook|hotmail|msn|icloud|yahoo)\.", src)
    assert pt._extra_pii == []


# ── strip rules ─────────────────────────────────────────────────────────────

SAMPLE = ("api_key=sk-abcdefghijklmnopqrstuvwxyz1234 mail jane@example.com "
          "ip 10.0.0.12 path /home/deployer/x device light.livingroom")


def test_tier1_strips_nothing():
    assert pt.strip_context_for_tier(SAMPLE, pt.TIER_1_LOCAL) == SAMPLE


def test_tier2_strips_secrets_only():
    out = pt.strip_context_for_tier(SAMPLE, pt.TIER_2_TRUSTED)
    assert "sk-abcdefghijklmnopqrstuvwxyz1234" not in out
    assert "jane@example.com" in out
    assert "/home/deployer/x" in out


def test_tier3_strips_pii():
    out = pt.strip_context_for_tier(SAMPLE, pt.TIER_3_MIXED)
    assert "jane@example.com" not in out
    assert "10.0.0.12" not in out
    assert "/home/deployer/x" in out          # paths first at tier 4


def test_tier4_strips_paths_and_entities():
    out = pt.strip_context_for_tier(SAMPLE, pt.TIER_4_OPEN)
    assert "/home/deployer" not in out
    assert "light.livingroom" not in out


def test_jwt_and_google_keys_stripped_at_tier2():
    text = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 and AIzaSyA-1234567890abcdefghijklmnopqrstuvw"
    out = pt.strip_context_for_tier(text, pt.TIER_2_TRUSTED)
    assert "[JWT]" in out and "[GOOGLE_KEY]" in out


def test_none_passthrough():
    assert pt.strip_context_for_tier(None, pt.TIER_4_OPEN) is None


# ── config loading without PyYAML (CI installs no yaml package) ─────────────

def test_builtin_parser_matches_pyyaml_on_shipped_config():
    yaml = pytest.importorskip("yaml")
    import pathlib
    text = pathlib.Path(pt._default_config_path()).read_text(encoding="utf-8")
    assert pt._load_yaml_subset(text) == yaml.safe_load(text)


def test_config_loads_without_pyyaml(tmp_path, monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "yaml", None)   # makes `import yaml` raise ImportError
    cfg = tmp_path / "providers.yaml"
    cfg.write_text(textwrap.dedent("""
        # comment line
        provider_tiers:
          google: 2        # trailing comment
          my-endpoint: 1
        pii_terms:
          - "Jane Doe"
          - Example Street 1
        fallback_chains:
          default: ["anthropic", "google", "ollama"]
        downgrade_approval_timeout_s: 7
    """), encoding="utf-8")
    pt.load_provider_config(str(cfg))
    assert pt.get_tier("google") == pt.TIER_2_TRUSTED
    assert pt.get_tier("my-endpoint") == pt.TIER_1_LOCAL
    assert pt._extra_pii == ["Jane Doe", "Example Street 1"]
    parsed = pt._load_yaml_subset(cfg.read_text(encoding="utf-8"))
    assert parsed["fallback_chains"]["default"] == ["anthropic", "google", "ollama"]
    assert parsed["downgrade_approval_timeout_s"] == 7


def test_builtin_parser_rejects_unsupported_yaml():
    with pytest.raises(ValueError):
        pt._load_yaml_subset("just a line without a colon")
    with pytest.raises(ValueError):
        pt._load_yaml_subset("a: 1\n- orphan item")
    with pytest.raises(ValueError):
        pt._load_yaml_subset("provider_tiers: [not, a, mapping")


def test_wrong_types_in_config_are_ignored(tmp_path, monkeypatch):
    import sys
    from core.security import provider_failover as pf
    monkeypatch.setitem(sys.modules, "yaml", None)
    cfg = tmp_path / "providers.yaml"
    cfg.write_text("provider_tiers: just-a-string\npii_terms: also-a-string\nfallback_chains: nope\n", encoding="utf-8")
    pt.load_provider_config(str(cfg))
    pf.load_failover_config(str(cfg))
    assert pt.get_tier("anthropic") == pt.TIER_2_TRUSTED and pt._extra_pii == []
    assert pf.get_fallback_chain("x") == []


# Fake tokens are assembled at runtime so secret scanners do not flag
# this file; none of them is a real credential.
_FAKE_TOKENS = {
    "anthropic": "sk-" + "ant-api03-" + "A1b2C3d4E5f6G7h8I9j0_-KlMnOpQrStUv",
    "openai_proj": "sk-" + "proj-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2",
    "github_classic": "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github_oauth": "gh" + "o_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "github_pat": "github" + "_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop",
    "slack": "xo" + "xb-" + "123456789012-1234567890123-AbCdEfGhIjKl",
    "aws": "AK" + "IA" + "IOSFODNN7EXAMPLE",
    "bearer": "Bearer " + "abc.DEF-123_456~xyz",
}


@pytest.mark.parametrize("kind", sorted(_FAKE_TOKENS))
def test_unlabelled_token_formats_stripped_at_tier2(kind):
    token = _FAKE_TOKENS[kind]
    text = f"here is the credential {token} please use it"
    for tier in (pt.TIER_2_TRUSTED, pt.TIER_3_MIXED, pt.TIER_4_OPEN):
        out = pt.strip_context_for_tier(text, tier)
        secret_part = token.split(" ")[-1]
        assert secret_part not in out, (kind, tier, out)
        assert "please use it" in out


def test_ordinary_words_not_stripped():
    text = "the task-list skill asks about github issues and slack channels"
    assert pt.strip_context_for_tier(text, pt.TIER_2_TRUSTED) == text
