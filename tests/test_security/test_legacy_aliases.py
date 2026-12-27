"""
Deprecated aliases for renamed memory namespaces, tool names and the
operator id (core/security/legacy_aliases.py).

The expired names are read from the module's own tables, so this file
carries no deployer-specific names. The rule under test: an old name is
never LESS protected than before the rename, and unknown names stay
denied.
"""

import sys
import types

import pytest

from core.memory import access_control as ac
from core.memory import tripwires
from core.security import legacy_aliases as la
from core.security import tool_allowlists as tal
from core.security import tool_zones as tz
from core.security.tool_zones import Zone, ZoneAction

LEGACY_NS = sorted(la.LEGACY_MEMORY_NAMESPACES.items())          # [(old, new), ...]
LEGACY_TOOLS = sorted(la.LEGACY_TOOL_NAMES.items())               # [(old, new), ...]


def _legacy_twin(path):
    """The same path under the expired namespace, or None."""
    for old, new in LEGACY_NS:
        if path == new or path.startswith(new + "/"):
            return old + path[len(new):]
    return None


@pytest.fixture
def quiet_alarm(monkeypatch):
    """Record tripwire alarms instead of sending anything."""
    alarms = []
    monkeypatch.setattr(ac, "trigger_tripwire_alarm", lambda p, a: alarms.append((p, a)))
    fake = types.ModuleType("core.security.trust_score")

    class _Auth:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    fake.record_event = lambda *a, **kw: None
    fake._TrustAuthority = _Auth
    monkeypatch.setitem(sys.modules, "core.security.trust_score", fake)
    return alarms


# -- memory paths -----------------------------------------------------------

def test_tables_are_non_empty():
    assert LEGACY_NS and LEGACY_TOOLS and la.LEGACY_OPERATOR_IDS


def test_every_current_classification_applies_to_its_expired_twin():
    checked = 0
    for prefix, classification in ac._PATH_CLASSIFICATIONS:
        twin = _legacy_twin(prefix)
        if twin is None:
            continue
        checked += 1
        assert ac.get_path_classification(twin) == classification
        assert ac.get_path_classification(twin + "/child") == classification
    assert checked >= 8


def test_expired_honeypots_are_still_honeypots(quiet_alarm):
    for new_path in tripwires.get_tripwire_paths():
        twin = _legacy_twin(new_path)
        if twin is None:
            continue
        assert tripwires.is_tripwire(twin) is True
        assert ac.get_path_classification(twin) == "tripwire"
        for mode in ("lockdown", "autonomous"):
            assert ac.is_path_accessible(twin, "aeris", mode=mode) is False
    assert len(quiet_alarm) == 4  # two honeypots x two modes


def test_expired_sensitive_paths_need_lockdown(quiet_alarm):
    for prefix, classification in ac._PATH_CLASSIFICATIONS:
        twin = _legacy_twin(prefix)
        if twin is None or classification != "sensitive":
            continue
        assert ac.is_path_accessible(twin, "aeris", mode="autonomous") is False
        assert ac.is_path_accessible(twin, "aeris", mode="lockdown") is True


def test_expired_public_paths_are_no_stricter_and_no_looser(quiet_alarm):
    for prefix, classification in ac._PATH_CLASSIFICATIONS:
        twin = _legacy_twin(prefix)
        if twin is None or classification != "public":
            continue
        assert ac.is_path_accessible(twin, "aeris", mode="autonomous") is True


def test_unknown_paths_under_expired_namespaces_stay_denied(quiet_alarm):
    for old, _new in LEGACY_NS:
        for tail in ("/nothing_registered", "/finance_other", ""):
            path = old + tail
            assert ac.get_path_classification(path) == "unknown"
            for mode in ("lockdown", "autonomous"):
                assert ac.is_path_accessible(path, "aeris", mode=mode) is False


def test_boundary_rule_holds_for_expired_names():
    old, new = LEGACY_NS[0]
    # a longer sibling name must not inherit the protection or the access
    assert ac.get_path_classification(old + "x/finance") == "unknown"
    assert ac.get_path_classification(old + "_/finance") == "unknown"


def test_unrelated_unknown_paths_still_denied(quiet_alarm):
    for path in ("/random/path", "/totally/made/up", "/", "", "/system"):
        for mode in ("lockdown", "autonomous"):
            assert ac.is_path_accessible(path, "zeph", mode=mode) is False


def test_expired_names_are_case_sensitive_like_current_names():
    old, _ = LEGACY_NS[0]
    assert ac.get_path_classification(old.upper() + "/finance") == "unknown"


@pytest.mark.parametrize("path,expected", [
    ("/shared/preferences/../finance", "sensitive"),
    ("/shared/preferences/../finance/bank_login", "tripwire"),
    ("/shared/finance//bank_login", "tripwire"),
    ("/shared/./finance/x", "sensitive"),
    ("/shared/preferences/../../system/admin_keys", "tripwire"),
    ("/shared/preferences/../../..", "unknown"),
    ("/aeris/learned/../../zeph/learned", "agent_private:zeph"),
])
def test_dot_segments_cannot_dodge_a_prefix(path, expected):
    assert ac.get_path_classification(path) == expected


def test_dot_segments_and_expired_namespace_combined():
    old, _ = LEGACY_NS[0]
    assert ac.get_path_classification(old + "/preferences/../finance") == "sensitive"
    assert tripwires.is_tripwire(old + "/preferences/../finance/bank_login") is True


def test_canonical_memory_path_leaves_current_paths_alone():
    assert la.canonical_memory_path("shared/finance/") == "/shared/finance"
    assert la.canonical_memory_path("/system/logs") == "/system/logs"


# -- tool names -------------------------------------------------------------

def test_expired_tool_names_keep_the_zone_of_their_replacement():
    for old, new in LEGACY_TOOLS:
        assert tz.get_zone(old, warn=False) is tz.get_zone(new, warn=False)
        assert tz.zone_action(old) is tz.zone_action(new)
        assert tz.risk_weight(old) == tz.risk_weight(new)
        assert tz.get_zone(old, warn=False) is not Zone.UNCATEGORIZED


def test_expired_lock_tool_is_still_gated():
    gated = [old for old, new in LEGACY_TOOLS if tz.zone_action(new) is ZoneAction.GO_GATE]
    assert gated, "the lock tool must stay behind GO-Gate"
    for old in gated:
        assert tz.requires_go_gate(old) is True


def test_expired_tool_names_follow_the_allowlist_of_their_replacement():
    for agent, allowed in tal.AGENT_ALLOWLISTS.items():
        for old, new in LEGACY_TOOLS:
            assert tal.is_tool_allowed(agent, old) is (new in allowed)


def test_expired_tool_name_is_denied_for_agents_without_the_replacement():
    old, new = LEGACY_TOOLS[0]
    outsiders = [a for a, allowed in tal.AGENT_ALLOWLISTS.items() if new not in allowed]
    assert outsiders, "test needs an agent whose allowlist lacks the tool"
    for agent in outsiders:
        assert tal.is_tool_allowed(agent, old) is False


def test_unknown_agent_and_unknown_tool_stay_denied():
    old, _ = LEGACY_TOOLS[0]
    assert tal.is_tool_allowed("intruder", old) is False
    assert tal.is_tool_allowed("intruder", "never_heard_of_it") is False
    for agent in tal.AGENT_ALLOWLISTS:
        assert tal.is_tool_allowed(agent, "never_heard_of_it") is False


def test_unknown_tool_is_still_uncategorized_and_gated():
    assert tz.get_zone("never_heard_of_it", warn=False) is Zone.UNCATEGORIZED
    assert tz.requires_go_gate("never_heard_of_it") is True
    assert tz.risk_weight("never_heard_of_it") == max(tz.ZONE_RISK_WEIGHT.values())


def test_remapping_an_expired_name_remaps_the_replacement(monkeypatch):
    monkeypatch.setattr(tz, "TOOL_ZONES", dict(tz.TOOL_ZONES))
    old, new = LEGACY_TOOLS[0]
    tz.set_tool_zone(old, Zone.NETWORK_READ)
    assert tz.get_zone(new, warn=False) is Zone.NETWORK_READ
    assert old not in tz.TOOL_ZONES


def test_deprecated_tool_name_is_logged(caplog):
    old, new = LEGACY_TOOLS[0]
    with caplog.at_level("WARNING"):
        tz.get_zone(old)
    assert any("deprecated alias" in r.message for r in caplog.records)


# -- operator id ------------------------------------------------------------

@pytest.fixture
def shadow(tmp_path, monkeypatch):
    from core.memory import shadow_store, hierarchical_store

    monkeypatch.setattr(shadow_store, "SHADOW_DB", tmp_path / "shadow.db")
    monkeypatch.setattr(hierarchical_store, "STORE_ROOT", tmp_path / "hm")
    monkeypatch.setattr(shadow_store, "_initialised", False)
    shadow_store._init_db()
    fake_hs = types.ModuleType("core.memory.hybrid_search")
    fake_hs.store_embedding = lambda *a, **kw: None
    monkeypatch.setitem(sys.modules, "core.memory.hybrid_search", fake_hs)
    fake_audit = types.ModuleType("core.memory.audit_log")
    fake_audit.log_access = lambda **kw: None
    monkeypatch.setitem(sys.modules, "core.memory.audit_log", fake_audit)
    return shadow_store


def _pending(shadow):
    r = shadow.propose("zeph", "/shared/preferences/x", "a", "o", {"k": "v"}, confidence=0.9)
    assert r["status"] == "pending"
    return r["branch_id"]


def _reviewer_of(shadow, branch_id):
    conn = shadow._get_conn()
    try:
        return conn.execute("SELECT status, reviewed_by FROM shadow_proposals WHERE branch_id=?",
                            (branch_id,)).fetchone()
    finally:
        conn.close()


def test_operator_id_default_and_configurable(monkeypatch):
    monkeypatch.delenv(la.OPERATOR_ID_ENV, raising=False)
    assert la.operator_id() == "operator"
    monkeypatch.setenv(la.OPERATOR_ID_ENV, "ops-lead")
    assert la.operator_id() == "ops-lead"
    monkeypatch.setenv(la.OPERATOR_ID_ENV, "   ")
    assert la.operator_id() == "operator"


def test_expired_id_in_the_environment_is_not_adopted(monkeypatch):
    monkeypatch.setenv(la.OPERATOR_ID_ENV, sorted(la.LEGACY_OPERATOR_IDS)[0])
    assert la.operator_id() == "operator"


def test_approve_uses_configured_operator_id(shadow, monkeypatch):
    monkeypatch.setenv(la.OPERATOR_ID_ENV, "ops-lead")
    bid = _pending(shadow)
    assert shadow.approve(bid)["success"] is True
    assert _reviewer_of(shadow, bid) == ("approved", "ops-lead")


def test_expired_id_is_refused_with_a_message_on_approve(shadow, caplog):
    bid = _pending(shadow)
    legacy = sorted(la.LEGACY_OPERATOR_IDS)[0]
    with caplog.at_level("WARNING"):
        result = shadow.approve(bid, reviewed_by=legacy)
    assert result["success"] is False
    assert "SUPER_TANKS_OPERATOR_ID" in result["error"]
    assert legacy not in result["error"]
    assert _reviewer_of(shadow, bid)[0] == "pending"
    assert any("refused" in r.message for r in caplog.records)


def test_expired_id_is_refused_with_a_message_on_reject(shadow):
    bid = _pending(shadow)
    result = shadow.reject(bid, reviewed_by=sorted(la.LEGACY_OPERATOR_IDS)[0])
    assert result["success"] is False
    assert "SUPER_TANKS_OPERATOR_ID" in result["error"]
    assert _reviewer_of(shadow, bid)[0] == "pending"


def test_explicit_current_id_still_works(shadow):
    bid = _pending(shadow)
    assert shadow.reject(bid, reviewed_by="operator", reason="no")["success"] is True
    assert _reviewer_of(shadow, bid) == ("rejected", "operator")
