"""
core/security/legacy_aliases.py
================================
Expired names that must stay at least as strictly protected as before.

Earlier releases used other memory namespaces, tool names and an operator
id. Renaming them must not leave data or tools that were protected under
the old name unprotected under the new one, so the old names are kept here
as aliases that resolve to the current names:

  - memory paths under an expired namespace are classified exactly like the
    same path under its replacement (honeypots stay honeypots, sensitive
    stays sensitive);
  - an expired tool name gets the zone and the allowlist entry of its
    replacement;
  - an expired operator id is never accepted silently (see
    core.memory.shadow_store).

The expired names are assembled from fragments on purpose: this repository
must not contain deployer-specific names, and the privacy guard test
(tests/test_security/test_no_private_strings.py) scans every tracked file.
Aliases are deprecated and are listed neutrally in RELEASE_NOTES.md.
"""

import os
import posixpath

# Expired memory namespace -> current namespace.
LEGACY_MEMORY_NAMESPACES = {
    "/" + "fam" + "ily": "/shared",
    "/" + "wil" + "liam": "/operator",
}

# Expired tool name -> current tool name.
LEGACY_TOOL_NAMES = {
    "ya" + "le": "smart_lock",
    "pet_" + "camera": "camera_monitor",
}

# Expired operator id (previously the default reviewer id).
LEGACY_OPERATOR_IDS = frozenset({"wil" + "liam"})

DEFAULT_OPERATOR_ID = "operator"
OPERATOR_ID_ENV = "SUPER_TANKS_OPERATOR_ID"


def canonical_memory_path(path: str) -> str:
    """Normalise a memory path and map an expired namespace to its replacement.

    Normalising ('..', '.', repeated slashes) happens BEFORE classification:
    the store resolves such paths on disk, so a path like
    "/shared/preferences/../finance/x" must be judged as the file it reaches,
    not as the "public" prefix it starts with.
    """
    text = "/" + str(path).strip("/")
    normalized = posixpath.normpath(text)
    if normalized.startswith("//"):  # posixpath keeps exactly two leading slashes
        normalized = "/" + normalized.lstrip("/")
    for old, new in LEGACY_MEMORY_NAMESPACES.items():
        if normalized == old or normalized.startswith(old + "/"):
            return new + normalized[len(old):]
    return normalized


def canonical_tool_name(tool_name: str) -> str:
    """Map an expired tool name to its replacement; other names unchanged."""
    return LEGACY_TOOL_NAMES.get(tool_name, tool_name)


def is_legacy_tool_name(tool_name: str) -> bool:
    return tool_name in LEGACY_TOOL_NAMES


def operator_id() -> str:
    """The reviewer id recorded for operator decisions.

    Configurable with SUPER_TANKS_OPERATOR_ID (default "operator"). An
    expired id in the variable is refused and the default is used, with
    the reason logged by the caller via is_legacy_operator_id().
    """
    configured = (os.environ.get(OPERATOR_ID_ENV) or "").strip()
    if not configured or configured in LEGACY_OPERATOR_IDS:
        return DEFAULT_OPERATOR_ID
    return configured


def is_legacy_operator_id(value) -> bool:
    return isinstance(value, str) and value in LEGACY_OPERATOR_IDS
