"""
core/memory/shadow_store.py
============================
Shadow Memory — git-inspired write governance for hierarchical memory.

All agent writes go through shadow proposals instead of writing directly.
The operator reviews and approves/rejects via cockpit or auto-approve rules.

Flow:
  Agent calls memory_store_hierarchical → creates shadow proposal
  → Auto-approve rules check (confidence, path sensitivity, TTL)
  → Pending proposals appear in cockpit "Shadow Review" tab
  → the operator approves → merged into main memory tree
  → Or auto-approved after 24h if rules match
  → Or expired after ttl_days (default 7)
"""

import json
import logging
import threading
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.db.connection import open_db
from core.security.legacy_aliases import is_legacy_operator_id, operator_id

logger = logging.getLogger("super_tanks.memory.shadow")

SHADOW_DB = Path(__file__).resolve().parent.parent.parent / "data" / "shadow_proposals.db"

# Single source of truth for path classification lives in
# core.memory.access_control. Anything classified as "sensitive" or
# "tripwire" requires manual shadow review here. The previous
# SENSITIVE_PREFIXES list was a parallel copy that drifted out of sync
# with the classification table (e.g. it had /system/admin while
# access_control had only /system/admin_keys, so shadow_store and
# access_control disagreed on /system/admin/something).


_initialised: bool = False
_init_lock = threading.RLock()


def _get_conn():
    SHADOW_DB.parent.mkdir(parents=True, exist_ok=True)
    conn = open_db(str(SHADOW_DB), timeout=15, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")
    _ensure_db()
    return conn


def _ensure_db() -> None:
    """Idempotent schema bootstrap on first DB use."""
    global _initialised
    if _initialised:
        return
    with _init_lock:
        if _initialised:
            return
        _initialised = True
        try:
            _init_db()
        except Exception:
            _initialised = False
            raise


def _init_db():
    conn = _get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS shadow_proposals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            branch_id TEXT NOT NULL UNIQUE,
            agent_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            path TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT NOT NULL,
            confidence REAL DEFAULT 0.8,
            status TEXT NOT NULL DEFAULT 'pending',
            auto_approve_at TEXT,
            created_at TEXT NOT NULL,
            reviewed_at TEXT,
            reviewed_by TEXT,
            ttl_days INTEGER DEFAULT 7,
            reason TEXT
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_shadow_status
        ON shadow_proposals(status, created_at)
    """)
    conn.close()


# Schema is created lazily on first _get_conn() call (see _ensure_db).


def propose(
    agent_id: str,
    path: str,
    l0_abstract: str,
    l1_overview: str,
    l2_full: Any,
    confidence: float = 0.8,
    operation: str = "create",
) -> Dict[str, Any]:
    """
    Create a shadow proposal for a memory write.

    Returns dict with branch_id, status, and auto_approve info.
    """
    branch_id = str(uuid.uuid4())[:12]
    now = datetime.now(timezone.utc).isoformat()

    new_value = json.dumps({
        "l0_abstract": l0_abstract,
        "l1_overview": l1_overview,
        "l2_full": l2_full,
    }, ensure_ascii=False)

    # Check existing value for diff — through SecureMemoryStore, because this
    # is an agent reading a path it named itself. A raw read here let an agent
    # learn the contents of any path simply by proposing a change to it.
    old_value = None
    try:
        from core.memory.secure_store import SecureMemoryStore
        store = SecureMemoryStore()
        existing = store.read(path, agent_id=agent_id, level=2)
        if existing is not None:
            operation = "update"
            if hasattr(existing, 'l2_full'):
                old_value = json.dumps({
                    "l0_abstract": existing.l0_abstract,
                    "l1_overview": existing.l1_overview,
                    "l2_full": existing.l2_full,
                }, ensure_ascii=False)
    except Exception:
        logger.debug("Suppressed exception (non-critical path)", exc_info=True)

    # Auto-approve rules. Confidence is agent-supplied, so it cannot
    # on its own be a permission gate — a compromised agent would
    # simply assert confidence=0.99 to memory-poison Aeris's worldview.
    # We keep the auto-approve window only for non-sensitive create
    # operations on the agent's own private namespace (where the worst
    # case is the agent corrupting its own memory). Everything else
    # requires manual review.
    status = "pending"
    auto_approve_at = None
    reason = None

    def _is_agent_private(p: str, agent: str) -> bool:
        from core.memory.access_control import get_path_classification
        return get_path_classification(p) == f"agent_private:{agent}"

    if confidence < 0.5:
        status = "auto_rejected"
        reason = "Confidence too low (<0.5)"
    elif _is_sensitive_path(path):
        status = "pending"
        reason = "Sensitive path — requires manual review"
    elif operation == "update":
        status = "pending"
        reason = "Correction of existing fact — requires manual review"
    elif (operation == "create"
          and confidence >= 0.8
          and _is_agent_private(path, agent_id)):
        # Auto-approve high-confidence creates ONLY in the agent's own
        # private namespace. The agent self-pollutes at worst; shared
        # / system memory is never auto-mutated on agent assertion.
        auto_approve_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()
        status = "pending"
        reason = (f"New entry in own namespace, confidence {confidence:.1f} "
                  f"— auto-approve in 24h")
    else:
        # Default: human reviews. Memory writes to public or other
        # agents' namespaces are not auto-approved on agent assertion.
        reason = "Outside agent's private namespace — requires manual review"

    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""
            INSERT INTO shadow_proposals
            (branch_id, agent_id, operation, path, old_value, new_value,
             confidence, status, auto_approve_at, created_at, ttl_days, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 7, ?)
        """, (branch_id, agent_id, operation, path, old_value, new_value,
              confidence, status, auto_approve_at, now, reason))
        conn.commit()
    finally:
        conn.close()

    # Audit log
    try:
        from core.memory.audit_log import log_access
        log_access(agent_id, "propose", path, detail_level=2,
                   mode="shadow", accessible=True)
    except Exception:
        logger.debug("Suppressed exception (non-critical path)", exc_info=True)

    logger.info(
        "[SHADOW] Proposal %s by %s: %s %s (confidence=%.1f, status=%s)",
        branch_id, agent_id, operation, path, confidence, status,
    )

    return {
        "branch_id": branch_id,
        "status": status,
        "operation": operation,
        "auto_approve_at": auto_approve_at,
        "reason": reason,
    }


def get_pending(limit: int = 50) -> List[Dict]:
    """Get all pending shadow proposals."""
    conn = _get_conn()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, branch_id, agent_id, operation, path, old_value, new_value,
                   confidence, status, auto_approve_at, created_at, reason
            FROM shadow_proposals
            WHERE status = 'pending'
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,))
        rows = cur.fetchall()
        return [{
            "id": r[0], "branch_id": r[1], "agent_id": r[2], "operation": r[3],
            "path": r[4], "old_value": r[5], "new_value": r[6],
            "confidence": r[7], "status": r[8], "auto_approve_at": r[9],
            "created_at": r[10], "reason": r[11],
        } for r in rows]
    finally:
        conn.close()


class _LegacyReviewerError(ValueError):
    pass


def _resolve_reviewer(reviewed_by: Optional[str]) -> str:
    """Reviewer id for an approve/reject decision.

    None -> the configured operator id (SUPER_TANKS_OPERATOR_ID, default
    "operator"). An expired operator id is refused with an explicit message:
    it neither gains operator standing silently nor fails without telling
    the caller what to change.
    """
    if reviewed_by is None:
        return operator_id()
    if is_legacy_operator_id(reviewed_by):
        raise _LegacyReviewerError(
            "reviewed_by uses an expired operator id; omit it to use the "
            "configured operator id, or set SUPER_TANKS_OPERATOR_ID"
        )
    return reviewed_by


def approve(branch_id: str, reviewed_by: Optional[str] = None) -> Dict[str, Any]:
    """Approve a shadow proposal and merge into main memory.

    reviewed_by defaults to the configured operator id (SUPER_TANKS_OPERATOR_ID).
    """
    try:
        reviewed_by = _resolve_reviewer(reviewed_by)
    except _LegacyReviewerError as exc:
        logger.warning("[SHADOW] approve of %s refused: %s", branch_id, exc)
        return {"success": False, "error": str(exc)}
    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.cursor()
        cur.execute(
            "SELECT path, new_value, status FROM shadow_proposals WHERE branch_id = ?",
            (branch_id,)
        )
        row = cur.fetchone()
        if not row:
            return {"success": False, "error": "Proposal not found"}
        if row[2] != "pending":
            return {"success": False, "error": f"Proposal is {row[2]}, not pending"}

        path, new_value_json = row[0], row[1]
        new_value = json.loads(new_value_json)

        # Merge into main memory — through SecureMemoryStore so the write is
        # tripwire-checked, RBAC-checked and audited. Approval authorises the
        # merge; it does not exempt it from the memory access model. The actor
        # is the approver, because that is who authorised this write.
        from core.memory.secure_store import SecureMemoryStore
        store = SecureMemoryStore()
        l0 = new_value.get("l0_abstract", "")
        l1 = new_value.get("l1_overview", "")
        written = store.store(
            path=path,
            agent_id=reviewed_by,
            l0_abstract=l0,
            l1_overview=l1,
            l2_full=new_value.get("l2_full", ""),
        )
        if written is None:
            # Denied by tripwire or RBAC. The proposal must stay pending —
            # marking it approved when nothing was written would leave the
            # record claiming a merge that never happened.
            conn.rollback()
            logger.error("[SHADOW] Approval of %s DENIED by memory access "
                         "control for path %s — proposal left pending",
                         branch_id, path)
            return {"success": False,
                    "error": f"Memory access control denied write to {path}"}

        # Generate embedding for hybrid search (L0+L1 only, not L2)
        try:
            from core.memory.hybrid_search import store_embedding
            store_embedding(path, l0, l1)
        except Exception as _emb_err:
            logger.warning("[SHADOW] Embedding generation failed for %s: %s", path, _emb_err)

        now = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            UPDATE shadow_proposals SET status='approved', reviewed_at=?, reviewed_by=?
            WHERE branch_id=?
        """, (now, reviewed_by, branch_id))
        conn.commit()

        logger.info("[SHADOW] Approved %s → merged %s", branch_id, path)
        return {"success": True, "path": path, "branch_id": branch_id}
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            logger.debug("Suppressed exception (non-critical path)", exc_info=True)
        return {"success": False, "error": str(e)}
    finally:
        conn.close()


def reject(branch_id: str, reviewed_by: Optional[str] = None, reason: str = "") -> Dict[str, Any]:
    """Reject a shadow proposal."""
    try:
        reviewed_by = _resolve_reviewer(reviewed_by)
    except _LegacyReviewerError as exc:
        logger.warning("[SHADOW] reject of %s refused: %s", branch_id, exc)
        return {"success": False, "error": str(exc)}
    conn = _get_conn()
    try:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""
            UPDATE shadow_proposals SET status='rejected', reviewed_at=?, reviewed_by=?, reason=?
            WHERE branch_id=? AND status='pending'
        """, (now, reviewed_by, reason or "Manually rejected", branch_id))
        affected = conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()

        if affected == 0:
            return {"success": False, "error": "Proposal not found or not pending"}

        logger.info("[SHADOW] Rejected %s", branch_id)
        return {"success": True, "branch_id": branch_id}
    finally:
        conn.close()


def process_auto_approvals() -> int:
    """Auto-approve proposals past their auto_approve_at time. Run periodically."""
    now = datetime.now(timezone.utc).isoformat()
    conn = _get_conn()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT branch_id FROM shadow_proposals
            WHERE status='pending' AND auto_approve_at IS NOT NULL AND auto_approve_at < ?
        """, (now,))
        rows = cur.fetchall()
        count = 0
        for (bid,) in rows:
            result = approve(bid, reviewed_by="auto")
            if result.get("success"):
                count += 1
        return count
    finally:
        conn.close()


def expire_old_proposals() -> int:
    """Expire proposals older than their TTL.

    SQLite's datetime() function returns 'YYYY-MM-DD HH:MM:SS' (space
    separator, no microseconds, no offset). Passing
    datetime.now(timezone.utc).isoformat() ('2024-01-15T12:30:45.12+00:00')
    as the right-hand side meant lexicographic comparison crossed the
    space-vs-T-vs-offset boundary inconsistently — at some date
    boundaries nothing expired. Format the now-string to match
    SQLite's so the comparison is plain string order.
    """
    conn = _get_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("""
            UPDATE shadow_proposals SET status='expired'
            WHERE status='pending'
            AND datetime(created_at, '+' || ttl_days || ' days') < ?
        """, (now_str,))
        affected = conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()
        if affected:
            logger.info("[SHADOW] Expired %d proposals", affected)
        return affected
    finally:
        conn.close()


def _is_sensitive_path(path: str) -> bool:
    """True if access_control would classify this path as sensitive or
    tripwire — either requires manual review here."""
    from core.memory.access_control import get_path_classification
    return get_path_classification(path) in ("sensitive", "tripwire")
