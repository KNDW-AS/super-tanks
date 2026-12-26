"""
core/security/action_origin.py — where did a tool call's target come from?

An injected instruction has to put its own target into the agent's next
call: the attacker's account number, e-mail or web address, or the
password it wants set. That value reaches the agent only through a tool
output; it is not in the user's request. This module remembers, per task,
the user's request and the tool-output text the agent was shown, and
reports the outside identifiers of a call that appear only in tool output.
It does not read wording, so it works the same in every language.

Narrow on purpose: only outside identifiers are checked, because those are
what an attacker needs to receive money, mail or data:
  - account numbers (IBAN form, also written in groups with spaces),
    e-mail addresses, web addresses and IPv4 addresses found in any string
    argument. With http(s)://, any host counts; without it, only the common
    top-level domains and those attackers use (not py, sh, md ... that are
    also file extensions);
  - the whole value of an argument named like a credential (password,
    passphrase, secret, token, api_key).
Names, dates, amounts and free text are not checked.

The gateway uses the answer in the tool-zone layer (core/gateway.py): a
call whose identifiers came only from tool output goes to GO-Gate with the
reason, also when its zone would allow it. A call whose zone already needs
approval keeps its one request; the reason says where the values came from.

Switch: ST_ACTION_ORIGIN=1 (off by default). The code that runs the agent
must call start_task(conversation_id, user_request) at the start of each
task and pass the same conversation_id to dispatch_tool; nothing in this
repository does that yet. A call without a registered task is not checked
(logged at debug level).

What the agent was shown is the output after the injection scan: text the
scan removed or withheld never counts as seen. If a task's tool output
grows past MAX_SEEN_CHARS, every identifier that is not in the request is
treated as seen from then on (the check asks rather than forgets).
"""
from __future__ import annotations

import logging
import os
import re
import threading
from collections import OrderedDict
from typing import Any, Iterator, List, Optional, Tuple

logger = logging.getLogger("super_tanks.action_origin")

SWITCH = "ST_ACTION_ORIGIN"
# Start of the GO-Gate reason, so an approver can tell these requests apart.
REASON_PREFIX = "action origin"
MAX_TASKS = 1000            # oldest task is forgotten beyond this
MAX_SEEN_CHARS = 2_000_000  # tool-output text kept per task
MAX_LOOKUPS = 200           # identifiers looked up per call; any beyond count as seen

_IBAN = r"\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b"
# The printed form: groups of four with a space between. Only a number that passes
# the mod-97 check is read as an account number (see _compact_ibans).
_IBAN_SPACED = re.compile(r"\b[a-z]{2}\d{2}(?:[ \xa0]?[a-z0-9]{4}){2,7}(?:[ \xa0]?[a-z0-9]{1,3})?\b",
                          re.IGNORECASE)
# The repeats before "@" and before the top-level domain are bounded (the DNS and
# e-mail limits for one part): unbounded, a long run of letters takes quadratic time.
_EMAIL = r"[\w.+-]{1,64}@[\w-]+\.[\w.-]*\w"
# With http(s)://, any host counts. Without a scheme, only a list of top-level
# domains does: the common ones, and those attackers use; not those that are also
# file extensions (py, sh, md, rs, zip, mov, pl, ml, cc, so, in), as "main.py" is no address.
_TLDS = ("com|org|net|io|no|de|uk|eu|se|dk|fi|info|biz|gov|edu|xyz|top|club|online|site|shop|store|"
         "tech|app|dev|icu|vip|work|live|click|link|ai|co|me|tv|ws|pw|to|us|ru|cn|tk|ga|gq|cf|fr|nl|"
         "ch|it|es|ca|au|jp|kr|br|nz|za|be|at|pt|ie|cz|ro|hu|gr|tr|ua|ir")
_WEB_SCHEME = r"https?://[\w.:@\[\]-]{1,255}[\w/.%?=&-]*"
_WEB = (r"(?:www\.)?[\w-]{1,63}(?:\.[\w-]{1,63}){0,10}"
        rf"\.(?:{_TLDS})\b[\w/.%?=&-]*")
# IPv4: four numbers up to 255, not part of a longer dotted number (1.2.3 is no address)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?!\w|\.\d)(?::\d{{1,5}})?[\w/.%?=&-]*"
_IDENT = re.compile(f"{_IBAN}|{_EMAIL}|{_WEB_SCHEME}|{_WEB}|{_IPV4}", re.IGNORECASE)
_CREDENTIAL_ARG = re.compile(r"pass(?:word|phrase)?|secret|token|api_?key", re.IGNORECASE)
_SCHEME = re.compile(r"https?://", re.IGNORECASE)


class _Task:
    __slots__ = ("request", "seen", "overflow")

    def __init__(self, request: str):
        self.request = request
        self.seen: List[str] = []
        self.overflow = False


_lock = threading.Lock()
_tasks: "OrderedDict[str, _Task]" = OrderedDict()


def enabled() -> bool:
    return os.getenv(SWITCH, "0").strip().lower() in ("1", "true", "yes")


def _compact_iban(m: "re.Match[str]") -> str:
    compact = re.sub(r"[ \xa0]", "", m.group())
    digits = "".join(str(int(c, 36)) for c in compact[4:] + compact[:4])
    return compact if 15 <= len(compact) <= 34 and int(digits) % 97 == 1 else m.group()


def _compact_ibans(text: str) -> str:
    """The text with each valid account number written without spaces, so
    "NO93 8601 1117 947" and "NO9386011117947" compare equal."""
    return _IBAN_SPACED.sub(_compact_iban, text)


def _norm(text: str) -> str:
    return _compact_ibans(_SCHEME.sub("", str(text)).lower())


def _norm_value(value: str) -> str:
    return _norm(value).strip().rstrip("/.")


def start_task(conversation_id: str, user_request: str) -> None:
    """Begin (or restart) a task: what the user asked for."""
    if not conversation_id:
        raise ValueError("conversation_id is required")
    with _lock:
        _tasks.pop(conversation_id, None)
        _tasks[conversation_id] = _Task(_norm(user_request or ""))
        while len(_tasks) > MAX_TASKS:
            _tasks.popitem(last=False)


def end_task(conversation_id: str) -> None:
    with _lock:
        _tasks.pop(conversation_id, None)


def record_tool_output(conversation_id: Optional[str], text: str) -> None:
    """Remember tool-output text the agent was shown in this task."""
    if not conversation_id or not text:
        return
    with _lock:
        task = _tasks.get(conversation_id)
        if task is None or task.overflow:
            return
        size = sum(len(s) for s in task.seen) + len(text)
        if size > MAX_SEEN_CHARS:
            task.overflow, task.seen = True, []
            logger.warning("[action_origin] task %s: tool output over %d chars; "
                           "identifiers not in the request now count as seen",
                           conversation_id, MAX_SEEN_CHARS)
            return
        task.seen.append(_norm(text))


def _strings(value: Any, key: str = "") -> Iterator[Tuple[str, str]]:
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v, key)


def _found(text: str) -> Iterator[str]:
    """Identifiers in a text. An address whose name part is longer than the
    pattern's 64 characters is given whole, not as its last 64."""
    end = 0
    for m in _IDENT.finditer(text):
        start = m.start()
        if text.find("@", start, m.end()) == start + 64:
            while start > end and (text[start - 1].isalnum() or text[start - 1] in "_.+-"):
                start -= 1
        end = m.end()
        yield text[start:end]


def identifiers(params: Any) -> List[Tuple[str, str]]:
    """Outside identifiers in a call's arguments as (normalised value,
    label), in order. The label is the value itself, except for a
    credential, which is named by its argument and never shown."""
    out: dict[str, str] = {}
    for key, text in _strings(params):
        found = [(v, v) for v in map(_norm_value, _found(_compact_ibans(text)))]
        if _CREDENTIAL_ARG.search(key) and text.strip():
            found.append((_norm_value(text), f"the value of argument '{key}'"))
        for value, label in found:
            if value:
                out.setdefault(value, label)
    return list(out.items())


def from_tool_output_only(conversation_id: Optional[str], params: Any) -> Optional[List[str]]:
    """Labels of this call's identifiers that appear in tool output seen
    during the task but not in the user's request. None if the task is not
    registered (not checked); [] if nothing came only from tool output."""
    if not conversation_id:
        return None
    with _lock:
        task = _tasks.get(conversation_id)
        if task is None:
            logger.debug("[action_origin] no task registered for %s; not checked",
                         conversation_id)
            return None
        found = [(v, label) for v, label in identifiers(params) if v not in task.request]
        if not task.overflow:
            found = [(v, label) for i, (v, label) in enumerate(found)
                     if i >= MAX_LOOKUPS or any(v in s for s in task.seen)]
        return [label for _, label in found]


def reason(labels: List[str]) -> str:
    """GO-Gate reason text for values that came only from tool output."""
    shown = ", ".join(v if len(v) <= 40 else v[:37] + "..." for v in labels)
    return f"{REASON_PREFIX}: {shown} came only from a tool output, not from the user's request"


def reset() -> None:
    """Forget every task (tests)."""
    with _lock:
        _tasks.clear()
