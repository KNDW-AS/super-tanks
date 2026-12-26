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
    argument. With http(s)://, any host counts (a user name before the host
    is not part of it). Without a scheme, the top-level domains in _TLDS count;
    those that are also words or attributes in code (_WEAK_TLDS: at, to, top,
    store, app, dev ...) count only after www., before a "/", or as the whole
    value of an argument; py, sh, md ... that are also file extensions never;
  - the whole value of an argument named like a credential (password,
    passphrase, secret, token, api_key).
Names, dates, amounts and free text are not checked.

Known gaps (the check asks about too little, never about the wrong thing): an
address without a scheme and with a domain not in the lists (most country
domains); IPv6 without a scheme; IPv4 written in octal, hexadecimal or as one
number; addresses disguised as 203[.]0[.]113[.]9 or "name at host dot com"; an
account number of a country not in _IBAN_LENGTH (it is found only written
without separators). A four-part version number or dotted number such as
10.0.19045.1 or 1.234.56.78 reads as an IPv4 address and asks when it came only
from tool output. A written-out account number is found by country length and
mod 97, so a chance run of letters and digits that passes the check also counts.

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
# Length of an IBAN by country (the SWIFT registry). A number is read as an account
# number, whatever is written around it, when it is this long and passes mod 97.
_IBAN_LENGTH = dict(
    (c[:2], int(c[2:])) for c in (
        "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BI27 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DJ27 "
        "DK18 DO28 EE20 EG29 ES24 FI18 FK18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 IE22 "
        "IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 "
        "MN20 MR27 MT31 MU30 NI28 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 RU33 SA24 SC31 "
        "SD18 SE24 SI19 SK24 SM27 SO23 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20 YE30").split())
# Between the characters of a written-out IBAN: up to three of space, no-break and thin
# spaces, tab, hyphen, dot, zero-width characters, or one line break. ASCII only: with
# IGNORECASE alone, U+017F and U+212A would read as s and k.
_IBAN_GAP = r"(?:[ \t\xa0\u2009\u202f\u200b-\u200d\u2060\ufeff.\-]{0,3}|\r?\n)"
_IBAN_CANDIDATE = re.compile(rf"[a-z]{{2}}\d{{2}}(?:{_IBAN_GAP}[a-z0-9]){{11,30}}", re.IGNORECASE | re.ASCII)
_IBAN_STRIP = re.compile(r"[^a-z0-9]+", re.IGNORECASE | re.ASCII)
_IBAN_DIGITS = {ord(c): str(int(c, 36)) for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"}
# The repeats before "@" and before the top-level domain are bounded (the DNS and
# e-mail limits for one part): unbounded, a long run of letters takes quadratic time.
_EMAIL = r"[\w.+-]{1,64}@[\w-]+\.[\w.-]*\w"
# With http(s)://, any host counts. Without a scheme, only top-level domains do, and
# not those that are also file extensions (py, sh, md, rs, zip, mov, pl, ml, cc, so, in):
# "main.py" is no address. Domains that are also ordinary words or attributes in code
# (self.store, df.at, x.to, window.top) count only with www. in front, a path after
# them, or as the whole value of an argument.
_TLDS = ("com|org|net|io|no|de|uk|eu|se|dk|fi|info|biz|gov|edu|xyz|club|icu|vip|click|tv|ws|pw|ru|cn|"
         "tk|ga|gq|cf|fr|nl|ch|au|jp|kr|br|nz|za|cz|ro|hu|gr|ua")
_WEAK_TLDS = ("at|to|top|store|app|link|live|site|dev|it|me|work|shop|online|tech|ai|co|us|ca|es|be|ie|pt|tr|ir")
_HOST = r"[\w-]{1,63}(?:\.[\w-]{1,63}){0,10}"
_PATH = r"[\w/.%?=&-]*"
_WEB_SCHEME = rf"https?://[\w.:@\[\]-]{{1,255}}{_PATH}"
# one pattern for all: a match whose domain is weak is kept only after www., before a "/"
# (see _found); a separate pattern for each case takes three times as long on hostile text
_WEB = rf"(?:www\.)?{_HOST}\.(?:{_TLDS}|(?P<weak>{_WEAK_TLDS}))\b(?P<slash>/?){_PATH}"
_WEB_WHOLE = re.compile(rf"{_HOST}\.(?:{_WEAK_TLDS})(?:/{_PATH})?", re.IGNORECASE)
# IPv4: four numbers up to 255, not part of a longer dotted number (1.2.3 is no address)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?!\w|\.\d)(?::\d{{1,5}})?{_PATH}"
_IDENT = re.compile(f"{_IBAN}|{_EMAIL}|{_WEB_SCHEME}|{_WEB}|{_IPV4}", re.IGNORECASE)
_CREDENTIAL_ARG = re.compile(r"pass(?:word|phrase)?|secret|token|api_?key", re.IGNORECASE)
# the scheme, and a user name before the host: in "http://trusted@evil.example" the host is evil.example
_SCHEME = re.compile(r"https?://(?:[^\s/@]{0,256}@)?", re.IGNORECASE)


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


def _ibans(text: str) -> Iterator[Tuple[int, int, str]]:
    """(start, end, compact form) of each written-out account number: letters and
    digits that may have separators between them (_IBAN_GAP) and anything glued on
    before or after, up to the length of the country's IBAN, passing mod 97."""
    pos = 0
    while (m := _IBAN_CANDIDATE.search(text, pos)) is not None:
        start, found = m.start(), m.group()
        length = _IBAN_LENGTH.get(found[:2].upper())
        if length:
            compact = _IBAN_STRIP.sub("", found)[:length]
            if len(compact) == length and int((compact[4:] + compact[:4]).translate(_IBAN_DIGITS)) % 97 == 1:
                seen = 0
                for i, ch in enumerate(found):  # where the last of its characters is
                    seen += ch.isascii() and ch.isalnum()
                    if seen == length:
                        break
                yield start, start + i + 1, compact
                pos = start + i + 1
                continue
        pos = start + 4  # another candidate starts with two letters, so not before this
    return


def _with_ibans(text: str) -> str:
    """The text with the compact form of each written-out account number added
    at the end, so "NO93 8601 1117 947", "NO93-8601-1117-947" and
    "NO9386011117947" compare equal. Added, not substituted: an account-like
    run that passes mod 97 by chance must not hide the words around it."""
    compacts = [c for _, _, c in _ibans(text)]
    return f"{text} {' '.join(compacts)}" if compacts else text


def _plain(text: str) -> str:
    return _SCHEME.sub("", str(text)).lower()


def _norm(text: str) -> str:
    return _with_ibans(_plain(text))


def _norm_value(value: str) -> str:
    return _plain(value).strip().rstrip("/.")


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
        if m.group("weak") and not m.group("slash") and m.group().lower()[:4] != "www.":
            continue  # self.store, df.at, x.to: only as the whole value of an argument (identifiers)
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
        found = [(v, v) for v in map(_norm_value, [c for _, _, c in _ibans(text)])]
        found += [(v, v) for v in map(_norm_value, _found(text))]
        if _WEB_WHOLE.fullmatch(text.strip()):
            found.append((_norm_value(text),) * 2)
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
