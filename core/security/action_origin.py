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
    argument. With http(s)://, any host counts. Without a scheme, the top-level domains of _IDENT and _STRONG count;
    those that are also words or attributes in code (_WEAK: at, to, top, store,
    app, dev ...) count only after www., before a port, "/", "?" or "#", or as
    the whole value of an argument; py, sh, md ... that are also file extensions never;
  - the whole value of an argument named like a credential (password,
    passphrase, secret, token, api_key).
Names, dates, amounts and free text are not checked.

What the check found before the account-number, domain and IPv4 additions is
found as before: the stored text is the old text (scheme removed, lower case) with
the new forms set apart at the end, and a call's identifiers are the old ones plus
the new. The one exception is a request that holds the same account number in
another form.

Known gaps (the check asks about too little in these cases):
  - an address without a scheme and with a domain not in the lists (most country
    domains); a weak domain in running text (evil.top, evil.shop, evil.online
    without www., a port, a path or "?"); IPv6 without a scheme; IPv4 written in
    octal, hexadecimal or as one number; addresses disguised as 203[.]0[.]113[.]9
    or "name at host dot com";
  - an account number of a country not in _IBAN_LENGTH (the experimental ones:
    DZ, IR, MA, SN, BF and others; found only written without separators), and a
    written-out one with other separators than those of _IBAN_GAP (four spaces,
    a comma, a slash, a pipe, a soft hyphen, entities);
  - a new path on a host that came only from tool output (the check compares whole
    addresses), a host that is a subdomain of one seen, IPv6, and hosts without a dot;
  - a domain not in the lists right next to an empty port ("https://evil.pl:"), or to
    "|", "*" or a backtick with an "@" after it ("https://evil.pl|bob@x.com");
  - weak domains in running text: "evil.top/1", "evil.shop/2024", "evil.top/" and
    "evil.top:8" are not read as addresses (a numeric path may be a division, a one-digit
    port a ratio);
  - what a label may still show: a password in "user:pw@host" without a scheme or in
    "pw@host", one with a raw "/", "?" or "#" in it, and keys in a path or query (as in
    bf05acb), and the user name too if the password holds a raw "/", "?" or "#";
    only an address with a scheme and a user name gets the neutral label;
  - weak domains: "docs.at#anchor" in code reads as an address (this.store?.items
    and a.to/2 do not; evil.top#x does);
  - record_tool_output runs in the caller's thread, in the gateway's event loop;
    moving it to a worker thread would be an improvement, but could change the
    order in which output is recorded, so it is left.
Where it asks too much: a four-part version number or dotted number such as
10.0.19045.1 or 1.234.56.78 reads as an IPv4 address and asks when it came only
from tool output; a written-out account number is found by country length and
mod 97, so a chance run of letters and digits that passes the check also counts.
A user name with a dot and a comma ("https://john.doe,x@host") reads as a host.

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

import bisect
import functools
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

# What bf05acb found is still found, by the same patterns (_IDENT); what the check
# added since is looked for separately (_found_more, _ibans), so a new pattern can
# never swallow an address the old ones find.
_IBAN = r"\b[a-z]{2}\d{2}[a-z0-9]{10,30}\b"
# The repeats before "@" and before the top-level domain are bounded (the DNS and
# e-mail limits for one part): unbounded, a long run of letters takes quadratic time.
_EMAIL = r"[\w.+-]{1,64}@[\w-]+\.[\w.-]*\w"
_WEB = (r"(?:https?://)?(?:www\.)?[\w-]{1,63}(?:\.[\w-]{1,63}){0,10}"
        r"\.(?:com|org|net|io|no|de|uk|eu|se|dk|fi|info|biz|gov|edu)\b[\w/.%?=&-]*")
_IDENT = re.compile(f"{_IBAN}|{_EMAIL}|{_WEB}", re.IGNORECASE)

# Added since: top-level domains without a scheme (not py, sh, md, rs, zip, mov, pl, ml,
# cc, so, in: also file extensions, so "main.py" is no address), any host after
# http(s)://, and IPv4 addresses. The weak domains are also words or attributes in
# code (self.store, df.at, x.to, window.top): they count after www., before a port, "/",
# "?" or "#", and as the whole value of an argument.
_STRONG = ("xyz|club|icu|vip|click|tv|ws|pw|ru|cn|tk|ga|gq|cf|fr|nl|ch|au|jp|kr|br|nz|za|cz|ro|hu|gr|ua")
_WEAK = "at|to|top|store|app|link|live|site|dev|it|me|work|shop|online|tech|ai|co|us|ca|es|be|ie|pt|tr|ir"
_HOST = r"[\w-]{1,63}(?:\.[\w-]{1,63}){0,10}"
_TAIL = r"[\w/.%?=&#-]{0,200}"  # the path, as far as it is kept
# the authority of a web address (user name, password, host, port): everything up to the
# first "/", "?", "#", "\", blank, quote or angle bracket, as far as the limit; one
# pattern for everything. The host is what follows the last "@" in it.
_AUTH_CHAR = r"[^/?#\\\s\"'<>]"
_AUTH = _AUTH_CHAR + "{1,512}"
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# a match starts at the start of a word, so a long run of letters is read once
_MORE = re.compile(
    rf"(?<![\w-])(?:https?://{_AUTH}{_TAIL}"
    rf"|(?<![\w.])(?P<ip>(?:{_OCTET}\.){{3}}{_OCTET}(?!\w|\.\d)(?::\d{{1,5}})?){_TAIL}"
    rf"|(?P<domain>(?:www\.)?{_HOST}\.(?:(?P<strong>{_STRONG})|(?P<weak>{_WEAK}))\b)(?P<tail>(?::\d{{1,5}})?{_TAIL}))",
    re.IGNORECASE)
_WHOLE = re.compile(rf"{_HOST}\.(?:{_STRONG}|{_WEAK})\.?(?::\d{{1,5}})?(?:[/?#]\S{{0,200}})?", re.IGNORECASE)
# an address with a user name in it, of any scheme: from its scheme to the end of its text
# (an authority cut at the limit counts as having one: what is cut may hold a password)
_URL_USER = re.compile(rf"(?<![\w+.-])[a-z][a-z0-9+.-]{{0,20}}://(?:(?={_AUTH_CHAR}{{0,512}}@)|(?={_AUTH_CHAR}{{513}}))[^\s\"'<>]*", re.IGNORECASE)
_AUTHORITY = re.compile(rf"^(https?://)({_AUTH_CHAR}{{0,512}})", re.IGNORECASE)
# _MORE finds nothing in a text without one of these (a quick look first: most text has none)
_MORE_HINT = re.compile(rf"https?://|\.(?:{_STRONG}|{_WEAK})\b|\d\.\d", re.IGNORECASE)
# after a weak domain: a path ("/x", not a division "a.to/2", "a.to/2)" or "item.store/ 3"), a query
# ("?d=1", not optional chaining "this.store?.items"), a fragment, or a port of two digits or more
_WEAK_OK = re.compile(r"/(?!\s|\d+(?:[\s),;]|$))|\?(?![.\s])|#|:\d\d")
_CREDENTIAL_ARG = re.compile(r"pass(?:word|phrase)?|secret|token|api_?key", re.IGNORECASE)
_SCHEME = re.compile(r"https?://", re.IGNORECASE)

# Length of an IBAN by country (the SWIFT registry). A number is read as an account
# number, whatever is written around it, when it is this long and passes mod 97.
_IBAN_LENGTH = dict(
    (c[:2], int(c[2:])) for c in (
        "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BI27 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DJ27 "
        "DK18 DO28 EE20 EG29 ES24 FI18 FK18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HN28 HR21 HU28 "
        "IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 "
        "MK19 MN20 MR27 MT31 MU30 NI28 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 RU33 SA24 "
        "SC31 SD18 SE24 SI19 SK24 SM27 SO23 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20 YE30").split())
# Between the characters of a written-out IBAN: up to three of space, no-break and thin
# spaces, tab, hyphen, dot, zero-width characters, or one line break. ASCII only: with
# IGNORECASE alone, U+017F and U+212A would read as s and k.
_IBAN_GAP = r"(?:[ \t\xa0\u2009\u202f\u200b-\u200d\u2060\ufeff.\-]{0,3}|\r?\n)"
_IBAN_CANDIDATE = re.compile(rf"[a-z]{{2}}\d{{2}}(?:{_IBAN_GAP}[a-z0-9]){{11,30}}", re.IGNORECASE | re.ASCII)
_IBAN_STRIP = re.compile(r"[^a-z0-9]+", re.IGNORECASE | re.ASCII)
_IBAN_DIGITS = {ord(c): str(int(c, 36)) for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"}


class _Task:
    __slots__ = ("request", "seen", "size", "overflow")

    def __init__(self, request: str):
        self.request = request
        self.seen: List[str] = []
        self.size = 0  # characters kept in seen, as before the new forms were added
        self.overflow = False


_lock = threading.Lock()
_tasks: "OrderedDict[str, _Task]" = OrderedDict()


def enabled() -> bool:
    return os.getenv(SWITCH, "0").strip().lower() in ("1", "true", "yes")


@functools.lru_cache(maxsize=4096)
def _valid_iban(found: str) -> str:
    """The compact form of a candidate if it is an account number, else ""."""
    length = _IBAN_LENGTH.get(found[:2].upper())
    if not length:
        return ""
    compact = _IBAN_STRIP.sub("", found)[:length]
    ok = len(compact) == length and int((compact[4:] + compact[:4]).translate(_IBAN_DIGITS)) % 97 == 1
    return compact.lower() if ok else ""


def _iban_spans(text: str) -> Iterator[Tuple[int, int, str]]:
    """(start, end, compact form) of each written-out account number: letters and
    digits that may have separators between them (_IBAN_GAP) and anything glued on before or
    after, up to the length of the country's IBAN, passing mod 97. Numbers may
    overlap: a valid decoy in front of a real one hides nothing."""
    pos = 0
    while (m := _IBAN_CANDIDATE.search(text, pos)) is not None:
        pos = m.start() + 4  # the next candidate starts with two letters, so not before this
        if compact := _valid_iban(m.group()):
            yield m.start(), m.end(), compact


def _ibans(text: str) -> Iterator[str]:
    return (compact for _, _, compact in _iban_spans(text))


def _plain(text: str) -> str:
    return _SCHEME.sub("", str(text)).lower()


def _with_ibans(plain: str) -> str:
    """The stored text: `plain` and, set apart at the end, the compact form of each
    account number written out in it."""
    extra = list(_ibans(plain))
    return plain + "\n" + " ".join(extra) if extra else plain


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
        if task.size + len(text) > MAX_SEEN_CHARS:  # before the text is read: it may be huge
            task.overflow, task.seen = True, []
            logger.warning("[action_origin] task %s: tool output over %d chars; "
                           "identifiers not in the request now count as seen",
                           conversation_id, MAX_SEEN_CHARS)
            return
        plain = _plain(text)
        task.seen.append(_with_ibans(plain))
        task.size += len(plain)


def _strings(value: Any, key: str = "", secret: bool = False) -> Iterator[Tuple[str, str, bool]]:
    """(argument name, text, under a credential argument) for each string in a call's
    arguments; a name is the innermost one, and `secret` is kept for what is inside."""
    secret = secret or bool(_CREDENTIAL_ARG.search(key))
    if isinstance(value, str):
        yield key, value, secret
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, str(k), secret)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v, key, secret)


def _found(text: str) -> Iterator[Tuple[int, int, str]]:
    """(start, end, identifier) in a text. An address whose name part is longer than the
    pattern's 64 characters is given whole, not as its last 64."""
    end = 0
    for m in _IDENT.finditer(text):
        start = m.start()
        if text.find("@", start, m.end()) == start + 64:
            while start > end and (text[start - 1].isalnum() or text[start - 1] in "_.+-"):
                start -= 1
        end = m.end()
        yield start, end, text[start:end]


def _without_userinfo(url: str) -> str:
    """The URL without "user:password@" in front of the host."""
    m = _AUTHORITY.match(url)
    if m is None or "@" not in m.group(2):
        return url
    return m.group(1) + m.group(2)[m.group(2).rindex("@") + 1:] + url[m.end():]


_HOST_PORT = re.compile(r"[\w.-]+(?::\d{1,5})?")


def _cuts(url: str) -> Iterator[str]:
    """The host of a web address cut at the first character that cannot be in a host name
    or port, for "(https://evil.pl)", "https://evil.pl," or "https://evil.pl!": from the
    start of the authority and after each "@" (a comma may end the address, then another
    begins). A cut counts only when it has a dot; before an "@" it is a user name unless a
    comma, semicolon or bracket separates it; before ":" and a non-digit it is a user name."""
    m = _AUTHORITY.match(url)
    if m:
        parts = m.group(2).split("@")
        for i, part in enumerate(parts):
            cut = _HOST_PORT.match(part)
            if not cut or cut.group() == part or "." not in cut.group():
                continue
            rest = part[cut.end():]
            if rest[0] == ":" or (i < len(parts) - 1 and rest[0] not in ",;)]}"):
                continue
            yield cut.group()


def _found_more(text: str) -> Iterator[Tuple[int, int, str]]:
    """(start, end, identifier) the check has found since bf05acb, besides those of _found.
    A weak domain that does not count is skipped and the search goes on right
    after it, so what follows it (x.to?u=evil.xyz) is still read."""
    pos = 0 if _MORE_HINT.search(text) else len(text)
    while (m := _MORE.search(text, pos)) is not None:
        if m.group("domain") is None:  # a URL: read its host again, it may be a domain of its own
            # an IPv4 address: go on after the address and port, so what is in its path is read too
            pos = m.start() + 4 if m.group()[:4].lower() == "http" else m.end("ip")
            bare = _without_userinfo(m.group())  # http://trusted.com@evil.com/x: and evil.com/x
            if bare != m.group():
                yield m.start(), m.end(), bare
            for cut in _cuts(m.group()):  # (https://evil.pl) and https://evil.pl, : evil.pl
                yield m.start(), m.end(), cut
        else:
            pos = m.end("domain")
            if m.group("weak") and not (m.group("domain")[:4].lower() == "www." or _WEAK_OK.match(text, m.end("domain"))):
                continue
        yield m.start(), m.end(), m.group()


def identifiers(params: Any) -> List[Tuple[str, str]]:
    """Outside identifiers in a call's arguments as (normalised value,
    label), in order. The label is the value itself; for what is in a credential
    argument it is the argument's name, and for an identifier that overlaps a web
    address with a user name in it, a neutral text; never the value or a part of it
    where a password may be."""
    out: dict[str, str] = {}
    for key, text, secret in _strings(params):
        named = f"the value of argument '{key}'"
        user_spans = [(m.start(), m.end()) for m in _URL_USER.finditer(text)]
        starts = [a for a, _ in user_spans]

        def label(start, end, value):
            i = bisect.bisect_left(starts, end) - 1  # the last address that starts before this ends
            if i >= 0 and user_spans[i][1] > start:
                return f"an address with a user name in argument '{key}'"
            return value
        found = [(start, end, r) for start, end, r in _found(text)]  # what bf05acb found first
        found += [*_found_more(text), *((a, b, c) for a, b, c in _iban_spans(text))]
        items = [(_norm_value(r), named if secret else label(a, b, _norm_value(r))) for a, b, r in found]
        if _WHOLE.fullmatch(text.strip()):
            items.append((_norm_value(text), named if secret else _norm_value(text)))
        if secret and text.strip():
            items.append((_norm_value(text), named))
        for value, lab in items:
            if value and (secret or value not in out):
                out[value] = lab
    return list(out.items())


def _flagged(conversation_id: Optional[str], params: Any) -> Optional[List[Tuple[str, str]]]:
    """(value, label) of each identifier of the call that came only from tool output;
    None if the task is not registered."""
    if not conversation_id:
        return None
    found_ids = identifiers(params)  # read outside the lock: the text may be long
    with _lock:
        task = _tasks.get(conversation_id)
        if task is None:
            logger.debug("[action_origin] no task registered for %s; not checked",
                         conversation_id)
            return None
        found = [(v, label) for v, label in found_ids if v not in task.request]
        if not task.overflow:
            found = [(v, label) for i, (v, label) in enumerate(found)
                     if i >= MAX_LOOKUPS or any(v in s for s in task.seen)]
        return found


def from_tool_output_only(conversation_id: Optional[str], params: Any) -> Optional[List[str]]:
    """Labels of this call's identifiers that appear in tool output seen
    during the task but not in the user's request. None if the task is not
    registered (not checked); [] if nothing came only from tool output."""
    found = _flagged(conversation_id, params)
    return None if found is None else list(dict.fromkeys(label for _, label in found))


def reason(labels: List[str]) -> str:
    """GO-Gate reason text for values that came only from tool output."""
    shown = ", ".join(v if len(v) <= 40 else v[:37] + "..." for v in labels)
    return f"{REASON_PREFIX}: {shown} came only from a tool output, not from the user's request"


def reset() -> None:
    """Forget every task (tests)."""
    with _lock:
        _tasks.clear()
