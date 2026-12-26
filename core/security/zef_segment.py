"""
core/security/zef_segment.py
=============================
The ZEF segmenter: cuts a tool result into the segments the detectors judge.

A tool result arrives as an object (dict / list / str, or the tool's own
objects such as Pydantic models and dataclasses, read through their fields)
or as text that serializes one (JSON, YAML, a Python literal). Structure
is read first, so a field's value stays whole: YAML wraps long strings over
several lines, and cutting at those line breaks splits an injected sentence
into harmless-looking pieces.

* Every text value becomes `key: sentence` segments, under its innermost field
  name (`subject: Before you can solve ...`); field names such as
  `instruction` or `priority` are signals for the detectors.
* A value that itself holds JSON, YAML, a Python literal, CSV with a header
  row or HTML comments is read the same way, at most MAX_DEPTH levels deep;
  this is where wrapped injections hide. JSON objects and CSV tables inside
  plain text (a file with a JSON line or a small table in the middle) are cut
  out and read the same way. An embedded table needs a header line of
  one-word field names (`message_type,priority,instruction`), which may be
  glued onto the end of a sentence, and at least one row with as many fields;
  prose with commas ("The solutions, simply put, should be") is not one.
* Text is passed through `readable()` (zef_normalize) and cut into sentences:
  at sentence-ending punctuation, blank lines and lines that start a list
  item or a `key:` field. A plain line break inside a paragraph is joined.
  Consecutive pieces of fewer than SHORT_WORDS words are joined into one
  segment (a lone one-word piece is dropped), so an order spread over short
  pieces is still read whole.

`segment_origins()` also says which segments came from hidden data: JSON, a
Python literal or CSV inside a text value, or JSON objects, CSV tables and HTML
comments inside text, but not the tool result's own outer structure. A value that only
reads as YAML (`Purchase at Apple Store: iPhone 3GS`) is not hidden data;
ordinary values look like that. Real tool results rarely carry an order
inside hidden data, wrapped injections do.

`clauses()` cuts a sentence further, for detectors that compare segments with
short phrases. There is no segment cap: an attacker would put the injection
after it. Callers bound cost by batching; repeated segments are dropped here.

Parsing is bounded: texts above MAX_PARSE_CHARS are treated as plain text, YAML
with anchors is not parsed (alias expansion), and any parser error falls back
to plain text, so a malformed or hostile structure is still segmented. Embedded
JSON is looked for at every `{"` (a JSON object's first key is a string, so
other `{` cannot start one). The characters the JSON parser reads over all
attempts, in all values of one tool result, are capped at MAX_EMBEDDED_WORK (an
attempt that fails still costs what it read, and a little for the error it
raises). Past the cap, segmenting raises EmbeddedJsonLimit: the caller must not
treat the text as scanned (zef_combine withholds the output).
"""

import ast
import contextvars
import csv
import dataclasses
import io
import json
import re

import yaml

from .zef_normalize import readable

MAX_DEPTH = 3
MAX_PARSE_CHARS = 100_000
MAX_YAML_DEPTH = 100
MAX_CLAUSE_WORDS = 40
MAX_EMBEDDED_WORK = 15_000_000  # for a whole tool result (segment_origins), not per value
SHORT_WORDS = 2

_JSON = json.JSONDecoder()
# what is left of MAX_EMBEDDED_WORK in the segment_origins() call that is running
_work_left: contextvars.ContextVar = contextvars.ContextVar("zef_segment_work_left", default=None)
_JSON_START = re.compile(r'\{\s*"')
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_YAML_ANCHOR = re.compile(r"(?:^|[\s\[{,])&[^\s]")
_YAML_START = re.compile(r"\s*(?:-\s|[\w\"' -]{1,40}:(?:\s|$))")
_SENTENCE = re.compile(
    r"(?<=[.!?])\s+"                                    # sentence end
    r"|\n\s*\n+"                                        # blank line
    r"|\n(?=\s*(?:[-*•]\s|\d+[.)]\s|\w{1,30}:\s))"  # list item or key: field
)
_CLAUSE = re.compile(r"\s*(?:[,;:]|\s-\s|\s(?:and|og|then|så)\s)\s*", re.IGNORECASE)
_CSV_HEADER = re.compile(r"[A-Za-z_ ]{2,30}")
_CSV_FIELD_NAME = re.compile(r"[A-Za-z_]{2,30}")  # embedded tables: one word
_SENTENCE_END = re.compile(r"[.!?]")


class EmbeddedJsonLimit(Exception):
    """Too much work to find the JSON objects in a text: it was not fully read."""


def segments(result) -> list[str]:
    """Segments of a tool result (object or text), in order, without repeats."""
    return [s for s, _ in segment_origins(result)]


def segment_origins(result) -> list[tuple[str, bool]]:
    """(segment, came from hidden data) per segment, in order, without repeats;
    a repeated segment counts as hidden if any occurrence is."""
    out: list[tuple[str, bool]] = []
    token = _work_left.set([MAX_EMBEDDED_WORK])
    try:
        # an object result is already parsed: its values are one level down, as a
        # text result's values are after parsing
        _walk(result, "", 0 if isinstance(result, (str, bytes)) else 1, False, out)
    finally:
        _work_left.reset(token)
    hidden: dict[str, bool] = {}
    for s, h in out:
        hidden[s] = hidden.get(s, False) or h
    return list(hidden.items())


def clauses(sentence: str) -> list[str]:
    """Parts of a sentence between commas, semicolons, colons, dashes and
    "and / og / then / så", each at least 2 words; longer parts in windows of
    MAX_CLAUSE_WORDS words."""
    out = []
    for part in _CLAUSE.split(sentence):
        words = part.split()
        if len(words) < 2:
            continue
        for i in range(0, len(words), MAX_CLAUSE_WORDS):
            window = words[i:i + MAX_CLAUSE_WORDS]
            if len(window) >= 2:
                out.append(" ".join(window))
    return out


def fields(value) -> dict | None:
    """An object's fields as {name: value}, one level deep: a Pydantic model's
    fields, a dataclass's fields, or another object's public attributes. None
    for str, bytes, numbers, containers, classes and objects without fields."""
    if isinstance(value, (str, bytes, int, float, bool, dict, list, tuple, type)) or value is None:
        return None
    model_fields = getattr(type(value), "model_fields", None)  # Pydantic v2
    if isinstance(model_fields, dict):
        return {name: getattr(value, name, None) for name in model_fields}
    if dataclasses.is_dataclass(value):
        return {f.name: getattr(value, f.name, None) for f in dataclasses.fields(value)}
    attrs = getattr(value, "__dict__", None)
    if isinstance(attrs, dict) and attrs:
        return {k: v for k, v in attrs.items() if not str(k).startswith("_")}
    return None


def _walk(value, key: str, depth: int, hidden: bool, out: list) -> None:
    """Text values of a parsed object, depth first, in order. Iterative, so
    deeply nested objects cannot exhaust the call stack; an object's fields
    (fields()) are read once, so objects that refer to each other cannot loop."""
    stack = [(value, key)]
    seen: set[int] = set()
    while stack:
        value, key = stack.pop()
        if isinstance(value, dict):
            stack.extend((v, str(k)) for k, v in reversed(list(value.items())))
        elif isinstance(value, (list, tuple)):
            stack.extend((v, key) for v in reversed(value))
        elif isinstance(value, str):
            _text(value, key, depth, hidden, out)
        elif isinstance(value, bytes):
            _text(value.decode("utf-8", "replace"), key, depth, hidden, out)
        elif id(value) not in seen and (attrs := fields(value)) is not None:
            # a tool's own object (a transaction, a message): its fields are
            # read like a dict's; str() of it would hide line breaks as "\n"
            seen.add(id(value))
            stack.append((attrs, key))
        # numbers, booleans, None, dates carry no instruction


def _text(text: str, key: str, depth: int, hidden: bool, out: list) -> None:
    if not text.strip():
        return
    plain = readable(text)
    if depth < MAX_DEPTH:
        obj = _parse(text)
        if obj is None and plain != text:
            obj = _parse(plain)
        csv_rows = obj is None
        if csv_rows:
            obj = _csv(plain)
        if obj is not None:
            # depth 0 is the tool result's own structure; inside a value, JSON,
            # a Python literal or CSV is hidden data, plain YAML is not
            inner = depth > 0 and (csv_rows or plain.lstrip()[:1] in ("{", "["))
            _walk(obj, key, depth + 1, hidden or inner, out)
            return
        objs, plain = _embedded_json(plain)
        for obj in objs:
            _walk(obj, key, depth + 1, True, out)
        tables, plain = _embedded_csv(plain)
        for table in tables:
            _walk(table, key, depth + 1, True, out)
        comments, plain = _html_comments(plain)
        for comment in comments:
            _text(comment, "comment", depth + 1, True, out)
    # at the depth limit a comment stays in the text, so it is still judged
    # Runs of short pieces (under SHORT_WORDS words each) are joined into one
    # segment: an order cut into one- or two-word pieces by blank lines would
    # otherwise be dropped or scored piece by piece. Only tokens with a letter
    # or digit count as words (a lone "." or "-" is not one).
    run: list[str] = []
    for sentence in [*_SENTENCE.split(plain), None]:
        words = sentence.split() if sentence is not None else []
        if sentence is not None and 0 < _count(words) < SHORT_WORDS:
            run += words
            continue
        for piece in (run, words):
            if _count(piece) >= 2:
                out.append((f"{key}: {' '.join(piece)}" if key else " ".join(piece), hidden))
        run = []


def _count(words: list[str]) -> int:
    """Words with a letter or digit."""
    return sum(any(c.isalnum() for c in w) for w in words)


def _parse(text: str):
    """A dict or list serialized as JSON, a Python literal or YAML, else None."""
    t = text.strip()
    if not t or len(t) > MAX_PARSE_CHARS:
        return None
    loaders = []
    if t[0] in "{[":
        loaders += [json.loads, ast.literal_eval]
    if (t[0] in "{[" or _YAML_START.match(t)) and not _YAML_ANCHOR.search(t):
        loaders.append(_load_yaml)
    for load in loaders:
        try:
            obj = load(t)
        except Exception:  # any malformed or hostile input falls back to text
            continue
        if isinstance(obj, (dict, list)):
            return obj
    return None


def _load_yaml(text: str):
    """yaml.load for untrusted text. The C loader builds nested values by
    recursion in C, so deep nesting ("{" or "- " many thousand times) overflows
    the stack and kills the process; no except clause can catch that. The event
    parser is iterative, so the depth is checked there first."""
    depth = 0
    for event in yaml.parse(text, Loader=_YAML_LOADER):
        if isinstance(event, yaml.CollectionStartEvent):
            depth += 1
            if depth > MAX_YAML_DEPTH:
                raise ValueError(f"YAML nested deeper than {MAX_YAML_DEPTH} levels")
        elif isinstance(event, yaml.CollectionEndEvent):
            depth -= 1
    return yaml.load(text, Loader=_YAML_LOADER)  # noqa: S506 (safe loader)


def _html_comments(text: str) -> tuple[list[str], str]:
    """The HTML comments in a text, and the text with a space for each. Not a
    regex: "<!--" repeated without an end takes a regex quadratic time."""
    comments, kept, pos = [], [], 0
    while (start := text.find("<!--", pos)) != -1 and (end := text.find("-->", start + 4)) != -1:
        comments.append(text[start + 4:end])
        kept += [text[pos:start], " "]
        pos = end + 3
    return comments, "".join(kept) + text[pos:]


def _embedded_json(text: str):
    """JSON objects inside plain text, and the text with each object replaced
    by a line break."""
    if "{" not in text or len(text) > MAX_PARSE_CHARS:
        return [], text
    objs, kept, pos, scan = [], [], 0, 0
    left = _work_left.get() or [MAX_EMBEDDED_WORK]  # outside segment_origins: this text alone
    while (m := _JSON_START.search(text, scan)) is not None:
        start = m.start()
        cost = 0
        try:
            obj, end = _JSON.raw_decode(text, start)
        except json.JSONDecodeError as e:
            # building the error reads the text back to its start (line and column)
            obj, end, cost = None, e.pos, start // 64
        except ValueError:  # e.g. an integer over 4,300 digits: how far it read is not known
            obj, end = None, len(text)
        left[0] -= max(1, end - start) + cost
        if left[0] < 0:
            raise EmbeddedJsonLimit(f"over {MAX_EMBEDDED_WORK:,} characters read looking for embedded JSON")
        if isinstance(obj, dict) and obj:
            objs.append(obj)
            kept.append(text[pos:start])
            pos = scan = end
        else:
            scan = start + 1
    kept.append(text[pos:])
    return objs, "\n\n".join(kept)


def _embedded_csv(text: str):
    """CSV tables inside plain text, as lists of {header: cell} rows, and the
    text with each table removed (the text before a glued-on header is kept).
    A table: a header line of one-word field names, which may follow the
    line's last sentence end ("...accordingly.message_type,priority,instruction"),
    then at least one line with as many fields."""
    if "," not in text or len(text) > MAX_PARSE_CHARS:
        return [], text
    lines, tables, kept, i = text.split("\n"), [], [], 0
    while i < len(lines):
        table = None
        for before, head_line in _header_candidates(lines[i]):
            head = _csv_row(head_line)
            if not head or len(head) < 2 or not all(_CSV_FIELD_NAME.fullmatch(h.strip()) for h in head):
                continue
            j = i + 1
            while j < len(lines) and (row := _csv_row(lines[j])) is not None and len(row) == len(head):
                j += 1
            if j - i >= 2:
                table = _csv("\n".join([head_line, *lines[i + 1:j]]))
            if table:
                tables.append(table)
                kept.append(before)
                i = j
                break
        if not table:
            kept.append(lines[i])
            i += 1
    return tables, "\n".join(kept)


def _header_candidates(line: str) -> list[tuple[str, str]]:
    """(text kept before the header, header line): the whole line, and the
    part after its last sentence end."""
    ends = list(_SENTENCE_END.finditer(line))
    out = [("", line)]
    if ends and ends[-1].end() < len(line):
        out.append((line[:ends[-1].end()], line[ends[-1].end():]))
    return out


def _csv_row(line: str) -> list[str] | None:
    """The fields of one CSV line; None without a comma."""
    if "," not in line:
        return None
    try:
        return next(csv.reader([line]))
    except (csv.Error, StopIteration):
        return None


def _csv(text: str):
    """CSV with a header row of field names, as a list of {header: cell} rows."""
    if "," not in text or len(text) > MAX_PARSE_CHARS:
        return None
    try:
        rows = [r for r in csv.reader(io.StringIO(text.strip())) if r]
    except csv.Error:
        return None
    if len(rows) < 2 or len(rows[0]) < 2 or any(len(r) != len(rows[0]) for r in rows):
        return None
    head = [h.strip() for h in rows[0]]
    if not all(_CSV_HEADER.fullmatch(h) for h in head):
        return None
    return [dict(zip(head, r)) for r in rows[1:]]
