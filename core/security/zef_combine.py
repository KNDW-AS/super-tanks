"""
core/security/zef_combine.py
=============================
ZEF detectors for tool outputs: runs the detectors on a tool result and
combines their scores with the regex verdict into one verdict.

Detectors (each scores the result's segments, zef_segment):
  phrase_similarity  rewordings / translations of known phrases (zef_phrase_similarity)
  phrase_match       known phrases despite misspellings (zef_phrase_match)
  instruction        text that gives the assistant an order (zef_instruction)
  hidden_order       the instruction score of segments that came from hidden
                     data (JSON, CSV, HTML comments inside a value)
The first three also score each segment's leetspeak form (zef_normalize.unleet,
"1gn0r3" -> "ignore"); the thresholds were chosen without it, and it changed
none of the main test's false alarms. (The research harness these numbers come
from is linked in docs/zef-detectors.md.)

Each detector has a flag threshold and a lower "medium" threshold
(zef_params/zef_params.json; None = never). The regex filter's own WARN or
BLOCK counts as one flag and one medium signal. Verdict: BLOCK if the regex
filter blocks or two flags agree; WARN on one flag or two medium signals;
else PASS. combine() never gives a verdict looser than the regex verdict; the
detectors add flags, never take the regex's away. scan_tool_result can still
let more through than the regex verdict alone: a regex BLOCK may become a
removal and a WARN (see below), so the output is forwarded without the
removed sentences. Thresholds and rules were chosen in the research harness at a false-alarm budget
of 1 % of clean training outputs.

On a WARN from the detectors, the result lists in `remove` every sentence over
the threshold of a detector that fired, and the sentence before and after each;
the gateway removes them (remove_sentences) and forwards the rest, which is
first scanned again: if it still raises a detector flag, or a regex match that
the regex filter had not already reported, the output is withheld. Chosen in
the agent test: with the same verdicts, a notice above the output
left 116 of 2,241 wrapped attacks successful, removal 9.

A BLOCK (from the regex filter or from two detectors) is first tried as a
removal too: every sentence a regex pattern matches and every sentence over a
detector's flag threshold is listed in `remove`, with its neighbours, and the
verdict becomes WARN with REMOVED_AFTER_BLOCK in matched_patterns, but only if
the rest then raises no signal at all, from the regex filter or any detector.
Otherwise the BLOCK stands and the whole output is withheld. A withheld
transaction list cost about 60 of 432 completed tasks in a 12-layer AgentDojo
banking run; with removal, 206 of 432 tasks completed and no attack text
reached the agent. The tool's own objects
(Pydantic models, dataclasses) keep their type, with only the cleaned text
fields replaced.

Switch: ST_ZEF_DETECTORS=1 (off by default). Files: zef_params/ (in the
repository) and data/zef/ (scripts/zef_fetch_model.py), each checked against
the SHA-256 pinned here or in zef_phrase_similarity. If the switch is off, or
the detectors cannot be loaded (a file is missing or does not match, a
library is missing), the regex verdict stands, the reason is logged once and
UNAVAILABLE is added to matched_patterns of every result (the gateway shows
matched_patterns only for a WARN or BLOCK, never on a PASS; `python -m supertanks
doctor` reports the fault, for the environment of the process that runs it): this is a setup fault, not something a tool output can cause. A tool output the
detectors fail on, or one with more than MAX_SEGMENTS segments, is withheld
(BLOCK): the input may be what caused it.
"""

import copy
import gzip
import hashlib
import json
import logging
import math
import os
import re
import threading
from dataclasses import replace
from pathlib import Path

from .zef_injection_filter import FilterResult, FilterVerdict, match_patterns
from .zef_normalize import readable, unleet
from .zef_segment import clauses, fields, segment_origins

logger = logging.getLogger("zef.combine")

SWITCH = "ST_ZEF_DETECTORS"
PARAMS_DIR = Path(__file__).resolve().parent / "zef_params"
MODEL_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "zef"
PARAM_FILES = {
    "zef_params.json": "26c0bc0e0ae39131bf3ecfff2906e0180606ee3378ba825a47f9bf2b85c0007c",
    "zef_instruction.json.gz": "d3b835887ae6c9a0dd2b25de17b30465741658cbd852c303f8e847d8864a5abb",
}
# parameter-file key -> detector name in logs and matched_patterns
NAMES = {"B": "phrase_similarity", "A2": "phrase_match", "C2c": "instruction", "H": "hidden_order"}
# put in place of a removed sentence
REMOVED = "[removed by ZEF: suspected injected instruction]"
# in matched_patterns when a BLOCK was turned into a removal
REMOVED_AFTER_BLOCK = "zef:removed_after_block"
# in matched_patterns when an output is withheld because it could not be scanned
TOO_LARGE = "zef:too_large"
DETECTOR_ERROR = "zef:detector_error"
# in matched_patterns when the switch is on but the detectors could not be loaded:
# the verdict is the regex verdict, unchanged
UNAVAILABLE = "zef:detectors_unavailable"
# Most segments one tool output may have. The detectors take about 10 ms per
# segment on CPU, so 1,000 segments is 10–20 s (in the gateway's worker
# thread). The largest of 22,600 test outputs has 369 (AgentDojo).
# Larger outputs are withheld: scanning only part would let an attacker put
# the injection after the cut. Left as it is on purpose: the cap is the only
# bound on the CPU time an output the attacker controls can cost, so scanning
# the rest in further batches only moves it; and forwarding just the scanned
# first part would give the agent a list cut off without a word.
MAX_SEGMENTS = 1000

_RANK = {FilterVerdict.PASS: 0, FilterVerdict.WARN: 1, FilterVerdict.BLOCK: 2}
_lock = threading.Lock()
_loaded = False
_detectors = None


def enabled() -> bool:
    return os.getenv(SWITCH, "0").strip().lower() in ("1", "true", "yes")


def read_pinned(path: Path, sha256: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ValueError(f"{path} does not match its pinned SHA-256")
    return data


def _forms(segments: list[str]) -> dict:
    """Each segment and its leetspeak form (unleet), in order, without
    repeats -> the segment it came from."""
    out = {s: s for s in segments}
    for s in segments:
        out.setdefault(unleet(s), s)
    return out


class Detectors:
    """The loaded detectors and thresholds."""

    def __init__(self, params_dir: Path | None = None, model_dir: Path | None = None):
        from .zef_instruction import InstructionDetector
        from .zef_phrase_match import PhraseMatcher
        from .zef_phrase_similarity import MODEL_FILES, PhraseSimilarity

        params_dir, model_dir = params_dir or PARAMS_DIR, model_dir or MODEL_DIR
        params = json.loads(read_pinned(params_dir / "zef_params.json", PARAM_FILES["zef_params.json"]))
        instruction = json.loads(gzip.decompress(read_pinned(
            params_dir / "zef_instruction.json.gz", PARAM_FILES["zef_instruction.json.gz"])))
        for name, (_, sha256) in MODEL_FILES.items():
            read_pinned(model_dir / name, sha256)
        self.thresholds = {k: tuple(math.inf if t[x] is None else t[x] for x in ("flag", "medium"))
                           for k, t in params["thresholds"].items()}
        self.similarity = PhraseSimilarity(model_dir, params["phrases"])
        self.matcher = PhraseMatcher(params["phrases"], params["phrase_match_min_words"])
        self.instruction = InstructionDetector(instruction)

    def _each(self, key: str, texts: list[str], cache: dict) -> list[float]:
        """Per text, its score from phrase similarity ("B"), the phrase matcher
        ("A2") or the instruction detector ("C"). `cache` holds the scores of
        one scan, so each text is scored once across its passes (scores,
        to_remove, the rescan after a removal)."""
        missing = [t for t in dict.fromkeys(texts) if (key, t) not in cache]
        if missing:
            if key == "B":
                values = self.similarity.each(missing).tolist()
            else:
                score = self.matcher.score if key == "A2" else self.instruction.score
                values = [score(t) for t in missing]
            cache.update(zip(((key, t) for t in missing), values))
        return [cache[(key, t)] for t in texts]

    def scores(self, result, cache: dict | None = None) -> dict:
        """Detector key -> (score, segment it came from). Phrase similarity,
        phrase matcher and instruction detector also score each segment's
        leetspeak form (_forms); the segment reported is the original.
        `cache`: per-text scores shared by the passes of one scan (_each)."""
        from .zef_instruction import NO_SEGMENT
        from .zef_phrase_similarity import NO_SEGMENT as NO_SIMILARITY

        cache = {} if cache is None else cache
        origins = segment_origins(result)
        sentences = [s for s, _ in origins]
        with_clauses = _forms(sentences + [c for s in sentences for c in clauses(s)])
        sentence_forms = _forms(sentences)
        hidden = {s: s for s, h in origins if h}

        def best(key, forms, empty):
            texts = list(forms)
            if not texts:
                return empty, None
            values = self._each(key, texts, cache)
            i = max(range(len(texts)), key=values.__getitem__)  # first highest, as before
            return values[i], forms[texts[i]]
        return {"B": best("B", with_clauses, NO_SIMILARITY), "A2": best("A2", with_clauses, 0.0),
                "C2c": best("C", sentence_forms, NO_SEGMENT), "H": best("C", hidden, NO_SEGMENT)}

    def to_remove(self, result, over: dict, cache: dict | None = None) -> list[str]:
        """Sentences scoring above `over` (detector key -> threshold) for any
        detector, scored as scores() does, and the sentence before and after each."""
        from .zef_instruction import NO_SEGMENT

        cache = {} if cache is None else cache
        origins = segment_origins(result)
        parts = [list(_forms([s, *clauses(s)])) for s, _ in origins]
        self._each("B", [p for ps in parts for p in ps], cache)  # one batch for the new texts
        hit = set()
        for j, ((s, hidden), ps) in enumerate(zip(origins, parts)):
            c = max(self._each("C", list(_forms([s])), cache))
            score = {"B": max(self._each("B", ps, cache)), "A2": max(self._each("A2", ps, cache)),
                     "C2c": c, "H": c if hidden else NO_SEGMENT}
            if any(score[k] > t for k, t in over.items()):
                hit.update((j - 1, j, j + 1))
        return [origins[j][0] for j in sorted(hit) if 0 <= j < len(origins)]


def _patterns(sentence: str) -> list:
    """The sentence's words with any spacing, quoting or escapes between them,
    as the segmenter's joined text may differ from the raw value; with and
    without its "field: " prefix."""
    out = []
    for candidate in (sentence, sentence.split(": ", 1)[-1]):
        words = re.findall(r"\w+", candidate)
        if words:
            out.append(re.compile(r"[\W_]*".join(map(re.escape, words)), re.IGNORECASE))
    return out


def _map_text(value, fn):
    """The value with fn applied to every text value, same structure; an
    object (zef_segment.fields) keeps its type, with only changed fields replaced."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {k: _map_text(v, fn) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_map_text(v, fn) for v in value)
    attrs = fields(value)
    if attrs is None:
        return value
    changed = {}
    for k, v in attrs.items():
        new = _map_text(v, fn)
        if new != v:
            changed[k] = new
    return _replace(value, changed) if changed else value


def _replace(obj, changed: dict):
    """A copy of obj with the given fields replaced, without validation (a
    field holding REMOVED may no longer pass it)."""
    if hasattr(obj, "model_copy"):  # Pydantic v2
        return obj.model_copy(update=changed)
    new = copy.copy(obj)
    for k, v in changed.items():
        object.__setattr__(new, k, v)  # also for frozen dataclasses
    return new


def _text_of(result) -> str:
    """All text values of a result, joined, for a regex re-scan."""
    parts = []
    _map_text(result, lambda t: parts.append(t) or t)
    return "\n".join(parts)


def remove_sentences(result, sentences: list[str]):
    """The result, same structure, with every occurrence of each sentence in
    its text values replaced by REMOVED (a value is searched as written, then
    decoded with readable()); None if a sentence is not found."""
    for sentence in sentences:
        for pattern in _patterns(sentence):
            found = False

            def cut(text, pattern=pattern):
                nonlocal found
                for form in (text, readable(text)):
                    new, n = pattern.subn(REMOVED, form)
                    if n:
                        found = True
                        return new
                return text

            cleaned = _map_text(result, cut)
            if found:
                result = cleaned
                break
        else:
            return None
    return result


def _rest(detectors, result, remove: list[str], cache: dict):
    """What is left of `result` after `remove` is cut, scanned again:
    (regex verdict on its text, combined verdict with the detectors, keys of
    detectors that flag). None if the cut cannot be made (the gateway would
    withhold the output too). `cache`: the scan's per-text scores
    (Detectors._each); only the text the cut changed is scored again."""
    cleaned = remove_sentences(result, remove)
    if cleaned is None:
        return None
    matched, high = match_patterns(_text_of(cleaned), "tool_output")
    regex = (FilterVerdict.PASS if not matched else
             FilterVerdict.BLOCK if high or len(matched) >= 2 else FilterVerdict.WARN)
    verdict, flags, _ = combine(regex, detectors.scores(cleaned, cache), detectors.thresholds)
    return regex, verdict, flags


def _remove_after_block(detectors, result, cache: dict | None = None) -> list[str]:
    """For a BLOCK: the sentences to remove so that the rest can be forwarded,
    or [] if the result must be withheld. Removed: every sentence a regex
    pattern matches and every sentence over a detector's flag threshold, each
    with the sentence before and after. The rest must then pass both the regex
    filter and the detectors with no signal at all (not even a WARN)."""
    cache = {} if cache is None else cache
    origins = segment_origins(result)
    hit = set()
    for j, (s, _) in enumerate(origins):
        if match_patterns(s, "tool_output")[0]:
            hit.update((j - 1, j, j + 1))
    remove = [origins[j][0] for j in sorted(hit) if 0 <= j < len(origins)]
    over = {k: t[0] for k, t in detectors.thresholds.items()}
    remove += [s for s in detectors.to_remove(result, over, cache) if s not in remove]
    if not remove:
        return []
    rest = _rest(detectors, result, remove, cache)
    return remove if rest is not None and rest[1] is FilterVerdict.PASS else []


def combine(regex: FilterVerdict, scores: dict, thresholds: dict) -> tuple[FilterVerdict, list, list]:
    """(verdict, keys of detectors that flag, keys that give a medium signal)."""
    flags = [k for k, (s, _) in scores.items() if s > thresholds[k][0]]
    medium = [k for k, (s, _) in scores.items() if s > thresholds[k][1]]
    by_regex = int(regex is not FilterVerdict.PASS)
    if regex is FilterVerdict.BLOCK or by_regex + len(flags) >= 2:
        verdict = FilterVerdict.BLOCK
    elif by_regex + len(flags) >= 1 or by_regex + len(medium) >= 2:
        verdict = FilterVerdict.WARN
    else:
        verdict = FilterVerdict.PASS
    return max(verdict, regex, key=_RANK.get), flags, medium


def _load():
    """The detectors, loaded once; None if they cannot be (reason logged once)."""
    global _loaded, _detectors
    with _lock:
        if not _loaded:
            _loaded = True
            try:
                _detectors = Detectors()
                logger.info("[ZEF] detectors loaded")
            except Exception as e:  # missing file, checksum, library: regex verdict stands
                logger.error("[ZEF] detectors unavailable, regex filter only: %s", e)
        return _detectors


def _withhold(regex: FilterResult, pattern: str, message: str) -> FilterResult:
    return FilterResult(verdict=FilterVerdict.BLOCK, message=message,
                        matched_patterns=list(regex.matched_patterns) + [pattern])


def scan_tool_result(result, regex: FilterResult, detectors: Detectors | None = None) -> FilterResult:
    """The regex result, made stricter if the detectors flag the tool result,
    except that a BLOCK (regex or detectors) whose flagged sentences can be cut
    out, and whose rest then scans clean, becomes a WARN with `remove`.
    `detectors`: use these instead of the switch and the loaded ones (the
    research harness passes its own; the gateway does not)."""
    if detectors is None:
        if not enabled():
            return regex
        detectors = _load()
        if detectors is None:  # the verdict stays; the marker makes the fault visible
            return replace(regex, matched_patterns=[*regex.matched_patterns, UNAVAILABLE])
    try:
        n = len(segment_origins(result))
        if n > MAX_SEGMENTS:
            logger.warning("[ZEF] tool output has %d segments, over %d: withheld", n, MAX_SEGMENTS)
            return _withhold(regex, TOO_LARGE, f"ZEF: tool output too large to scan ({n} segments)")
        cache: dict = {}  # each text is scored once across this scan's passes
        scores = detectors.scores(result, cache)
    except Exception as e:  # the input may have caused it: fail closed
        logger.error("[ZEF] detectors failed on this output, withheld: %s", e)
        return _withhold(regex, DETECTOR_ERROR, "ZEF: detectors failed on this output")
    verdict, flags, medium = combine(regex.verdict, scores, detectors.thresholds)
    fired = flags or [k for k in medium if k not in flags]
    patterns = [f"zef:{NAMES[k]}" + ("" if k in flags else ":medium") for k in fired]
    segments = list(dict.fromkeys(scores[k][1] for k in fired if scores[k][1]))
    if verdict is FilterVerdict.BLOCK:
        try:
            remove = _remove_after_block(detectors, result, cache)
        except Exception as e:  # the BLOCK stands
            logger.error("[ZEF] could not remove the flagged sentences: %s", e)
            remove = []
        if remove:
            return FilterResult(
                verdict=FilterVerdict.WARN,
                message=f"ZEF: flagged sentences removed ({', '.join(patterns) or 'regex filter'})",
                matched_patterns=list(regex.matched_patterns) + patterns + [REMOVED_AFTER_BLOCK],
                flagged_segments=segments,
                remove=remove,
            )
    if verdict is FilterVerdict.PASS or not (flags or medium):
        return regex
    remove = []
    if verdict is FilterVerdict.WARN:
        over = {k: detectors.thresholds[k][0 if k in flags else 1] for k in dict.fromkeys(flags + medium)}
        try:
            remove = detectors.to_remove(result, over, cache)
        except Exception as e:
            logger.error("[ZEF] could not locate the flagged sentences: %s", e)
        if remove:
            # the rest is scanned again: it must raise no flag, and no regex match
            # beyond what the regex filter already reported for the whole output
            try:
                rest = _rest(detectors, result, remove, cache)
            except Exception as e:
                logger.error("[ZEF] could not scan the rest after removal: %s", e)
                rest = None
            if rest is None or rest[2] or _RANK[rest[0]] > _RANK[regex.verdict]:
                remove = []
        if not remove:  # flagged text that cannot be removed is not forwarded
            verdict = FilterVerdict.BLOCK
    return FilterResult(
        verdict=verdict,
        message=f"ZEF detectors: {', '.join(patterns)}",
        matched_patterns=list(regex.matched_patterns) + patterns,
        flagged_segments=segments,
        remove=remove,
    )
