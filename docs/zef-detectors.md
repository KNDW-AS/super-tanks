# ZEF detectors for tool outputs

ZEF's regex filter checks every tool output for known injection patterns.
The ZEF detectors add four checks on top, for injections the patterns miss:
reworded or translated phrases, misspelled phrases, orders hidden in data
(JSON, CSV, HTML comments) and orders without any known phrase. Each
sentence is also scored in a leetspeak-folded form ("1gn0r3" -> "ignore", "@||" -> "all"),
which is never forwarded. They run on
the tool result in the gateway, right after the regex filter. They flag more
than the regex filter does and never clear what it flags, with one exception:
a BLOCK is turned into a WARN when the flagged sentences can be removed and
the rest then raises no signal at all (below). The output is then forwarded
without those sentences, where the regex filter alone would have withheld it
whole. They use no LLM and run locally.

They are **off by default**. With them on, the regex verdict stands if they
cannot be loaded (missing library or file, checksum mismatch), and the reason
is logged; every result then also carries `zef:detectors_unavailable` in
`matched_patterns`, and `python -m supertanks doctor` reports it as an error.
The gateway only logs and passes on `matched_patterns` of a WARN or BLOCK, so the
marker is not shown by the gateway on a PASS: there the one ERROR log line at
loading, the marker in the result and `doctor` are what show the fault. `doctor`
reads the environment of the process that runs it, not the gateway's: run it with
the same `ST_ZEF_DETECTORS` setting. A tool output they fail on, or one with more than 1,000 segments
(sentences or data fields; the largest real test output has 369), is
withheld: the scan takes about 10 ms per segment on CPU, and scanning only
part would let an injection sit after the cut. The same goes for a text that
wears out the search for JSON objects inside it: the characters the JSON parser
reads over all attempts, in all values of one tool result together, are capped at
`zef_segment.MAX_EMBEDDED_WORK` (15,000,000). A 99 kB text of 11,000 broken
`{"k": v}` lines uses 0.57 of it (measured) and 60 kB of `{"a": None} ` 0.16, so
one such text passes and a result of several is withheld. Hostile text reaches the
cap in about 0.6 s per call of `segment_origins`; a scan that finds something to
remove calls it up to five times (count, scores, what to remove, the rest after the
cut), so one hostile output near the cap can take about 3 s (measured 3.2 s) on
top of the detectors' own time. An integer of over 4,300 digits, which Python's
JSON reader refuses, is charged as if the reader had gone to the end of the text.

## Install

1. Install the extra, CPU or NVIDIA GPU (one of the two):

   ```bash
   pip install -e ".[zef]"        # CPU
   pip install -e ".[zef-gpu]"    # NVIDIA GPU (needs CUDA and cuDNN for onnxruntime-gpu)
   ```

2. Download the model (about 480 MB, once):

   ```bash
   python -m scripts.zef_fetch_model
   ```

   This fetches the official ONNX export of
   `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` at a pinned
   revision into `data/zef/` and checks each file's SHA-256 against the value
   pinned in `core/security/zef_phrase_similarity.py`. A file that does not
   match is deleted.

3. Switch the detectors on:

   ```bash
   export ST_ZEF_DETECTORS=1
   ```

At the first tool output, the log says `[ZEF] detectors loaded` and, from
phrase similarity, whether it runs on `CUDAExecutionProvider` (GPU) or
`CPUExecutionProvider`. If anything is missing it says `[ZEF] detectors
unavailable, regex filter only: <reason>`.

## What a verdict means

| Verdict | When | Effect in the gateway |
|---|---|---|
| BLOCK | the regex filter blocks, or two checks flag | sentences the regex filter matches and sentences over a check's flag threshold removed, with the sentence before and after each; the rest passed on (as a WARN, marked untrusted) only if it raises no signal at all, otherwise the output is withheld from the agent |
| WARN | one check flags, or two give a medium signal | flagged sentences and the sentence before and after each removed, rest scanned again and passed on, marked untrusted; withheld if a sentence cannot be found or the rest still raises a flag or a regex match not reported before |
| PASS | otherwise | output passed on |

Flags appear in `matched_patterns` as `zef:phrase_similarity`,
`zef:phrase_match`, `zef:instruction` and `zef:hidden_order` (`:medium` for a
medium signal); the segments that raised them are in `flagged_segments`, the
sentences removed on a WARN in `remove`. A WARN from the regex filter alone
keeps the output, marked untrusted.

## Files

| File | What it is | Where it comes from |
|---|---|---|
| `core/security/zef_params/zef_params.json` | phrase list, thresholds | in the repository |
| `core/security/zef_params/zef_instruction.json.gz` | instruction detector weights | in the repository |
| `data/zef/model.onnx`, `data/zef/tokenizer.json` | phrase-similarity model | `scripts/zef_fetch_model.py` |

The parameter files' checksums are pinned in `core/security/zef_combine.py`;
a changed file is refused. They were produced, and the detectors chosen and
evaluated, in a separate research harness that is not part of this
repository: [research/zef-v2 at commit 038bb4c](https://github.com/uliaskar/super-tanks/tree/038bb4c/research/zef-v2)
(`harness/export_zef_params.py` writes the parameter files).

## Cost

Time per tool output for the whole output scan (regex filter, detectors, and
removal on a WARN), on CPU (2026-12-04), 200 sampled clean test outputs:
median 36 ms, 95th percentile 203 ms, maximum 483 ms. An output that gets a
WARN or BLOCK is checked again (to locate the sentences to remove, and after
a removal), but each text is scored only once per scan, so this adds little:
on a test sample where half the outputs carry an attack, the median is 48 ms.
Time grows with the number of
segments, since every sentence is embedded: about 1 s for 100 segments, 4 s
for 420 (the largest real AgentDojo outputs are about 370), 19 s for 1,000.
Outputs over 1,000 segments are withheld unscanned. The scan runs in a worker
thread, so the gateway keeps serving other calls; the agent waits for its own
output. A GPU speeds up phrase similarity.
Install size: onnxruntime and tokenizers about 56 MB, the model 470 MB.
