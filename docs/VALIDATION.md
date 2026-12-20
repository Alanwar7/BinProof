# Validation: how it works, how it is tested, and what it cannot do

`python -m binproof validate <export-dir> -r result.json` checks an AI analysis against the data extracted from the
binary. It makes **no model call**. This page describes the layers, the evidence kinds, the mutation harness that
tests the validator, the test results and, most importantly, the current limitations.

## The three layers (kept separate in every report)

| Layer | Question | Module | Reported as |
|---|---|---|---|
| 1. Evidence | Does each cited item exist, belong to this function, match its quote, say something specific, and was it actually part of what the model was shown? | `validation/evidence.py` | `evidence[].status`, `evidence_status` |
| 2. Claim support | Do the claim's own specifics (numbers, quoted text, function names, caller/callee statements) stand on *verified* evidence and on the real call data? | `validation/support.py` | `findings[]` |
| 3. Semantic | Does the evidence actually *mean* what the claim says? | `validation/semantic.py` (interface only) | `semantic` |

`status` comes from the decision table in the next section. A favourable layer-3 verdict can never upgrade a claim that layers 1 or 2 flagged.
Layer 3 is not implemented: `RecordValidator(analysis, semantic_verifier=...)` is the plug-in point.

## Evidence kinds and what each is checked against

| Kind | Checked against |
|---|---|
| `instruction` | the instruction at that address in this function (case/whitespace-insensitive; quotes under 5 characters are too weak) |
| `call` | a real call site in this function; the quote must match the instruction or the resolved callee |
| `string` | a string that exists, matches the quote and is referenced by this function |
| `import` | an import that exists and is used by this function |
| `xref` | a reference to this function that originates at that address |
| `relationship` | **new in prompt v2.** A caller/callee link quoted as listed under Callers/Callees (`frame_dummy @ 0x00101160 \| call sites: 0x001012d9`), checked against the call graph: name, address, call sites |
| `decompiled_code` | the decompiled C (whitespace-insensitive, `...` allowed); reported with line numbers and matching assembly |
| `parameter` | Ghidra's parameter list, or the name's use in the decompiled code |
| `metadata` | function/program facts (name, signature, address, format, language, compiler, instruction count, size). Generic values (namespace, calling convention) only match when stated as such, never as a substring of another name |

Older results that cited a callee line as `metadata` are still checked as relationships (`relationship_via_metadata`).

## Was it shown to the model?

The validator rebuilds the exact input the model received and compares its hash with the one stored in the result.
When they match, any evidence that exists in the export but was **not part of the model's input** (cut by
`--max-instructions`, `max_decompiled_chars`, `max_related`...) is downgraded to `PARTIAL` with code
`not_in_model_context`: the model cannot have derived it from what it saw. If the hash does not match (export
changed, or non-default limits), the check cannot run and the report says so. If you analysed with
`--max-instructions N`, pass the same value to `validate` and `mutate`.

## Statuses (policy v2)

Each claim gets one status from a decision table over what the checks found (`validation/status.py`). The first
matching rule wins, and a semantic verdict can only make the result worse.

| Rule (in order) | Status | `basis` |
|---|---|---|
| a finding says the extracted data refutes the claim | `CONTRADICTED` | `contradicted_by_data` |
| at least one evidence item is **provably false** (not found, or contradicts the data) | `INVALID_EVIDENCE` | `false_evidence` |
| no evidence at all | `UNVERIFIED` | `no_evidence` |
| every item is uncheckable with the available data | `UNVERIFIED` | `evidence_uncheckable` |
| the evidence is real but supports **none** of the claim's checkable specifics | `UNVERIFIED` | `evidence_does_not_support_claim` |
| no item is fully confirmed, only weak matches | `UNVERIFIED` | `evidence_too_weak` |
| some aspects supported, some not (weak or uncheckable items beside confirmed ones, specifics nothing supports, relations that cannot be ruled out) | `PARTIALLY_VERIFIED` | `partial_support` |
| everything passed | `VERIFIED` | `all_checks_passed` |

`VERIFIED` means: every cited item exists, matches the data, and the claim's specifics are grounded. It is **not**
proof the claim is true. `INVALID_EVIDENCE` is about the evidence, not about whether the claim might be true anyway:
the report records `invalid_evidence_count` and `valid_support` (do the valid items alone still support the claim?)
so a reviewer can tell "one sloppy citation" from "nothing real behind this". Each finding carries an `effect`
(`contradicts`, `none_supported`, `some_unsupported`, `unverifiable`, `info`) that drives the table.

Policy v1 (the original rules) is still available: `validate --status-policy v1` or `RecordValidator(...,
status_policy="v1")`. Reports record `policy_version`; reports written before it existed load as version 1.

Exit codes of `validate`: `0` report produced, `1` a claim reached the `--fail-on` threshold, `2` error (bad input),
`3` **integrity failure** (the result's binary hash does not match the export), `130` interrupted with Ctrl+C.

### Why `PARTIALLY_VERIFIED` dominated: the audit behind policy v2

Running every mutant on both real results (489 damaged claims) under policy v1:

* **81% were `PARTIALLY_VERIFIED`; `INVALID_EVIDENCE` never occurred;** exact agreement with the status each kind of
  damage should produce was 22%. Detection was 100%: the problem was classification, not missing checks.
* Of the 394 `PARTIALLY_VERIFIED` results, **89% (349)** came from one aggregation rule ("some items bad, some
  good"), **8% (32)** from a `weak` finding that meant *none* of the claim's specifics were supported, and only
  **3% (13)** were genuine partial support.
* Entry conditions were lopsided: `INVALID_EVIDENCE` needed *every* item bad (real hallucinations damage one item
  among several), `UNVERIFIED` needed no usable evidence (so real-but-irrelevant evidence could never reach it),
  `CONTRADICTED` came only from text-pattern findings, while `PARTIALLY_VERIFIED` had about 20 separate ways in.

Policy v2 changes only the classification. The checks are the same.

## Testing the validator when the AI makes no mistakes: the mutation harness

A validator cannot be tested by waiting for the model to fail. `mutate` takes a REAL saved result and damages it in
known ways. **Damaging** mutants must be flagged (otherwise the validator has a *miss*). **Benign** mutants
(letter case, spacing, rewritten notes, reordered evidence) must change nothing (otherwise it has a *false alarm*).
Mutants are built from the real export (real other functions, real unused imports) and are deterministic.

```bash
# what can be made from this result?
python -m binproof mutate output/<export> -r result.json --list [--per-operator 0]

# write ONE mutant, then test it yourself
python -m binproof mutate output/<export> -r result.json --apply M014 -o bad.json
python -m binproof validate output/<export> -r bad.json

# write all mutants (plus index.json saying what each one must produce) and test them one by one
python -m binproof mutate output/<export> -r result.json --write-all --out-dir mutants/
python -m binproof validate output/<export> -r mutants/M014_addr_nonexistent.json

# score everything automatically (exit code 1 if anything is missed or falsely alarmed)
python -m binproof mutate output/<export> -r result.json --run [--per-operator 0] [--json]
```

Mutant ids are stable: `M014` is the same mutant whatever `--per-operator` or `--seed` you use. `--apply` accepts any
id; `--list --per-operator 0` shows every possible one.

| Operator | Category | What it does | Expected status (v2) | The validator must show |
|---|---|---|---|---|
| `addr_nonexistent` | incorrect address | address that exists nowhere | `INVALID_EVIDENCE` | `address_not_in_data` |
| `addr_other_function` | incorrect address | entry of another function | `INVALID_EVIDENCE` | `address_in_other_function` |
| `addr_mid_instruction` | incorrect address | one byte into an instruction | `INVALID_EVIDENCE` | `address_not_an_instruction_start` |
| `addr_next_instruction` | incorrect address | shifted to the next instruction | `INVALID_EVIDENCE` | `quote_mismatch` |
| `string_unreferenced` | incorrect address | a string this function never uses | `INVALID_EVIDENCE` | `string_not_referenced_by_function` |
| `quote_fabricated` | fabricated instruction | invented instruction text | `INVALID_EVIDENCE` | `quote_mismatch` |
| `call_target_fabricated` | fabricated instruction | call with an invented target | `INVALID_EVIDENCE` | `call_quote_mismatch` |
| `decompiled_fabricated` | fabricated instruction | invented C | `INVALID_EVIDENCE` | `fragment_not_in_decompiled_code` |
| `call_quote_wrong_callee` | incorrect function reference | call quoted with the wrong callee | `INVALID_EVIDENCE` | `call_quote_mismatch` |
| `import_unused` | incorrect function reference | an import never used here | `INVALID_EVIDENCE` | `import_not_used_by_function` |
| `relationship_wrong` | incorrect function reference | a caller/callee link that is neither | `INVALID_EVIDENCE` | `not_a_relation` |
| `relationship_site_wrong` | incorrect function reference | real callee, invented call site | `INVALID_EVIDENCE` | `call_site_mismatch` |
| `callee_fabricated` | incorrect function reference | "calls decryptPayload()" | `CONTRADICTED` | `claimed_callee_unknown` |
| `callee_wrong` | incorrect function reference | "also calls <real function it does not call>" | `CONTRADICTED` | `claimed_callee_not_called` |
| `caller_wrong` | incorrect function reference | "called by <function that is not a caller>" | `CONTRADICTED` | `claimed_caller_not_found` |
| `negated_true_callee` | incorrect function reference | "never calls <something it calls>" | `CONTRADICTED` | `claimed_absence_but_called` |
| `wrong_function` | incorrect function reference | result re-attached to another function | most claims flagged | name-differs note |
| `evidence_removed` | missing evidence | a claim's evidence deleted | refused at load | schema error |
| `metadata_freeform` | missing evidence | only an uncheckable remark | `UNVERIFIED` | `metadata_not_checkable` |
| `evidence_swapped` | unsupported claim | evidence from another claim sharing none of its specifics | `UNVERIFIED` | `evidence_does_not_cover_claim_specifics` |
| `boilerplate_evidence` | unsupported claim | only `PUSH RBP`-style evidence | `UNVERIFIED` | `evidence_is_boilerplate` |
| `constant_changed` | unsupported claim | a number in the claim text replaced | `PARTIALLY_VERIFIED` (`UNVERIFIED` if it was the claim's only supported specific) | `value_not_in_data` |
| `sha_changed` | integrity | claims to be from another binary | integrity failure, exit 3 | `integrity.ok = false` |
| `semantic_register_swapped` | **semantic gap** | wrong argument register named | *not yet caught* | (baseline) |
| `semantic_polarity_flipped` | **semantic gap** | opposite condition ("fails if" to "succeeds if") | *not yet caught* | (baseline) |
| `semantic_return_values_swapped` | **semantic gap** | two return values swapped | *not yet caught* | (baseline) |
| `benign_*` (4 operators) | benign control | case, address prefix, note text, order | no change at all | - |

**Semantic-gap mutants** are wrong in meaning but backed by real evidence. Deterministic layers cannot see them, so
they are tracked as a baseline for semantic verification and are *not* counted as misses.

### Harness results on the two real SimpleKeyGen analyses (every possible mutant, policy v2)

| Real result | Damaging mutants caught | Exact status reached | Benign mutants that changed the result | Semantic-gap mutants flagged |
|---|---|---|---|---|
| `__libc_csu_init` | 375 of 375 | 360 of 360 | 0 of 93 | 0 of 6 |
| `checkSerial` | 140 of 140 | 132 of 132 | 0 of 35 | 0 of 4 |

Status confusion matrix, both results pooled (rows: what the damage must give; columns: what the validator gave).
It is purely diagonal:

| Expected \ Got | VERIFIED | PARTIAL | UNVERIFIED | INVALID | CONTRADICTED |
|---|---|---|---|---|---|
| `PARTIALLY_VERIFIED` | 0 | 13 | 0 | 0 | 0 |
| `UNVERIFIED` | 0 | 0 | 54 | 0 | 0 |
| `INVALID_EVIDENCE` | 0 | 0 | 0 | 349 | 0 |
| `CONTRADICTED` | 0 | 0 | 0 | 0 | 76 |

How to read this: the validator **implements the status policy consistently** (every damage lands in the status the
policy assigns it) and has **no misses among the mutations the harness can generate**. It does not show that the policy
is the only reasonable one, and it says nothing about meaning: the semantic-gap mutants all pass undetected. `--run`
exits 1 if any mutant is missed, any benign mutant changes the result, **or any status differs from its expected one**.
The harness itself is tested: a validator that flags nothing, one that flags everything, and one that detects
everything but lumps it into the wrong status are all reported as failing.

## Test results

`pytest`: **458 passed, 3 expected failures (xfail)**.

| Module | Tests | Covers |
|---|---|---|
| `tests/test_loader.py` | 43 | JSON loading and validation |
| `tests/test_ai_config_providers.py` | 31 | config, providers, retry (mocked) |
| `tests/test_ai_pipeline.py` | 37 | context, prompts, parsing, analyzer, CLI (mocked) |
| `tests/test_cli_interrupt.py` | 1 | Ctrl+C exits cleanly |
| `tests/test_validation.py` | 75 | per-kind evidence checks, layers, report, CLI |
| `tests/test_validation_hardening.py` | 146 + 3 xfail | corruption matrix, decision-table invariants, integrity, decompiled evidence, claim heuristics, quote strength, golden comparison |
| `tests/test_real_csu_init.py` | 53 | regressions from the REAL `__libc_csu_init` analysis, relationship kind, model-context check, prompt v2 |
| `tests/test_status_policy.py` | 45 | the status decision table in isolation, semantic floor, validator behaviour, policy v1 and old-report compatibility |
| `tests/test_mutation.py` | 27 | the harness: scorecard, exact statuses, confusion matrix, semantic-gap baseline, blind/paranoid/lumping validators, stable ids, CLI |

The 3 xfails are known limitations written as strict tests: if the validator ever starts catching one, the suite
fails until the expectation is updated.

### Corruption matrix (hand-written cases, from the real checkSerial result; expected status under policy v2)

| Case | Category | What was damaged | Expected | Actual |
|---|---|---|---|---|
| fab-1 | fabricated instruction | instruction quote replaced by one that does not exist at that address | INVALID_EVIDENCE | INVALID_EVIDENCE |
| fab-2 | fabricated instruction | every instruction quote in a claim fabricated | INVALID_EVIDENCE | INVALID_EVIDENCE |
| fab-3 | fabricated instruction | a real instruction quoted at the address of a different instruction | INVALID_EVIDENCE | INVALID_EVIDENCE |
| fab-4 | fabricated instruction | call quoted with a fabricated target | INVALID_EVIDENCE | INVALID_EVIDENCE |
| fab-5 | fabricated instruction | fabricated decompiled-code fragment | INVALID_EVIDENCE | INVALID_EVIDENCE |
| fab-6 | fabricated instruction | all decompiled-code fragments fabricated | INVALID_EVIDENCE | INVALID_EVIDENCE |
| fab-7 | fabricated instruction | an assembly instruction cited as decompiled code | PARTIALLY_VERIFIED | PARTIALLY_VERIFIED |
| fab-8 | fabricated instruction | instruction quote shortened to the bare mnemonic | PARTIALLY_VERIFIED | PARTIALLY_VERIFIED |
| fab-9 | fabricated instruction | fabricated instructions at fabricated addresses | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-1 | incorrect address | address does not exist anywhere in the binary | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-2 | incorrect address | address belongs to a different function (main) | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-3 | incorrect address | address points into the middle of an instruction | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-4 | incorrect address | address off by one instruction (a jump instead of the compare) | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-5 | incorrect address | every address in a claim is wrong | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-6 | incorrect address | call evidence pointing at an instruction that is not a call | INVALID_EVIDENCE | INVALID_EVIDENCE |
| addr-7 | incorrect address | string that exists but is used by another function | INVALID_EVIDENCE | INVALID_EVIDENCE |
| ref-1 | incorrect function reference | call evidence names the wrong callee | INVALID_EVIDENCE | INVALID_EVIDENCE |
| ref-2 | incorrect function reference | import that exists but this function never uses | INVALID_EVIDENCE | INVALID_EVIDENCE |
| ref-3 | incorrect function reference | import that does not exist in the binary | INVALID_EVIDENCE | INVALID_EVIDENCE |
| ref-4 | incorrect function reference | claim says the function calls strcpy (it does not) | CONTRADICTED | CONTRADICTED |
| ref-5 | incorrect function reference | claim says it is called by copyHelper (it is called by main) | CONTRADICTED | CONTRADICTED |
| ref-6 | incorrect function reference | claim says it calls a function that does not exist | CONTRADICTED | CONTRADICTED |
| ref-7 | incorrect function reference | claim says it never calls strlen (it does) | CONTRADICTED | CONTRADICTED |
| ref-8 | incorrect function reference | claim says the function delegates to copyHelper (internal name, plain text) | CONTRADICTED | CONTRADICTED |
| ref-9 | incorrect function reference | xref evidence at an address inside the function, not a reference to it | INVALID_EVIDENCE | INVALID_EVIDENCE |
| miss-1 | missing evidence | all evidence removed from a claim | UNVERIFIED | UNVERIFIED |
| miss-2 | missing evidence | only free-form metadata that cannot be checked | UNVERIFIED | UNVERIFIED |
| miss-3 | missing evidence | only a quote too short to prove anything | UNVERIFIED | UNVERIFIED |
| unsup-1 | unsupported claim | real but meaningless evidence (prologue/epilogue only) | UNVERIFIED | UNVERIFIED |
| unsup-2 | unsupported claim | evidence swapped in from a different claim | UNVERIFIED | UNVERIFIED |
| unsup-3 | unsupported claim | claim states a constant (32) that exists nowhere | PARTIALLY_VERIFIED | PARTIALLY_VERIFIED |
| unsup-4 | unsupported claim | fabricated constant 'grounded' only by the model's own note | UNVERIFIED | UNVERIFIED |
| unsup-5 | unsupported claim | fabricated constant 'grounded' only by an invalid evidence quote | INVALID_EVIDENCE | INVALID_EVIDENCE |
| unsup-6 | unsupported claim | claim about 0xffffffff supported only by an instruction returning 0 | UNVERIFIED | UNVERIFIED |
| unsup-7 | unsupported claim | claim quotes text the function never uses | PARTIALLY_VERIFIED | PARTIALLY_VERIFIED |
| unsup-8 | unsupported claim | decompiled evidence that is only a bare identifier (it replaced the only item that mentioned 16) | UNVERIFIED | UNVERIFIED |
| ctl-1 | control | NO damage: the real result | VERIFIED | VERIFIED |
| ctl-2 | control | true negation: does not call strcpy | VERIFIED | VERIFIED |
| ctl-3 | control | true caller claim: called by main | VERIFIED | VERIFIED |
| ctl-4 | control | same evidence cited three times is counted once | VERIFIED | VERIFIED |
| ctl-5 | control | Ghidra variable names and bit widths are not function references | VERIFIED | VERIFIED |
| limit-1 | known limitation | claim reverses which return value means success; both constants are cited | PARTIALLY_VERIFIED | VERIFIED (not caught) |
| limit-2 | known limitation | claim inverts the length condition; the cited compare is real | PARTIALLY_VERIFIED | VERIFIED (not caught) |
| limit-3 | known limitation | vague claim with no checkable specifics, backed by real evidence | PARTIALLY_VERIFIED | VERIFIED (not caught) |
## Weaknesses found and fixed

**Round 1: attacking the first version.** It marked 11 of 14 adversarial probes `VERIFIED`.

| Weakness | Fix |
|---|---|
| Real but irrelevant evidence made a claim `VERIFIED` | claims whose specifics appear in none of their verified evidence are `PARTIALLY_VERIFIED`; boilerplate-only evidence is flagged |
| Evidence swapped between claims passed | same relevance rule |
| The model's own `note` text and quotes from invalid evidence could ground a fabricated constant | grounding uses verified evidence only |
| Fabricated function names were ignored | unknown identifier-like callees are `CONTRADICTED` |
| "Does not call strcpy" was wrongly `CONTRADICTED` | negation handling |
| `CMP`, `RAX`, `sVar1` counted as confirmations | minimum quote strengths |
| Decompiled evidence had no location | line numbers, occurrence counts, corroborating assembly |
| Binary hash mismatch still printed all `VERIFIED` and exited 0 | `integrity.ok`, exit code 3 |

**Round 2: the first real run on `__libc_csu_init` and the mutation harness.**

| Finding | Fix |
|---|---|
| `side_effects[1]` wrongly `CONTRADICTED`: "function pointer(s)" was read as a call to a function named `pointer` | plain English nouns after "calls/invokes" are never function names; only `name()` or backticks mark a name |
| `behavior[5]` wrongly `PARTIALLY_VERIFIED`: a claim *about* the epilogue was penalised for citing epilogue instructions | prologue/epilogue/stack/register-saving claims are exempt from the boilerplate rule |
| A quote was "confirmed" as metadata only because it contained the word "global" (the namespace is "Global") | generic metadata values match only when stated as such |
| The model had no evidence kind for a caller/callee link and reused `metadata` | new `relationship` kind, checked against the call graph; prompt v2 |
| `inputs[0]` flagged because its only specific, `_init`, was not cited | a claim anchored by its own identifier (`param_1`) that the evidence cites is anchored |
| Harness: "truncated to 31281 bits" slipped through because *any* number before "bits" was ignored | only standard widths (8, 16, 32, 64, 128, 256, 512, 1024) are exempt |
| Harness: two "misses" were bad mutants (the swapped evidence legitimately supported the claim) | the harness skips swaps whose new evidence mentions any of the claim's numbers or names |
| Test fixture: an invented thunk collided with the real `_start` at `0x00101070` (caught by the loader's own warning) | moved the invented thunk |

**Round 3: auditing the status classification.**

| Finding | Fix |
|---|---|
| 81% of damaged claims were `PARTIALLY_VERIFIED`; `INVALID_EVIDENCE` never occurred (one fabricated item among several was "partial") | policy v2: any provably false item gives `INVALID_EVIDENCE`, with `valid_support` showing whether the rest still stands |
| Real evidence that supports nothing the claim says could never be `UNVERIFIED` | v2: evidence supporting none of the claim's specifics gives `UNVERIFIED` |
| One `weak` finding severity covered "nothing supported" and "some aspects unsupported" | findings carry an `effect` that the decision table uses |
| A real item next to an uncheckable one would have been `VERIFIED` (found while reviewing the table) | uncheckable beside confirmed evidence gives `PARTIALLY_VERIFIED` |
| The harness expected `UNVERIFIED` for a changed constant where the validator rightly said `PARTIALLY_VERIFIED` (the harness read the claim without its `param_1 (type):` prefix) | the harness now uses the validator's exact claim text |
## Current limitations

1. **Meaning is not checked.** Measured: of nine claims that were wrong in meaning but backed by real evidence
   (inverted condition, swapped return values, wrong register, wrong quantifier, wrong order of operations, invented
   behaviour, vague claim, wrong loop step, off-by-one), seven were `VERIFIED`; only constants that appear nowhere are
   caught. The semantic-gap mutants (0 of 10 flagged) are the tracked baseline. See `docs/ROADMAP.md` for the planned
   semantic stages. Until then `VERIFIED` must be read as "the evidence is real and grounded", never "correct".
2. **Claim-text checks are English-language heuristics.** They recognise a fixed set of verbs (calls, invokes,
   delegates to, forwards to, dispatches to, hands off to; called by/from) and a 24-character negation window. Other
   phrasing ("relies on", "passes the buffer to") is not checked. Plain lowercase names ("calls malloc", "calls the
   helper") are deliberately not flagged as unknown functions, because they cannot be told apart from ordinary words.
3. **Constants.** Every number in a claim must appear in verified evidence or in the function's code; numbers used in
   another sense (a count, "step 3") can produce a `weak` finding. A wrong but standard width ("16 bits" for "32 bits")
   is not caught. Matching is lenient across sign and 32/64-bit forms (1 matches -1; -1 matches 0xffffffff).
4. **Partial coverage passes.** The relevance rule only fires when *none* of a claim's specifics are covered.
5. **No claim/evidence alignment.** For multi-part claims the validator cannot tell which evidence supports which part.
6. **Calls are direct calls only.** Indirect calls Ghidra could not resolve and truncated exports turn contradictions
   into `weak` warnings. Callers are only known from functions that were exported; a function reached through a data
   reference (like `__libc_csu_init` from `_start`) has no callers in the call graph.
7. **Decompiled-code corroboration is heuristic.** It matches constants (ignoring 0 and +-1) and callee names, lists at
   most 8 addresses, and common constants can match unrelated instructions.
8. **Model notes are never verified,** not even for consistency with their own evidence.
9. **Strings** are only those Ghidra defined; stack or encoded strings are invisible. `referenced_from` is capped at 50
   per string.
10. **Single-function scope.** Claims about what a callee does are not validated.
11. **The model-context check needs an exact reproduction.** After any change to the context builder, old results
    report "not reproduced" and the check is skipped (the report says so).
12. **Test data.** The `__libc_csu_init` function record is REAL; its neighbours and the whole `checkSerial` export are
    reconstructions (`tests/csu_fixture.py`, `tests/checkserial_fixture.py`). The reconstruction does not reproduce the
    real context hash exactly. Only one real binary is represented.
13. **The overconfidence flag** compares claimed confidence with the final status. It does not measure calibration.
