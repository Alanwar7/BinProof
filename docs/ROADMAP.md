# Roadmap: semantic verification and whole-program analysis

**Status: PLANNED. Nothing on this page is implemented.** It records the design agreed after the status-classification
audit (`docs/VALIDATION.md`), the baseline each stage must beat, and the decisions still open.

## What the audit established

* Classification was the problem, not detection. Policy v2 fixed it (458 tests; confusion matrix purely diagonal).
* The remaining gap is **meaning**. Claims that are wrong in meaning but backed by real evidence pass: 7 of 9 hand-made
  probes were `VERIFIED`, and 0 of 10 semantic-gap mutants are flagged. That number is the baseline to beat.

## Stage 2: semantic verification, in tiers that are labelled in every report

| Tier | What | Nature |
|---|---|---|
| S1 | Deterministic semantic checks: comparison constants and branch polarity, the value returned on each path, parameter registers per calling convention, loop step and bound, forwarded arguments. Foundation: a control-flow graph with path conditions built from the exported assembly (x86-64 first, testable on existing exports). | deterministic, may produce `CONTRADICTED` |
| S2 | Typed assertions: an optional `assertions` field on claims (`returns`, `compares`, `calls`, `param_register`, `loop_step`) so S1 verifies structure instead of English. Prompt v3, opt-in; old results keep working. | deterministic checks of model-supplied structure |
| S3 | An independent LLM verifier: a separate provider/model, shown only the claim and its verified code region, never the original analysis. Output is schema-validated and its citations are re-checked deterministically. | non-deterministic; may only **lower** a status, never raise it, never `CONTRADICTED` on its own |

Principles: never claim semantic correctness because evidence matches; a model is not asked where a deterministic check
suffices; every finding is tagged deterministic, heuristic or model-based.

## Stage 3: mutation expansion

Semantic mutants that are *meaningful and detectable* (wrong comparison constant paired with its real compare,
inverted branch, wrong return per path, wrong register, wrong loop bound), compound mutants (two errors, worst wins),
meaning-preserving paraphrases as benign controls, and scoring of the LLM verifier against known truth.

## Stage 4: whole-program analysis

Existing seams: the call graph, `FunctionAnalyzer.analyze_context`, per-function reports, context hashes.

* **Selection:** rank functions by reachability from entry points, centrality, and interesting imports and strings.
* **Order:** analyze bottom-up along the call graph so callers see *validated* callee summaries.
* **Trust gating:** only validated claims feed upward; a program-level claim is never more verified than the function
  claims it rests on (a `function_report` evidence kind, checked against the stored reports).
* **Paths:** execution-path claims are checked against call-graph reachability (static paths, not runtime).
* **Reuse:** cache results keyed by (function, context hash, model, prompt version); resumable runs.
* **Limits:** indirect calls and function-pointer tables (init arrays) leave gaps; cost grows with function count.

## Decisions needed before Stage 2

1. Is a typed `assertions` field in the model output (prompt v3, optional) acceptable?
2. May S3 use a different provider/model from `analyze`, configured by separate environment variables?
3. Start S1 with x86-64 assembly-derived control flow now (testable here), and defer Ghidra p-code export (needs a
   live Ghidra run) to a later extraction schema?
4. Should whole-program work wait until S1/S2 exist, or proceed in parallel with the call-graph foundation?
