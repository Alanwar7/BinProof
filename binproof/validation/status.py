"""Claim status policy v2: a decision table over what the checks actually found.

v1 (still available as status_policy="v1") collapsed very different situations into PARTIALLY_VERIFIED:
"one of three cited items is fabricated", "real evidence that supports nothing the claim says" and
"some specifics of the claim are unsupported" all gave the same status. v2 asks three separate questions:

  1. Is any cited item PROVABLY FALSE?        (not found / mismatch)          -> INVALID_EVIDENCE
  2. Does the valid evidence SUPPORT the claim's checkable specifics?          -> UNVERIFIED / PARTIAL / ok
  3. Does the extracted data CONTRADICT the claim?                            -> CONTRADICTED

Decision order (first match wins, then the semantic floor can only make it worse):

  CONTRADICTED       a finding with effect "contradicts" (data refutes the claim)
  INVALID_EVIDENCE   at least one evidence item is provably false. `valid_support` (computed by the
                     validator) says whether the remaining valid evidence still supports the claim.
  UNVERIFIED         no evidence; or all evidence uncheckable; or real evidence that supports NONE of the
                     claim's specifics; or no evidence is fully confirmed (only weak items)
  PARTIALLY_VERIFIED some aspects supported and some not: weak or uncheckable evidence next to
                     confirmed evidence, specifics the claim states that nothing supports, or relations
                     that cannot be ruled out because call data is incomplete
  VERIFIED           everything checked passed

Deterministic means: derived only from evidence checks (layer 1) and claim-support findings (layer 2).
VERIFIED never means the interpretation is correct.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from .models import (
    ClaimStatus as C, EvidenceCheck, EvidenceStatus as S, SemanticAssessment, SupportFinding, worst,
)
from .semantic import semantic_floor
from .text import compact

FALSE_EVIDENCE = (S.NOT_FOUND, S.MISMATCH)

# what each layer-2 finding MEANS for the status (see support.EFFECTS)
CONTRADICTS, NONE_SUPPORTED, SOME_UNSUPPORTED, UNVERIFIABLE, INFO = (
    "contradicts", "none_supported", "some_unsupported", "unverifiable", "info")


def effect_of(f: SupportFinding) -> str:
    """The finding's effect; reports written before effects existed are mapped from severity."""
    if f.effect:
        return f.effect
    return {"contradiction": CONTRADICTS, "weak": SOME_UNSUPPORTED}.get(f.severity.value, INFO)


@dataclass
class Decision:
    status: C
    basis: str                       # the rule that decided it (stable, machine-readable)
    reasons: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    invalid_count: int = 0
    unique: Tuple[EvidenceCheck, ...] = ()


def unique_checks(checks: Sequence[EvidenceCheck]) -> List[EvidenceCheck]:
    """The same evidence cited twice counts once."""
    seen, out = set(), []
    for c in checks:
        key = (c.kind, c.address, compact(c.quote))
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def evidence_reasons(checks: Sequence[EvidenceCheck]) -> Tuple[List[str], List[str]]:
    """Human-readable reasons for every item that is not fully confirmed, plus missing information."""
    reasons, missing, seen = [], [], set()
    for i, c in enumerate(checks):
        key = (c.kind, c.address, compact(c.quote))
        if key in seen:
            continue
        seen.add(key)
        if c.status is not S.CONFIRMED:
            where = " @ %s" % c.address if c.address else ""
            reasons.append("evidence[%d] (%s%s) is %s: %s" % (i, c.kind.value, where, c.status.value, c.reason))
        if c.missing_information:
            missing.append(c.missing_information)
    return reasons, missing


def classify(checks: Sequence[EvidenceCheck], findings: Sequence[SupportFinding] = (),
             semantic: Optional[SemanticAssessment] = None) -> Decision:
    uniq = unique_checks(checks)
    reasons, missing = evidence_reasons(checks)
    false = [c for c in uniq if c.status in FALSE_EVIDENCE]
    confirmed = [c for c in uniq if c.status is S.CONFIRMED]
    weak = [c for c in uniq if c.status is S.PARTIAL]
    uncheckable = [c for c in uniq if c.status is S.UNCHECKABLE]
    effects = {}
    for f in findings:
        effects.setdefault(effect_of(f), []).append(f)

    for f in effects.get(CONTRADICTS, []):
        reasons.append("contradicted by extracted data: " + f.message)
    for kind in (NONE_SUPPORTED, SOME_UNSUPPORTED, UNVERIFIABLE):
        for f in effects.get(kind, []):
            reasons.append("not clearly supported: " + f.message)

    if effects.get(CONTRADICTS):
        status, basis = C.CONTRADICTED, "contradicted_by_data"
    elif false:
        status, basis = C.INVALID_EVIDENCE, "false_evidence"
        reasons.insert(0, "%d of %d evidence items are provably false" % (len(false), len(uniq)))
    elif not uniq:
        status, basis = C.UNVERIFIED, "no_evidence"
        reasons.insert(0, "no supporting evidence was provided")
        missing.append("supporting evidence for this claim")
    elif all(c.status is S.UNCHECKABLE for c in uniq):
        status, basis = C.UNVERIFIED, "evidence_uncheckable"
        reasons.insert(0, "none of the evidence could be checked with the available data")
    elif effects.get(NONE_SUPPORTED):
        status, basis = C.UNVERIFIED, "evidence_does_not_support_claim"
    elif not confirmed:
        status, basis = C.UNVERIFIED, "evidence_too_weak"
        reasons.insert(0, "no evidence item could be fully confirmed; only weak matches")
    elif weak or uncheckable or effects.get(SOME_UNSUPPORTED) or effects.get(UNVERIFIABLE):
        status, basis = C.PARTIALLY_VERIFIED, "partial_support"
    else:
        status, basis = C.VERIFIED, "all_checks_passed"

    if semantic is not None:
        floor = semantic_floor(semantic)
        if floor is not C.VERIFIED and worst(status, floor) is not status:
            status, basis = floor, "semantic_" + semantic.status.value
        if semantic.status.value in ("weak", "unsupported"):
            reasons.append("semantic verifier (%s): %s" % (semantic.method, semantic.rationale or semantic.status.value))
    return Decision(status, basis, reasons, missing, len(false), tuple(uniq))
