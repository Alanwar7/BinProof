"""Tests for claim status policy v2 (binproof/validation/status.py).

Three groups: the decision table in isolation (synthetic evidence and findings), the policy as seen through the
validator on real damaged results, and backward compatibility (policy v1, old reports).
"""

import json
from pathlib import Path

import pytest

from binproof import Analysis
from binproof.ai.models import EvidenceKind
from binproof.validation import RecordValidator, SemanticAssessment, SemanticStatus, ValidationReport
from binproof.validation.models import (
    ClaimStatus as C, EvidenceCheck, EvidenceStatus as S, FindingSeverity as Sev, SupportFinding, severity,
)
from binproof.validation.status import classify, effect_of
from checkserial_fixture import make_checkserial_export
from corruption_cases import CASES, build_record

DATA = Path(__file__).parent / "data"
CON, PAR, NF, MM, UNC = S.CONFIRMED, S.PARTIAL, S.NOT_FOUND, S.MISMATCH, S.UNCHECKABLE


def evidence(*statuses):
    """One distinct evidence item per status (distinct quotes, so none is a duplicate)."""
    return [EvidenceCheck(kind=EvidenceKind.INSTRUCTION, address="0x%08x" % (0x401000 + i), quote="insn %d" % i,
                          status=st, code="x", reason="r%d" % i) for i, st in enumerate(statuses)]


def finding(effect, severity=Sev.WEAK):
    return SupportFinding(code="f_" + effect, severity=severity, message="m_" + effect, effect=effect)


# ===================== the decision table in isolation ====================================

TABLE = [
    # evidence statuses,       finding effects,                    status,        basis
    ([],                       [],                                 C.UNVERIFIED,  "no_evidence"),
    ([CON],                    [],                                 C.VERIFIED,    "all_checks_passed"),
    ([CON, CON, CON],          [],                                 C.VERIFIED,    "all_checks_passed"),
    ([CON],                    ["info"],                           C.VERIFIED,    "all_checks_passed"),
    # provably false evidence -> INVALID_EVIDENCE, whatever else is true
    ([NF],                     [],                                 C.INVALID_EVIDENCE, "false_evidence"),
    ([MM],                     [],                                 C.INVALID_EVIDENCE, "false_evidence"),
    ([CON, NF],                [],                                 C.INVALID_EVIDENCE, "false_evidence"),
    ([CON, CON, CON, MM, NF],  [],                                 C.INVALID_EVIDENCE, "false_evidence"),
    ([NF],                     ["none_supported"],                 C.INVALID_EVIDENCE, "false_evidence"),
    ([CON, NF],                ["some_unsupported"],               C.INVALID_EVIDENCE, "false_evidence"),
    # nothing could be verified -> UNVERIFIED
    ([UNC],                    [],                                 C.UNVERIFIED,  "evidence_uncheckable"),
    ([UNC, UNC],               [],                                 C.UNVERIFIED,  "evidence_uncheckable"),
    ([PAR],                    [],                                 C.UNVERIFIED,  "evidence_too_weak"),
    ([PAR, PAR],               [],                                 C.UNVERIFIED,  "evidence_too_weak"),
    ([PAR, UNC],               [],                                 C.UNVERIFIED,  "evidence_too_weak"),
    # real evidence that supports none of the claim's specifics -> UNVERIFIED
    ([CON],                    ["none_supported"],                 C.UNVERIFIED,  "evidence_does_not_support_claim"),
    ([CON, CON],               ["none_supported", "some_unsupported"], C.UNVERIFIED, "evidence_does_not_support_claim"),
    ([PAR],                    ["none_supported"],                 C.UNVERIFIED,  "evidence_does_not_support_claim"),
    # some aspects supported, some not -> PARTIALLY_VERIFIED
    ([CON, PAR],               [],                                 C.PARTIALLY_VERIFIED, "partial_support"),
    ([CON, UNC],               [],                                 C.PARTIALLY_VERIFIED, "partial_support"),
    ([CON],                    ["some_unsupported"],               C.PARTIALLY_VERIFIED, "partial_support"),
    ([CON],                    ["unverifiable"],                   C.PARTIALLY_VERIFIED, "partial_support"),
    ([CON, CON],               ["some_unsupported", "unverifiable"], C.PARTIALLY_VERIFIED, "partial_support"),
    # the data refutes the claim -> CONTRADICTED, which outranks everything
    ([CON],                    ["contradicts"],                    C.CONTRADICTED, "contradicted_by_data"),
    ([NF],                     ["contradicts"],                    C.CONTRADICTED, "contradicted_by_data"),
    ([],                       ["contradicts"],                    C.CONTRADICTED, "contradicted_by_data"),
    ([CON, NF],                ["contradicts", "none_supported"],  C.CONTRADICTED, "contradicted_by_data"),
]


@pytest.mark.parametrize("statuses,effects,status,basis", TABLE)
def test_decision_table(statuses, effects, status, basis):
    sev = lambda e: Sev.CONTRADICTION if e == "contradicts" else (Sev.INFO if e == "info" else Sev.WEAK)
    d = classify(evidence(*statuses), [finding(e, sev(e)) for e in effects])
    assert (d.status, d.basis) == (status, basis)


def test_every_status_is_reachable_and_each_by_its_own_rule():
    reached = {}
    for statuses, effects, status, basis in TABLE:
        reached.setdefault(status, set()).add(basis)
    assert set(reached) == set(C)
    assert reached[C.PARTIALLY_VERIFIED] == {"partial_support"}                 # PARTIAL has ONE meaning
    assert len(reached[C.UNVERIFIED]) == 4                                      # UNVERIFIED has four distinct causes


def test_the_same_evidence_cited_twice_counts_once():
    one = evidence(NF)[0]
    d = classify([one, one, one])
    assert d.status is C.INVALID_EVIDENCE and d.invalid_count == 1 and len(d.unique) == 1
    ok = evidence(CON)[0]
    assert classify([ok, ok, ok]).status is C.VERIFIED


def test_reasons_say_what_was_found():
    d = classify(evidence(CON, NF, MM))
    assert "2 of 3 evidence items are provably false" in d.reasons[0]
    d = classify(evidence(CON), [finding("none_supported")])
    assert any("not clearly supported" in r for r in d.reasons)
    d = classify(evidence(CON), [finding("contradicts", Sev.CONTRADICTION)])
    assert any("contradicted by extracted data" in r for r in d.reasons)
    assert "no supporting evidence was provided" in classify([]).reasons[0]


def test_findings_written_before_effects_existed_are_mapped_from_severity():
    assert effect_of(SupportFinding(code="a", severity=Sev.CONTRADICTION, message="m")) == "contradicts"
    assert effect_of(SupportFinding(code="a", severity=Sev.WEAK, message="m")) == "some_unsupported"
    assert effect_of(SupportFinding(code="a", severity=Sev.INFO, message="m")) == "info"


# ===================== layer 3 can only make things worse ===================================

def verdict(status):
    return SemanticAssessment(status=status, method="stub", rationale="why")


@pytest.mark.parametrize("sem,start,expected,basis", [
    (SemanticStatus.WEAK, [CON], C.PARTIALLY_VERIFIED, "semantic_weak"),
    (SemanticStatus.UNSUPPORTED, [CON], C.UNVERIFIED, "semantic_unsupported"),
    (SemanticStatus.SUPPORTED, [CON], C.VERIFIED, "all_checks_passed"),
    (SemanticStatus.NOT_ASSESSED, [CON], C.VERIFIED, "all_checks_passed"),
    (SemanticStatus.SUPPORTED, [NF], C.INVALID_EVIDENCE, "false_evidence"),          # never upgrades
    (SemanticStatus.WEAK, [PAR], C.UNVERIFIED, "evidence_too_weak"),                  # already worse than the floor
])
def test_semantic_verdicts_only_lower_the_status(sem, start, expected, basis):
    d = classify(evidence(*start), [], verdict(sem))
    assert (d.status, d.basis) == (expected, basis)


# ===================== through the validator ===============================================

@pytest.fixture
def cs(tmp_path):
    root = tmp_path / "cs"
    make_checkserial_export(root)
    return Analysis.open(root)


def case(cid):
    return next(c for c in CASES if c.id == cid)


def result(cs, cid, **kw):
    c = case(cid)
    return next(x for x in RecordValidator(cs, **kw).validate(build_record(c)).claims if x.id == c.claim)


def test_the_matrix_reaches_every_status_with_each_decision_rule(cs):
    seen = {}
    for c in CASES:
        if c.limitation:
            continue
        r = result(cs, c.id)
        seen.setdefault(r.status, set()).add(r.basis)
    assert set(seen) == set(C)
    assert seen[C.PARTIALLY_VERIFIED] == {"partial_support"}
    assert {"false_evidence", "contradicted_by_data", "no_evidence", "evidence_uncheckable", "evidence_too_weak",
            "evidence_does_not_support_claim", "all_checks_passed"} <= set().union(*seen.values())


def test_invalid_evidence_says_whether_the_valid_remainder_still_supports_the_claim(cs):
    assert result(cs, "fab-1").valid_support is True        # one fabricated quote; the other two items carry the claim
    assert result(cs, "unsup-5").valid_support is False     # the fabricated item was the only one mentioning the claim's number
    assert result(cs, "addr-5").valid_support is False      # every item is false
    assert result(cs, "ctl-1").valid_support is None        # not applicable
    assert result(cs, "fab-1").invalid_evidence_count == 1 and result(cs, "addr-5").invalid_evidence_count == 3


def test_a_contradiction_outranks_false_evidence(cs):
    def mutate(d):
        d["analysis"]["behavior"][0]["statement"] = "Calls strcpy to copy the serial and fails if it is not 16 characters."
        d["analysis"]["behavior"][0]["evidence"][1]["quote"] = "XOR EAX,EAX"
    from corruption_cases import BASE, node
    import copy
    from binproof.ai.models import FunctionAnalysisRecord
    d = copy.deepcopy(BASE)
    mutate(d)
    r = next(x for x in RecordValidator(cs).validate(FunctionAnalysisRecord.model_validate(d)).claims if x.id == "behavior[0]")
    assert r.status is C.CONTRADICTED and r.invalid_evidence_count == 1       # both are reported; the worse one decides


def test_layer1_status_is_the_evidence_alone(cs):
    r = result(cs, "unsup-2")                               # real evidence, wrong claim
    assert r.evidence_status is C.VERIFIED and r.status is C.UNVERIFIED
    r = result(cs, "ref-4")                                 # real evidence, refuted claim
    assert r.evidence_status is C.VERIFIED and r.status is C.CONTRADICTED
    r = result(cs, "fab-1")                                 # false evidence
    assert r.evidence_status is C.INVALID_EVIDENCE and r.status is C.INVALID_EVIDENCE


# ===================== backward compatibility ==============================================

def test_policy_v1_is_still_available_and_unchanged(cs):
    c = case("fab-1")
    rep = RecordValidator(cs, status_policy="v1").validate(build_record(c))
    r = next(x for x in rep.claims if x.id == c.claim)
    assert rep.policy_version == "1" and r.status is C.PARTIALLY_VERIFIED and r.basis == ""
    rep = RecordValidator(cs).validate(build_record(c))
    assert rep.policy_version == "2"
    with pytest.raises(ValueError):
        RecordValidator(cs, status_policy="v3")


def test_the_two_policies_agree_wherever_the_old_rules_were_already_right(cs):
    for cid in ("ctl-1", "ctl-2", "ctl-3", "ctl-5", "ref-4", "ref-5", "ref-6", "ref-7", "miss-1", "miss-2", "addr-5",
                "fab-2", "fab-6", "fab-9"):
        assert result(cs, cid).status == result(cs, cid, status_policy="v1").status, cid


def test_reports_written_before_policy_v2_still_load():
    old = ValidationReport.model_validate_json((DATA / "csu_init_report_real.json").read_text())
    assert old.policy_version == "1"
    assert all(c.basis == "" and c.valid_support is None and c.invalid_evidence_count == 0 for c in old.claims)
    contradicted = next(c for c in old.claims if c.status is C.CONTRADICTED)
    assert all(f.effect == "" for f in contradicted.findings)              # no effect stored...
    assert any(effect_of(f) == "contradicts" for f in contradicted.findings)   # ...but it is derived from severity


def test_report_json_carries_policy_basis_and_effects(cs):
    rep = RecordValidator(cs).validate(build_record(case("unsup-2")))
    again = ValidationReport.model_validate_json(rep.model_dump_json())
    r = next(x for x in again.claims if x.id == "behavior[0]")
    assert again.policy_version == "2" and r.basis == "evidence_does_not_support_claim"
    assert "none_supported" in {f.effect for f in r.findings}
