"""Regression tests built from the REAL __libc_csu_init analysis (Gemini) and the REAL function record.

The first validation run on this function produced three wrong results. They are pinned here so they
cannot come back:
  side_effects[1]  CONTRADICTED   "function pointer(s)" was read as a call to a function named "pointer"
  behavior[5]      PARTIAL        a claim about the epilogue was penalised for citing epilogue instructions
  (metadata)       inconsistent   a quote was "confirmed" only because it contained the word "global"
Also covers the relationship evidence kind, the "was it shown to the model?" check and prompt version 2.
"""

import copy
import json
from pathlib import Path

import pytest

from binproof import Analysis
from binproof.ai.context import ContextLimits, build_function_context
from binproof.ai.models import Evidence, FunctionAnalysis, FunctionAnalysisRecord
from binproof.ai.prompts import EXAMPLE_OUTPUT, PROMPT_VERSION, SYSTEM_PROMPT
from binproof.validation import RecordValidator, ValidationReport
from binproof.validation.evidence import EvidenceChecker
from binproof.validation.facts import FunctionFacts
from binproof.validation.models import ClaimStatus as C, EvidenceStatus as S
from csu_fixture import CSU, make_combined_export

DATA = Path(__file__).parent / "data"
RESULT = json.loads((DATA / "csu_init_result.json").read_text())
REAL_REPORT = ValidationReport.model_validate_json((DATA / "csu_init_report_real.json").read_text())


@pytest.fixture
def csu_root(tmp_path):
    root = tmp_path / "cs"
    make_combined_export(root)
    return root


@pytest.fixture
def csu(csu_root):
    return Analysis.open(csu_root)


def record(mutate=None, **provenance):
    d = copy.deepcopy(RESULT)
    d["provenance"].update(provenance)
    if mutate:
        mutate(d)
    return FunctionAnalysisRecord.model_validate(d)


def claim_of(report, cid):
    return next(c for c in report.claims if c.id == cid)


def check_one(analysis, kind, quote, address=None, shown=None):
    return EvidenceChecker(FunctionFacts.load(analysis, CSU), shown).check(
        Evidence(kind=kind, quote=quote, address=address))


def statement(d, cid, text):
    a = d["analysis"]
    node = a["purpose"] if cid == "purpose" else a[cid.split("[")[0]][int(cid.split("[")[1].rstrip("]"))]
    node["statement" if "statement" in node else "description"] = text


# ===================== the three real false results ======================================

def test_real_result_is_verified_throughout_and_matches_the_real_run_where_it_was_right(csu):
    rep = RecordValidator(csu).validate(record())
    assert [c.id for c in rep.claims] == [c.id for c in REAL_REPORT.claims]
    assert {c.status for c in rep.claims} == {C.VERIFIED}
    for old, new in zip(REAL_REPORT.claims, rep.claims):
        if old.status is C.VERIFIED:
            assert new.status is C.VERIFIED, new.id          # nothing that was right got worse
    assert rep.integrity.binary_matches is True and rep.integrity.ok


def test_the_three_formerly_wrong_claims(csu):
    old = {c.id: c.status for c in REAL_REPORT.claims}
    assert old["side_effects[1]"] is C.CONTRADICTED and old["behavior[5]"] is C.PARTIALLY_VERIFIED
    assert old["inputs[0]"] is C.PARTIALLY_VERIFIED
    rep = RecordValidator(csu).validate(record())
    for cid in ("side_effects[1]", "behavior[5]", "inputs[0]"):
        assert claim_of(rep, cid).status is C.VERIFIED, cid


@pytest.mark.parametrize("text", [
    "Invokes function pointer(s) from the table at 0x103de8.",
    "Calls each entry of the array in turn.",
    "Invokes callbacks registered earlier.",
    "Calls pointer() somewhere.",
    "Calls the function pointer(s) listed there.",
])
def test_ordinary_english_after_calls_is_not_a_function_name(csu, text):
    rep = RecordValidator(csu).validate(record(lambda d: statement(d, "side_effects[1]", text)))
    codes = {f.code for f in claim_of(rep, "side_effects[1]").findings}
    assert "claimed_callee_unknown" not in codes


@pytest.mark.parametrize("text", ["Calls decryptPayload() first.", "Calls `decrypt_payload` first.",
                                  "Invokes decrypt_payload() then returns."])
def test_real_unknown_function_names_are_still_contradicted(csu, text):
    rep = RecordValidator(csu).validate(record(lambda d: statement(d, "side_effects[1]", text)))
    assert claim_of(rep, "side_effects[1]").status is C.CONTRADICTED


def test_a_claim_about_the_epilogue_may_cite_epilogue_instructions(csu):
    c = claim_of(RecordValidator(csu).validate(record()), "behavior[5]")
    assert c.status is C.VERIFIED and not [f for f in c.findings if f.severity.value != "info"]


def test_boilerplate_still_fails_for_claims_about_behaviour(csu):
    def mutate(d):
        statement(d, "behavior[5]", "Decrypts the buffer and returns the plaintext length.")
    c = claim_of(RecordValidator(csu).validate(record(mutate)), "behavior[5]")
    # real evidence, but prologue/epilogue instructions say nothing about decrypting: it supports nothing
    assert "evidence_is_boilerplate" in {f.code for f in c.findings} and c.status is C.UNVERIFIED


def test_a_claim_anchored_by_its_own_identifier_is_not_flagged_for_a_secondary_name(csu):
    c = claim_of(RecordValidator(csu).validate(record()), "inputs[0]")
    assert c.status is C.VERIFIED          # mentions _init, but its subject param_1 is cited


def test_identifier_anchor_still_catches_irrelevant_evidence(csu):
    def mutate(d):
        d["analysis"]["behavior"][0]["statement"] = "Increments lVar1 on every iteration."
    c = claim_of(RecordValidator(csu).validate(record(mutate)), "behavior[0]")
    assert "evidence_does_not_cover_claim_specifics" in {f.code for f in c.findings}


# ===================== metadata strictness ================================================

@pytest.mark.parametrize("quote,status,code", [
    ("__do_global_dtors_aux @ 0x00101110 | call sites: 0x001012d9", S.CONFIRMED, "relationship_via_metadata"),
    ("frame_dummy @ 0x00101160 | call sites: 0x001012d9", S.CONFIRMED, "relationship_via_metadata"),
    ("__do_global_dtors_aux", S.UNCHECKABLE, "metadata_not_checkable"),   # contains "global": the old false confirmation
    ("the global init routine", S.UNCHECKABLE, "metadata_not_checkable"),
    ("Global", S.CONFIRMED, "metadata_confirmed"),                       # a bare value equal to the namespace
    ("global", S.CONFIRMED, "metadata_confirmed"),
    ("namespace: Global", S.CONFIRMED, "metadata_confirmed"),
    ("calling convention: unknown", S.CONFIRMED, "metadata_confirmed"),
    ("name: __libc_csu_init", S.CONFIRMED, "metadata_confirmed"),
    ("34 instructions", S.CONFIRMED, "metadata_confirmed"),
    ("35 instructions", S.UNCHECKABLE, "metadata_not_checkable"),
    ("101 bytes", S.CONFIRMED, "metadata_confirmed"),
    ("x86", S.CONFIRMED, "metadata_confirmed"),
    ("uses a custom packer", S.UNCHECKABLE, "metadata_not_checkable"),
])
def test_metadata_matching(csu, quote, status, code):
    r = check_one(csu, "metadata", quote)
    assert (r.status, r.code) == (status, code), r.reason


# ===================== the relationship evidence kind ==========================================

@pytest.mark.parametrize("quote,address,status,code", [
    ("frame_dummy @ 0x00101160 | call sites: 0x001012d9", None, S.CONFIRMED, "relationship_confirmed"),
    ("frame_dummy @ 0x00101160 | call sites: 0x001012d9 | thunk to register_tm_clones", None, S.CONFIRMED, "relationship_confirmed"),
    ("_init @ 0x00101000", "0x001012bc", S.CONFIRMED, "relationship_confirmed"),
    ("callee: _init @ 0x00101000", None, S.CONFIRMED, "relationship_confirmed"),
    ("`_init` @ 0x00101000", None, S.CONFIRMED, "relationship_confirmed"),
    ("caller: _init @ 0x00101000", None, S.MISMATCH, "not_a_relation"),
    ("_start @ 0x00101070", None, S.MISMATCH, "not_a_relation"),         # a data reference, not a call
    ("decrypt @ 0x00101000", None, S.MISMATCH, "relationship_name_mismatch"),
    ("_init @ 0x00101000 | call sites: 0x00109999", None, S.MISMATCH, "call_site_mismatch"),
    ("_init @ 0x00101000", "0x001012d9", S.PARTIAL, "address_not_a_call_site"),
    ("_init @ 0x00109999", None, S.NOT_FOUND, "unknown_function"),
    ("just some words", None, S.UNCHECKABLE, "relationship_unparsable"),
])
def test_relationship_evidence(csu, quote, address, status, code):
    r = check_one(csu, "relationship", quote, address)
    assert (r.status, r.code) == (status, code), r.reason


def test_relationship_is_unverifiable_without_call_graph_data(tmp_path):
    root = tmp_path / "x"
    make_combined_export(root)
    cg = json.loads((root / "manifest.json").read_text())
    cg["complete"] = False
    cg["errors"] = [{"step": "functions", "traceback": "x"}]
    # a failed functions step makes every function record untrusted, so validation refuses outright
    (root / "manifest.json").write_text(json.dumps(cg))
    with pytest.raises(Exception):
        RecordValidator(Analysis.open(root, allow_incomplete=True)).validate(record())


# ===================== bit widths ==========================================================

@pytest.mark.parametrize("text,flagged", [
    ("Truncated to 32 bits when forwarded.", False), ("Works on a 64-bit value.", False),
    ("Truncated to 31281 bits when forwarded.", True),     # not a real width: a fabricated constant
    ("Truncated to 24 bits when forwarded.", True),
])
def test_only_standard_bit_widths_are_exempt_from_the_constant_check(csu, text, flagged):
    rep = RecordValidator(csu).validate(record(lambda d: statement(d, "inputs[0]", "First argument; " + text)))
    codes = {f.code for f in claim_of(rep, "inputs[0]").findings}
    assert ("value_not_in_data" in codes) is flagged


# ===================== "was this shown to the model?" =====================================

def limited_record(analysis, limits, mutate=None):
    sha = build_function_context(analysis, CSU, limits).sha256()
    return record(mutate, context_sha256=sha)


def ev_codes(report, cid):
    return [e.code for e in claim_of(report, cid).evidence]


def test_evidence_beyond_a_truncated_assembly_is_flagged(csu):
    limits = ContextLimits(max_instructions=10)
    rep = RecordValidator(csu, context_limits=limits).validate(limited_record(csu, limits))
    assert rep.integrity.context_reproduced is True
    # the first 10 instructions end at 0x001012ac (PUSH RBP); later ones were cut from the model's input
    assert "not_in_model_context" in ev_codes(rep, "behavior[4]")          # 0x001012c8 and later
    assert ev_codes(rep, "behavior[1]") == ["quote_matches", "not_in_model_context", "not_in_model_context"]
    assert "not_in_model_context" not in ev_codes(rep, "inputs[1]") + ev_codes(rep, "inputs[2]")   # 0x00101296, 0x0010129b
    c = claim_of(rep, "behavior[4]")
    assert c.status is C.PARTIALLY_VERIFIED and any("NOT part of the input" in r for r in c.reasons)


def test_without_the_right_limits_the_check_cannot_run_and_says_so(csu):
    rep = RecordValidator(csu).validate(limited_record(csu, ContextLimits(max_instructions=10)))
    assert rep.integrity.context_reproduced is False
    assert any("NOT checked against what the model was shown" in n for n in rep.integrity.notes)
    assert "not_in_model_context" not in sum((ev_codes(rep, c.id) for c in rep.claims), [])


def test_decompiled_fragment_cut_by_the_context_limit(csu):
    limits = ContextLimits(max_decompiled_chars=160)
    rep = RecordValidator(csu, context_limits=limits).validate(limited_record(csu, limits))
    assert "not_in_model_context" in ev_codes(rep, "behavior[3]") + ev_codes(rep, "behavior[4]")  # while (lVar1 != 1);
    assert "not_in_model_context" not in ev_codes(rep, "behavior[2]")      # _init(param_1); is early enough


def test_callee_cut_by_the_related_function_limit(csu):
    limits = ContextLimits(max_related=1)
    rep = RecordValidator(csu, context_limits=limits).validate(limited_record(csu, limits))
    assert "not_in_model_context" in ev_codes(rep, "side_effects[1]")     # frame_dummy is not the first callee


def test_default_limits_everything_was_shown(csu):
    rep = RecordValidator(csu).validate(limited_record(csu, ContextLimits()))
    assert rep.integrity.context_reproduced is True
    assert not any("not_in_model_context" in ev_codes(rep, c.id) for c in rep.claims)
    assert {c.status for c in rep.claims} == {C.VERIFIED}


def test_cli_validate_accepts_the_analysis_limits(csu_root, csu, tmp_path, capsys):
    from binproof.cli import main
    limits = ContextLimits(max_instructions=10)
    result = tmp_path / "r.json"
    result.write_text(limited_record(csu, limits).model_dump_json())
    assert main(["validate", str(csu_root), "-r", str(result), "--max-instructions", "10", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["integrity"]["context_reproduced"] is True
    assert any(e["code"] == "not_in_model_context" for c in out["claims"] for e in c["evidence"])


# ===================== prompt version 2 ===================================================

def test_prompt_v2_teaches_the_relationship_kind():
    assert PROMPT_VERSION == "2" and "relationship" in SYSTEM_PROMPT
    parsed = FunctionAnalysis.model_validate(EXAMPLE_OUTPUT)
    assert any(e.kind.value == "relationship" for e in parsed.purpose.evidence)
    assert "frame_dummy @ 0x00101160 | call sites: 0x001012d9" in SYSTEM_PROMPT


def test_the_real_fixture_has_no_loading_problems(csu):
    csu.function_count, csu.get_imports(), csu.get_strings(), csu.get_callers("0x00101290")
    assert csu.problems == ()
