"""Tests for the mutation harness (binproof.validation.mutation and `python -m binproof mutate`)."""

import copy
import json
from pathlib import Path

import pytest

from binproof import Analysis
from binproof.cli import main
from binproof.validation import RecordValidator, ValidationReport, load_record
from binproof.validation import mutation as mut
from csu_fixture import make_combined_export

DATA = Path(__file__).parent / "data"
RESULTS = {"csu_init": DATA / "csu_init_result.json", "checkSerial": DATA / "checkserial_result.json"}


@pytest.fixture(scope="module")
def root(tmp_path_factory):
    r = tmp_path_factory.mktemp("exp") / "cs"
    make_combined_export(r)
    return r


@pytest.fixture(scope="module")
def analysis(root):
    return Analysis.open(root)


def plan_for(analysis, name, **kw):
    original = json.loads(RESULTS[name].read_text())
    baseline = RecordValidator(analysis).validate(load_record(RESULTS[name]))
    return original, baseline, mut.MutationPlan(analysis, original, baseline, **kw)


# ============== the scorecard: this is the gate ===================================================

@pytest.mark.parametrize("name", list(RESULTS))
def test_every_possible_mutant_of_a_real_result_is_judged_correctly(analysis, name):
    original, baseline, plan = plan_for(analysis, name, per_operator=0)
    mutants = plan.generate()
    assert len(mutants) > 150
    outcomes = mut.run_mutations(analysis, original, mutants, baseline)
    s = mut.summarize(outcomes)
    assert s["missed"] == [], s["missed"]                    # every damaging mutant caught
    assert s["false_alarms"] == [], s["false_alarms"]        # no benign change flagged
    assert s["caught"] == s["damaging"] and s["benign"] > 20


def test_the_plan_covers_every_required_category(analysis):
    _, _, plan = plan_for(analysis, "csu_init", per_operator=0)
    cats = {m.category for m in plan.generate()}
    assert {mut.FAB, mut.ADDR, mut.REF, mut.MISS, mut.UNSUP, mut.BENIGN, mut.INTEGRITY} <= cats


def test_a_validator_that_flags_nothing_is_exposed(analysis, monkeypatch):
    """The harness must be able to FAIL: a blind validator may only 'catch' what the schema refuses."""
    original, baseline, plan = plan_for(analysis, "csu_init", per_operator=2)

    class Blind(RecordValidator):
        def validate(self, record):
            return baseline
    monkeypatch.setattr(mut, "RecordValidator", Blind)
    outcomes = mut.run_mutations(analysis, original, plan.generate(), baseline)
    s = mut.summarize(outcomes)
    assert s["caught"] < s["damaging"] / 5 and len(s["missed"]) > 30
    assert all(o.mutation.operator == "evidence_removed" for o in outcomes if o.result == "caught")


def test_a_validator_that_flags_everything_is_exposed_by_the_benign_mutants(analysis, monkeypatch):
    original, baseline, plan = plan_for(analysis, "csu_init", per_operator=2)
    real = RecordValidator.validate

    class Paranoid(RecordValidator):
        def validate(self, record):
            rep = real(self, record)
            rep = rep.model_copy(deep=True)
            for c in rep.claims:
                c.status = type(c.status).CONTRADICTED
            return rep
    monkeypatch.setattr(mut, "RecordValidator", Paranoid)
    outcomes = mut.run_mutations(analysis, original, plan.generate(), baseline)
    assert len(mut.summarize(outcomes)["false_alarms"]) == len([o for o in outcomes if o.mutation.expect == "unchanged"])


# ============== determinism and selection ==========================================================

def test_same_seed_same_mutants_and_different_seed_different_choices(analysis):
    def ids(seed):
        return [(m.id, m.operator, m.description) for m in plan_for(analysis, "csu_init", seed=seed, per_operator=1)[2].generate()]
    assert ids(0) == ids(0)
    assert ids(0) != ids(7)
    assert len(plan_for(analysis, "csu_init", per_operator=0)[2].generate()) > \
        len(plan_for(analysis, "csu_init", per_operator=2)[2].generate())


def test_a_mutant_that_the_original_already_exhibits_is_not_generated(analysis):
    original = json.loads(RESULTS["csu_init"].read_text())
    baseline = RecordValidator(analysis).validate(load_record(RESULTS["csu_init"])).model_copy(deep=True)
    for c in baseline.claims:
        c.evidence[0].code = "address_not_in_data"
    specs = mut.MutationPlan(analysis, original, baseline, per_operator=0).op_addr_nonexistent()
    assert [x for x in specs if x] == []


def test_mutants_never_change_the_original(analysis):
    original, baseline, plan = plan_for(analysis, "csu_init", per_operator=2)
    snapshot = copy.deepcopy(original)
    mut.run_mutations(analysis, original, plan.generate(), baseline)
    assert original == snapshot


# ============== the CLI: write mutants and test them by hand =========================================

def run(root, name, *args):
    return main(["mutate", str(root), "-r", str(RESULTS[name]), *args])


def test_cli_list(root, capsys):
    assert run(root, "csu_init", "--list") == 0
    out = capsys.readouterr().out
    first_id = out.splitlines()[1].split()[0]
    assert "OPERATOR" in out and "addr_nonexistent" in out and "benign_reordered" in out
    assert "--apply %s" % first_id in out and "python -m binproof mutate" in out


def test_cli_apply_then_validate_by_hand(root, tmp_path, capsys, analysis):
    _, _, plan = plan_for(analysis, "csu_init", per_operator=2)
    target = next(m for m in plan.generate() if m.operator == "quote_fabricated")
    out = tmp_path / "bad.json"
    assert run(root, "csu_init", "--apply", target.id.lower(), "-o", str(out)) == 0      # ids are case-insensitive
    said = capsys.readouterr().out
    assert target.id in said and "validator must" in said and "python -m binproof validate" in said
    assert json.loads(out.read_text()) != json.loads(RESULTS["csu_init"].read_text())
    # now do exactly what the printed command says:
    assert main(["validate", str(root), "-r", str(out), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    flagged = next(c for c in report["claims"] if c["id"] == target.claim)
    assert flagged["status"] != "VERIFIED" and any(e["code"] == "quote_mismatch" for e in flagged["evidence"])


def test_cli_apply_default_output_name_and_unknown_id(root, tmp_path, capsys):
    copy_path = tmp_path / "result.json"
    copy_path.write_text(RESULTS["csu_init"].read_text())
    assert main(["mutate", str(root), "-r", str(copy_path), "--apply", "M001"]) == 0
    assert (tmp_path / "result.M001.json").is_file()
    capsys.readouterr()
    assert run(root, "csu_init", "--apply", "M999") == 2
    assert "no mutant M999" in capsys.readouterr().err


def test_cli_integrity_and_missing_evidence_mutants_behave_as_documented(root, tmp_path, capsys, analysis):
    _, _, plan = plan_for(analysis, "csu_init", per_operator=1)
    by_op = {m.operator: m for m in plan.generate()}
    sha, gone = tmp_path / "sha.json", tmp_path / "gone.json"
    run(root, "csu_init", "--apply", by_op["sha_changed"].id, "-o", str(sha))
    run(root, "csu_init", "--apply", by_op["evidence_removed"].id, "-o", str(gone))
    capsys.readouterr()
    assert main(["validate", str(root), "-r", str(sha)]) == 3                     # integrity failure
    assert main(["validate", str(root), "-r", str(gone)]) == 2                    # refused at load
    assert "evidence" in capsys.readouterr().err


def test_cli_write_all(root, tmp_path, capsys):
    out = tmp_path / "mutants"
    assert run(root, "csu_init", "--write-all", "--out-dir", str(out)) == 0
    index = json.loads((out / "index.json").read_text())
    files = sorted(p.name for p in out.glob("M*.json"))
    assert len(files) == len(index["mutants"]) > 30 and index["seed"] == 0
    assert all(m["validator_must"] and m["description"] for m in index["mutants"])
    refused = {m["file"] for m in index["mutants"] if m["operator"] == "evidence_removed"}
    for name in files:
        if name in refused:
            continue
        load_record(out / name)                                                   # every other mutant is a valid result


def test_cli_run_scores_and_returns_zero(root, capsys):
    assert run(root, "csu_init", "--run") == 0
    out = capsys.readouterr().out
    assert "Damaging mutants caught: 44 of 44" in out and "false alarms): 0 of 8" in out
    assert run(root, "csu_init", "--run", "--json") == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["missed"] == [] and data["summary"]["caught"] == data["summary"]["damaging"]


def test_cli_run_exits_1_when_the_validator_misses_something(root, monkeypatch, capsys):
    class Blind(RecordValidator):
        def validate(self, record):
            return ValidationReport.model_validate_json(BASE_REPORT)
    from binproof import cli  # noqa: F401
    base = RecordValidator(Analysis.open(root)).validate(load_record(RESULTS["csu_init"]))
    global BASE_REPORT
    BASE_REPORT = base.model_dump_json()
    monkeypatch.setattr(mut, "RecordValidator", Blind)
    assert run(root, "csu_init", "--run") == 1
    assert "MISSED:" in capsys.readouterr().out


def test_cli_needs_a_mode_and_modes_are_exclusive(root, capsys):
    assert run(root, "csu_init") == 2
    assert "choose one of" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        run(root, "csu_init", "--list", "--run")


def test_ids_are_stable_whatever_the_sampling(analysis):
    """`--apply M0xx` must mean the same mutant under any --per-operator / --seed."""
    full = {m.id: (m.operator, m.description) for m in plan_for(analysis, "csu_init", per_operator=0)[2].generate()}
    for seed, per in ((0, 1), (0, 2), (5, 1), (9, 3)):
        for m in plan_for(analysis, "csu_init", seed=seed, per_operator=per)[2].generate():
            assert full[m.id] == (m.operator, m.description)
    everything = plan_for(analysis, "csu_init", per_operator=1)[2].generate(everything=True)
    assert {m.id: (m.operator, m.description) for m in everything} == full


def test_apply_accepts_an_id_that_a_smaller_listing_did_not_show(root, tmp_path, analysis):
    ids_listed = {m.id for m in plan_for(analysis, "csu_init", per_operator=1)[2].generate()}
    hidden = next(m for m in plan_for(analysis, "csu_init", per_operator=0)[2].generate() if m.id not in ids_listed)
    out = tmp_path / "x.json"
    assert run(root, "csu_init", "--per-operator", "1", "--apply", hidden.id, "-o", str(out)) == 0
    assert out.is_file()


# ============== status policy v2: exact statuses and the confusion matrix ============================

@pytest.mark.parametrize("name", list(RESULTS))
def test_every_damaging_mutant_gets_exactly_the_expected_status(analysis, name):
    original, baseline, plan = plan_for(analysis, name, per_operator=0)
    s = mut.summarize(mut.run_mutations(analysis, original, plan.generate(), baseline))
    assert s["status_mismatches"] == [], s["status_mismatches"]
    assert s["status_exact"] == s["status_graded"] > 100
    for expected, row in s["confusion"].items():          # the confusion matrix is purely diagonal
        assert set(row) == {expected}, (expected, row)


def test_partially_verified_is_reserved_for_partial_support(analysis):
    pooled = {}
    for name in RESULTS:
        original, baseline, plan = plan_for(analysis, name, per_operator=0)
        for o in mut.run_mutations(analysis, original, plan.generate(), baseline):
            if o.status_ok is not None:
                pooled[(name, o.mutation.id)] = (o.mutation.operator, o.mutation.expected_status, o.status)
    partial = [v for v in pooled.values() if v[2] == "PARTIALLY_VERIFIED"]
    assert len(partial) / len(pooled) < 0.06                                    # was 81% under policy v1
    assert {v[0] for v in partial} <= {"constant_changed", "callee_wrong", "callee_fabricated", "caller_wrong"}
    assert {v[2] for v in pooled.values()} == {"PARTIALLY_VERIFIED", "UNVERIFIED", "INVALID_EVIDENCE", "CONTRADICTED"}


def test_policy_v1_shows_the_problem_this_milestone_fixed(analysis):
    original, baseline, plan = plan_for(analysis, "csu_init", per_operator=0)
    outcomes = mut.run_mutations(analysis, original, plan.generate(), baseline, status_policy="v1")
    s = mut.summarize(outcomes)
    assert s["missed"] == [] and s["status_graded"] == 0                         # still detects everything...
    flagged = [o for o in outcomes if o.mutation.expect == "flag" and o.status]
    share = sum(o.status == "PARTIALLY_VERIFIED" for o in flagged) / len(flagged)
    assert share > 0.7                                                           # ...but calls it all PARTIALLY_VERIFIED


def test_semantic_gap_mutants_are_a_tracked_baseline_not_misses(analysis):
    """Wrong meaning + real evidence. Deterministic layers cannot see these yet; this pins today's baseline so the
    semantic stages have a number to beat (update `caught` when they land)."""
    for name in RESULTS:
        original, baseline, plan = plan_for(analysis, name, per_operator=0)
        outcomes = mut.run_mutations(analysis, original, plan.generate(), baseline)
        s = mut.summarize(outcomes)
        assert s["semantic_gap"]["total"] >= 4 and s["semantic_gap"]["caught"] == 0
        assert s["missed"] == [] and s["caught"] == s["damaging"]                # and they never count as misses
        assert all(o.mutation.category == mut.SEMANTIC for o in outcomes if o.result.startswith("gap_"))


def test_cli_run_prints_the_confusion_matrix(root, capsys):
    assert run(root, "csu_init", "--run") == 0
    out = capsys.readouterr().out
    assert "Status confusion matrix" in out and "Exact status reached:" in out and "Semantic-gap mutants" in out
    assert "INVALID_EVIDENCE" in out and "CONTRADICTED" in out


def test_cli_run_fails_when_only_the_status_is_wrong(root, monkeypatch, capsys):
    """A validator that still detects everything but lumps it into the wrong status must not pass."""
    real = RecordValidator.validate

    class Lumping(RecordValidator):
        def validate(self, record):
            rep = real(self, record).model_copy(deep=True)
            for c in rep.claims:
                if c.status.value == "INVALID_EVIDENCE":
                    c.status = type(c.status).PARTIALLY_VERIFIED
            return rep
    monkeypatch.setattr(mut, "RecordValidator", Lumping)
    assert run(root, "csu_init", "--run") == 1
    out = capsys.readouterr().out
    assert "WRONG STATUS:" in out and "wanted INVALID_EVIDENCE" in out
    assert "Damaging mutants caught: 44 of 44" in out                                # detection alone would have passed


def test_apply_states_the_exact_expected_status_and_marks_gap_mutants(root, tmp_path, capsys, analysis):
    _, _, plan = plan_for(analysis, "csu_init", per_operator=0)
    by_op = {}
    for m in plan.generate():
        by_op.setdefault(m.operator, m)
    out = tmp_path / "m.json"
    run(root, "csu_init", "--apply", by_op["quote_fabricated"].id, "-o", str(out))
    assert "(exactly INVALID_EVIDENCE)" in capsys.readouterr().out
    run(root, "csu_init", "--apply", by_op["negated_true_callee"].id, "-o", str(out))
    assert "(exactly CONTRADICTED)" in capsys.readouterr().out
    gap = next(m for m in by_op.values() if m.category == mut.SEMANTIC)
    run(root, "csu_init", "--apply", gap.id, "-o", str(out))
    assert "NOT expected to be caught yet" in capsys.readouterr().out


def test_cli_status_policy_flag(root, capsys):
    assert run(root, "csu_init", "--run", "--status-policy", "v1") == 0
    out = capsys.readouterr().out
    assert "Exact status reached" not in out and "Damaging mutants caught: 44 of 44" in out
