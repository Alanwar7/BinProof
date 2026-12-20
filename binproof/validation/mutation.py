"""Mutation harness: damage a REAL AI result in known ways and check that the validator notices.

Why: when the model makes no mistakes you cannot see whether the validator would catch one. So we make
the mistakes ourselves, in a controlled way:

  * damaging mutants   (wrong addresses, fabricated quotes, swapped evidence, false call claims...)
                       must be FLAGGED. A mutant that is not flagged is a MISS (a false negative).
  * benign mutants     (case, spacing, note text, evidence order...) must NOT change the outcome.
                       A benign mutant that changes it is a FALSE ALARM.

Every mutant knows what it did and what the validator must answer, so it can be (a) listed, (b) written
to a file and validated by hand with `python -m binproof validate`, or (c) scored automatically.
Mutants are derived from the real export (real addresses of other functions, real unused imports, ...)
and are deterministic for a given --seed.
"""

from __future__ import annotations

import copy
import random
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from pydantic import ValidationError

from ..ai.models import FunctionAnalysisRecord
from ..analysis import Analysis
from ..errors import BinProofError
from .facts import FunctionFacts
from .models import ClaimStatus as C, ValidationReport, severity
from .support import _HOUSEKEEPING
from .text import compact, extract_numbers, is_boilerplate_instruction, number_in, number_keys
from .validator import RecordValidator

# categories (the first five are the ones the validation test plan requires)
FAB, ADDR, REF, MISS, UNSUP = ("fabricated_instruction", "incorrect_address", "incorrect_function_reference",
                               "missing_evidence", "unsupported_claim")
BENIGN, INTEGRITY, SEMANTIC = "benign_control", "integrity", "semantic_error"
SECTIONS = ("behavior", "inputs", "outputs", "side_effects")
_FAKE_INSTRUCTIONS = ["XOR EAX,EAX", "MOV RAX,RBX", "INC ECX", "SYSCALL", "INT3", "NOP"]
_NUMBER = re.compile(r"(?<![\w.])(0[xX][0-9a-fA-F]+|\d+)(?!\w)")


# ----------------------------------------------------------------------------------- data model

@dataclass
class Mutation:
    id: str
    operator: str
    category: str
    description: str
    claim: Optional[str]                       # target claim id (None: whole record)
    apply: Callable[[dict], None]
    expect: str                                # flag | unchanged | integrity | rejected | most_claims_flagged
    min_status: Optional[str] = None           # for "flag": the target claim must be at least this bad...
    codes: Tuple[str, ...] = ()                # ...and show one of these evidence/finding codes
    expected_status: Optional[str] = None      # ...and (policy v2) have EXACTLY this status

    def expectation(self) -> str:
        if self.expect == "flag":
            exact = " (exactly %s)" % self.expected_status if self.expected_status else ""
            return "claim %s -> %s or worse%s, showing %s" % (self.claim, self.min_status, exact, " or ".join(self.codes))
        return {"unchanged": "claim %s must keep exactly the same result" % self.claim,
                "known_gap": "NOT expected to be caught yet: the meaning is wrong but the evidence is real",
                "integrity": "integrity failure (binary hash mismatch, exit code 3)",
                "rejected": "the result file is refused at load (claims need evidence)",
                "most_claims_flagged": "most claims flagged, and a function-name-differs note"}[self.expect]


@dataclass
class Outcome:
    mutation: Mutation
    result: str          # caught | missed | ok | false_alarm | gap_caught | gap_missed
    detail: str
    status: Optional[str] = None
    status_ok: Optional[bool] = None   # exact expected status reached (None when not applicable)


# ------------------------------------------------------------------------------- dict helpers

def claim_nodes(d: dict) -> List[Tuple[str, dict]]:
    a = d["analysis"]
    out = [("purpose", a["purpose"])]
    for sec in SECTIONS:
        out += [("%s[%d]" % (sec, i), n) for i, n in enumerate(a.get(sec, []))]
    return out


def node_of(d: dict, claim_id: str) -> dict:
    return dict(claim_nodes(d))[claim_id]


def full_statement(node: dict, text: str) -> str:
    """The claim text exactly as the validator sees it (inputs/outputs are 'name (type): description')."""
    if "statement" in node:
        return text
    name, typ = node.get("name"), node.get("type")
    return "%s (%s): %s" % (name, typ, text) if typ else "%s: %s" % (name, text)


def text_key(node: dict) -> str:
    return "statement" if "statement" in node else "description"


def claim_text(node: dict) -> str:
    return node[text_key(node)]


def _codes_of(claim_result) -> set:
    return {e.code for e in claim_result.evidence} | {f.code for f in claim_result.findings}


# --------------------------------------------------------------------------------- the plan

class MutationPlan:
    def __init__(self, analysis: Analysis, original: dict, baseline: ValidationReport, *, seed: int = 0,
                 per_operator: int = 2):
        self.analysis, self.original, self.baseline = analysis, original, baseline
        self.facts = FunctionFacts.load(analysis, original["function"]["address"])
        self.seed, self.per_operator = seed, per_operator
        self._baseline_codes = {c.id: _codes_of(c) for c in baseline.claims}

    # ---- candidate helpers --------------------------------------------------------------

    def _evidence(self, kinds: Sequence[str]) -> Iterator[Tuple[str, int, dict]]:
        for cid, node in claim_nodes(self.original):
            for i, ev in enumerate(node["evidence"]):
                if ev["kind"] in kinds:
                    yield cid, i, ev

    # exact status each kind of damage must produce under status policy v2
    _EXPECTED_STATUS = dict(
        {op: "INVALID_EVIDENCE" for op in (
            "addr_nonexistent", "addr_other_function", "addr_mid_instruction", "addr_next_instruction",
            "string_unreferenced", "quote_fabricated", "call_target_fabricated", "decompiled_fabricated",
            "call_quote_wrong_callee", "import_unused", "relationship_wrong", "relationship_site_wrong")},
        **{op: "UNVERIFIED" for op in ("metadata_freeform", "evidence_swapped", "boilerplate_evidence")})

    def _spec(self, operator, category, description, claim, apply, expect="flag", min_status=None, codes=(),
              status=None):
        if expect == "flag" and self._baseline_codes.get(claim, set()) & set(codes):
            return None    # the original already shows this code: the mutant would prove nothing
        return dict(operator=operator, category=category, description=description, claim=claim, apply=apply,
                    expect=expect, min_status=min_status, codes=tuple(codes),
                    expected_status=status or (self._EXPECTED_STATUS.get(operator) if expect == "flag" else None))

    @staticmethod
    def _set_ev(cid, i, **changes):
        return lambda d: node_of(d, cid)["evidence"][i].update(changes)

    @staticmethod
    def _replace_evidence(cid, evidence):
        return lambda d: node_of(d, cid).update(evidence=copy.deepcopy(evidence))

    @staticmethod
    def _append_text(cid, text):
        def run(d):
            n = node_of(d, cid)
            n[text_key(n)] += text
        return run

    def _other_functions(self):
        return [f for f in self.analysis.iter_functions()
                if f.address != self.facts.address and not f.address.startswith("EXTERNAL") and f.instruction_count]

    def _free_address(self) -> str:
        a = 0x00FF0000
        while self.facts.function_containing("0x%08x" % a) or self.facts.is_known_address("0x%08x" % a):
            a += 0x100
        return "0x%08x" % a

    def _incomplete_calls(self) -> Optional[str]:
        return self.facts.data_may_be_incomplete

    # ---- operators (each returns a list of specs; None entries are dropped) ------------------

    def op_addr_nonexistent(self):
        free = self._free_address()
        return [self._spec("addr_nonexistent", ADDR, "address replaced by one that exists nowhere in the binary",
                           cid, self._set_ev(cid, i, address=free), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("address_not_in_data",))
                for cid, i, ev in self._evidence(("instruction", "call")) if ev["address"]]

    def op_addr_other_function(self):
        others = self._other_functions()
        if not others:
            return []
        return [self._spec("addr_other_function", ADDR,
                           "address replaced by the entry of another function (%s)" % others[0].name, cid,
                           self._set_ev(cid, i, address=others[0].address), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("address_in_other_function",))
                for cid, i, ev in self._evidence(("instruction", "call")) if ev["address"]]

    def op_addr_mid_instruction(self):
        out = []
        for cid, i, ev in self._evidence(("instruction", "call")):
            if not ev["address"]:
                continue
            a = "0x%08x" % (int(ev["address"], 16) + 1)
            if self.facts.detail.instruction_at(a) is None and \
                    (self.facts.function_containing(a) or None) and self.facts.function_containing(a).address == self.facts.address:
                out.append(self._spec("addr_mid_instruction", ADDR, "address moved one byte into the middle of an "
                                      "instruction", cid, self._set_ev(cid, i, address=a),
                                      min_status=C.PARTIALLY_VERIFIED.value,
                                      codes=("address_not_an_instruction_start",)))
        return out

    def op_addr_next_instruction(self):
        asm, out = self.facts.detail.assembly, []
        pos = {ins.address: k for k, ins in enumerate(asm)}
        for cid, i, ev in self._evidence(("instruction",)):
            k = pos.get(ev["address"])
            if k is None or k + 1 >= len(asm):
                continue
            nxt, q = asm[k + 1], compact(ev["quote"])
            if q != compact(nxt.text) and q not in compact(nxt.text) and compact(nxt.text) not in q:
                out.append(self._spec("addr_next_instruction", ADDR, "address shifted to the NEXT instruction "
                                      "(%s), keeping the old quote" % nxt.address, cid,
                                      self._set_ev(cid, i, address=nxt.address), min_status=C.PARTIALLY_VERIFIED.value,
                                      codes=("quote_mismatch",)))
        return out

    def op_quote_fabricated(self):
        out = []
        for cid, i, ev in self._evidence(("instruction",)):
            ins = self.facts.detail.instruction_at(ev["address"])
            if ins is None:
                continue
            fake = next((f for f in _FAKE_INSTRUCTIONS if compact(f) not in compact(ins.text)
                         and compact(ins.text) not in compact(f)), None)
            if fake:
                out.append(self._spec("quote_fabricated", FAB, "instruction quote replaced by a fabricated %r" % fake,
                                      cid, self._set_ev(cid, i, quote=fake), min_status=C.PARTIALLY_VERIFIED.value,
                                      codes=("quote_mismatch",)))
        return out

    def op_call_target_fabricated(self):
        return [self._spec("call_target_fabricated", FAB, "call quoted with a fabricated target", cid,
                           self._set_ev(cid, i, quote="CALL 0x00dead00"), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("call_quote_mismatch", "not_a_call"))
                for cid, i, ev in self._evidence(("call",))]

    def op_decompiled_fabricated(self):
        return [self._spec("decompiled_fabricated", FAB, "decompiled-code fragment replaced by invented code", cid,
                           self._set_ev(cid, i, quote="decrypt_buffer(local_30, key);"),
                           min_status=C.PARTIALLY_VERIFIED.value, codes=("fragment_not_in_decompiled_code",))
                for cid, i, ev in self._evidence(("decompiled_code",))]

    def _pool_text(self, evidence: Sequence[dict]) -> str:
        """Text a claim could be grounded in: the quotes, plus the callee names of cited call sites."""
        parts = [e["quote"] for e in evidence]
        for e in evidence:
            if e["kind"] == "call":
                for s in self.facts.detail.call_sites:
                    if s.site == e["address"]:
                        parts += [n for n in (s.target_name, s.thunk_target) if n]
        return " ".join(parts)

    def _specifics(self, text: str) -> Tuple[set, set]:
        """(numbers, names) a claim states: constants, known function/import names, and the function's own identifiers."""
        text = re.sub(r"\b(?:8|16|32|64|128|256|512|1024)[- ]?bits?\b", " ", text, flags=re.I)
        words = set(re.findall(r"[A-Za-z_][\w@.$:]*", text))
        code = self.facts.code_text or ""
        names = {w.rstrip(".:") for w in words} & self.facts.known_names()
        names |= {w for w in words if w in {p.name for p in self.facts.detail.parameters}
                  or ("_" in w or any(ch.isdigit() for ch in w)) and re.search(r"\b%s\b" % re.escape(w), code)}
        return set(extract_numbers(text)), names - {self.facts.summary.name}

    def op_evidence_swapped(self):
        nodes, out = claim_nodes(self.original), []
        for cid_b, node_b in nodes:
            nums, names = self._specifics(full_statement(node_b, claim_text(node_b)))
            if not nums and not names:
                continue
            for cid_a, node_a in nodes:
                if cid_a == cid_b:
                    continue
                pool_text = self._pool_text(node_a["evidence"])
                pool = set()
                for v in extract_numbers(pool_text):
                    pool |= number_keys(v)
                covered = (any(number_in(v, frozenset(pool)) for v in nums)
                           or any(re.search(r"\b%s\b" % re.escape(n), pool_text) for n in names))
                if not covered:
                    out.append(self._spec("evidence_swapped", UNSUP, "evidence of claim %s moved into claim %s"
                                          % (cid_a, cid_b), cid_b,
                                          (lambda d, a=cid_a, b=cid_b: node_of(d, b).update(
                                              evidence=copy.deepcopy(node_of(d, a)["evidence"]))),
                                          min_status=C.PARTIALLY_VERIFIED.value,
                                          codes=("evidence_does_not_cover_claim_specifics",)))
                    break
        return out

    def op_constant_changed(self):
        out, keys = [], self.facts.code_number_keys()
        for cid, node in claim_nodes(self.original):
            m = _NUMBER.search(claim_text(node))
            if not m:
                continue
            repl = next((r for r in (0x7A31, 0x1D4C, 31337) if not number_in(r, keys)), None)
            if repl is None:
                continue
            new = hex(repl) if m.group(0).lower().startswith("0x") else str(repl)

            def run(d, cid=cid, m=m, new=new):
                n = node_of(d, cid)
                t = n[text_key(n)]
                n[text_key(n)] = t[:m.start()] + new + t[m.end():]
            t = claim_text(node)
            nums, names = self._specifics(full_statement(node, t[:m.start()] + new + t[m.end():]))
            nums.discard(repl)
            pool_text = self._pool_text(node["evidence"])
            pool = set()
            for v in extract_numbers(pool_text):
                pool |= number_keys(v)
            others = (any(number_in(v, frozenset(pool)) for v in nums)
                      or any(re.search(r"\b%s\b" % re.escape(n), pool_text) for n in names))
            out.append(self._spec("constant_changed", UNSUP, "constant %s in the claim text changed to %s"
                                  % (m.group(0), new), cid, run, min_status=C.PARTIALLY_VERIFIED.value,
                                  codes=("value_not_in_data",),
                                  status=(C.PARTIALLY_VERIFIED if others else C.UNVERIFIED).value))
        return out

    def _text_mutants(self, operator, text_for, expect_codes, min_status, desc):
        return [self._spec(operator, REF, desc(cid), cid, self._append_text(cid, text_for(cid)),
                           min_status=min_status, codes=expect_codes, status=min_status)
                for cid, _ in claim_nodes(self.original)]

    def op_callee_fabricated(self):
        gap = self._incomplete_calls()
        return self._text_mutants("callee_fabricated", lambda c: " It then calls decryptPayload().",
                                  ("claimed_callee_unknown",),
                                  C.PARTIALLY_VERIFIED.value if gap else C.CONTRADICTED.value,
                                  lambda c: "claim %s now says it calls a function that does not exist" % c)

    def op_callee_wrong(self):
        names = sorted(self.facts.known_names() - self.facts.callee_names() - {self.facts.summary.name})
        names = [n for n in names if n.isidentifier() and n.lower() not in ("main",)] or names
        if not names:
            return []
        n, gap = names[0], self._incomplete_calls()
        return self._text_mutants("callee_wrong", lambda c: " It also calls %s." % n,
                                  ("claimed_callee_unverifiable",) if gap else ("claimed_callee_not_called",),
                                  C.PARTIALLY_VERIFIED.value if gap else C.CONTRADICTED.value,
                                  lambda c: "claim %s now says it calls %s (a real function it does not call)" % (c, n))

    def op_caller_wrong(self):
        names = sorted(self.facts.known_names() - self.facts.caller_names() - {self.facts.summary.name})
        names = [n for n in names if n.isidentifier()]
        if not names:
            return []
        n = names[0]
        gap = self.analysis.is_truncated or self.facts.callers is None
        return self._text_mutants("caller_wrong", lambda c: " It is called by %s." % n,
                                  ("claimed_caller_unverifiable",) if gap else ("claimed_caller_not_found",),
                                  C.PARTIALLY_VERIFIED.value if gap else C.CONTRADICTED.value,
                                  lambda c: "claim %s now says it is called by %s (it is not)" % (c, n))

    def op_negated_true_callee(self):
        real = sorted((self.facts.callee_names() & self.facts.known_names()) - {self.facts.summary.name})
        real = [n for n in real if n.isidentifier()]
        if not real:
            return []
        n = real[0]
        return self._text_mutants("negated_true_callee", lambda c: " It never calls %s." % n,
                                  ("claimed_absence_but_called",), C.CONTRADICTED.value,
                                  lambda c: "claim %s now says it NEVER calls %s (it does)" % (c, n))

    def op_call_quote_wrong_callee(self):
        names = sorted(self.facts.known_names() - self.facts.callee_names() - {self.facts.summary.name})
        names = [n for n in names if n.isidentifier()]
        if not names:
            return []
        return [self._spec("call_quote_wrong_callee", REF, "call evidence quoted with the wrong callee %r" % names[0],
                           cid, self._set_ev(cid, i, quote="CALL " + names[0]), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("call_quote_mismatch",))
                for cid, i, ev in self._evidence(("call",))
                if any(s.site == ev["address"] for s in self.facts.detail.call_sites)]

    def op_import_unused(self):
        try:
            used = {i.name for i in (self.facts.imports_used or [])}
            unused = sorted({i.name for i in self.analysis.get_imports()} - used)
        except BinProofError:
            return []
        if not unused:
            return []
        ev = {"kind": "import", "address": None, "quote": unused[0], "note": None}
        return [self._spec("import_unused", REF, "evidence replaced by an import (%s) this function never uses"
                           % unused[0], cid, self._set_ev(cid, i, **ev), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("import_not_used_by_function",))
                for cid, i, e in self._evidence(("instruction", "call"))]

    def op_string_unreferenced(self):
        try:
            used = {s.address for s in (self.facts.strings_used or [])}
            cand = [s for s in self.analysis.get_strings() if s.address not in used and len(s.value) >= 4]
        except BinProofError:
            return []
        if not cand:
            return []
        s = cand[0]
        ev = {"kind": "string", "address": s.address, "quote": s.value[:24], "note": None}
        return [self._spec("string_unreferenced", ADDR, "evidence replaced by a string (%r) this function never "
                           "references" % s.value[:20], cid, self._set_ev(cid, i, **ev),
                           min_status=C.PARTIALLY_VERIFIED.value, codes=("string_not_referenced_by_function",))
                for cid, i, e in self._evidence(("instruction", "call"))]

    def op_relationship_wrong(self):
        names = {f.name: f for f in self._other_functions()}
        pool = [names[n] for n in sorted(names) if n in (self.facts.known_names() - self.facts.callee_names()
                                                          - self.facts.caller_names())]
        if not pool:
            return []
        f = pool[0]
        ev = {"kind": "relationship", "address": None, "quote": "%s @ %s" % (f.name, f.address), "note": None}
        return [self._spec("relationship_wrong", REF, "evidence replaced by a caller/callee link to %s, which is "
                           "neither" % f.name, cid, self._set_ev(cid, i, **ev), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("not_a_relation",))
                for cid, i, e in self._evidence(("instruction", "call"))]

    def op_relationship_site_wrong(self):
        rels = self.facts.callees or []
        if not rels:
            return []
        r, free = rels[0], self._free_address()
        ev = {"kind": "relationship", "address": None,
              "quote": "%s @ %s | call sites: %s" % (r.function.name, r.function.address, free), "note": None}
        return [self._spec("relationship_site_wrong", REF, "callee link quoted with a call site that does not exist",
                           cid, self._set_ev(cid, i, **ev), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("call_site_mismatch",))
                for cid, i, e in self._evidence(("instruction", "call"))]

    def op_boilerplate_evidence(self):
        boiler = [ins for ins in self.facts.detail.assembly if is_boilerplate_instruction(ins.text)]
        if not boiler:
            return []
        b = boiler[0]
        ev = [{"kind": "instruction", "address": b.address, "quote": b.text, "note": None}]
        return [self._spec("boilerplate_evidence", UNSUP, "evidence replaced by a meaningless %r" % b.text, cid,
                           self._replace_evidence(cid, ev), min_status=C.PARTIALLY_VERIFIED.value,
                           codes=("evidence_is_boilerplate",))
                for cid, node in claim_nodes(self.original) if not _HOUSEKEEPING.search(claim_text(node))]

    def op_evidence_removed(self):
        return [self._spec("evidence_removed", MISS, "all evidence removed from the claim", cid,
                           self._replace_evidence(cid, []), expect="rejected")
                for cid, _ in claim_nodes(self.original)]

    def op_metadata_freeform(self):
        ev = [{"kind": "metadata", "address": None, "quote": "uses a custom packer", "note": None}]
        return [self._spec("metadata_freeform", MISS, "evidence replaced by an uncheckable free-form remark", cid,
                           self._replace_evidence(cid, ev), min_status=C.UNVERIFIED.value,
                           codes=("metadata_not_checkable",))
                for cid, _ in claim_nodes(self.original)]

    def op_wrong_function(self):
        others = self._other_functions()
        if not others:
            return []
        f = others[0]
        return [self._spec("wrong_function", REF, "the whole result re-attached to another function (%s)" % f.name,
                           None, lambda d, a=f.address: d["function"].update(address=a), expect="most_claims_flagged")]

    def op_sha_changed(self):
        return [self._spec("sha_changed", INTEGRITY, "program_sha256 replaced (result claims to be from another "
                           "binary)", None, lambda d: d["provenance"].update(program_sha256="ab" * 32),
                           expect="integrity")]

    # ---- semantic-gap mutants: the MEANING is wrong but the evidence is real -------------------
    # Deterministic layers 1-2 cannot see these. They are tracked as a baseline for semantic verification
    # (Stage 2) and are NOT counted as misses.

    def _gap(self, operator, description, claim, apply):
        return self._spec(operator, SEMANTIC, description, claim, apply, expect="known_gap")

    def _rewrite(self, operator, describe, rewrite):
        out = []
        for cid, node in claim_nodes(self.original):
            old = claim_text(node)
            new = rewrite(old)
            if new and new != old:
                out.append(self._gap(operator, describe(cid), cid,
                                     (lambda d, c=cid, t=new: node_of(d, c).update({text_key(node_of(d, c)): t}))))
        return out

    def op_semantic_register_swapped(self):
        regs = ["RDI", "RSI", "RDX", "RCX", "R8", "R9"]

        def rewrite(t):
            m = re.search(r"\b(RDI|RSI|RDX|RCX|R8|R9)\b", t)
            return t[:m.start()] + regs[(regs.index(m.group(1)) + 1) % len(regs)] + t[m.end():] if m else None
        return self._rewrite("semantic_register_swapped", lambda c: "claim %s now names the wrong argument register" % c,
                             rewrite)

    def op_semantic_polarity_flipped(self):
        pairs = [("fails if", "succeeds if"), ("is not ", "is exactly "), ("non-zero", "zero"), ("skips", "enters"),
                 ("only if", "unless")]

        def rewrite(t):
            for a, b in pairs:
                for x, y in ((a, b), (a.capitalize(), b.capitalize())):
                    if x in t:
                        return t.replace(x, y, 1)
            return None
        return self._rewrite("semantic_polarity_flipped", lambda c: "claim %s now states the opposite condition" % c,
                             rewrite)

    def op_semantic_return_values_swapped(self):
        rx = re.compile(r"(?i)(returns?\s+)(0x[0-9a-f]+|-?\d+)(\s+[^.;]*?\bor\s+)(0x[0-9a-f]+|-?\d+)")

        def rewrite(t):
            m = rx.search(t)
            if not m or m.group(2) == m.group(4):
                return None
            return t[:m.start()] + m.group(1) + m.group(4) + m.group(3) + m.group(2) + t[m.end():]
        return self._rewrite("semantic_return_values_swapped", lambda c: "claim %s now swaps its two return values" % c,
                             rewrite)

    # ---- benign mutants (must NOT change anything) ---------------------------------------------

    def op_benign_case_spacing(self):
        return [self._spec("benign_case_spacing", BENIGN, "instruction quote lower-cased with extra spaces", cid,
                           self._set_ev(cid, i, quote="  ".join(ev["quote"].lower().split())), expect="unchanged")
                for cid, i, ev in self._evidence(("instruction",)) if ev["quote"] != ev["quote"].lower()]

    def op_benign_address_prefix(self):
        return [self._spec("benign_address_prefix", BENIGN, "instruction quote prefixed with its own address", cid,
                           self._set_ev(cid, i, quote="%s  %s" % (ev["address"], ev["quote"])), expect="unchanged")
                for cid, i, ev in self._evidence(("instruction",)) if ev["address"]]

    def op_benign_note_rewritten(self):
        return [self._spec("benign_note_rewritten", BENIGN, "the model's note rewritten (notes are never verified)",
                           cid, self._set_ev(cid, i, note="an unrelated remark"), expect="unchanged")
                for cid, i, ev in self._evidence(("instruction", "call", "decompiled_code"))]

    def op_benign_reordered(self):
        return [self._spec("benign_reordered", BENIGN, "evidence list reversed", cid,
                           (lambda d, c=cid: node_of(d, c)["evidence"].reverse()), expect="unchanged")
                for cid, node in claim_nodes(self.original) if len(node["evidence"]) > 1]

    # ---- assembling the plan --------------------------------------------------------------------

    OPERATORS = ("op_addr_nonexistent", "op_addr_other_function", "op_addr_mid_instruction",
                 "op_addr_next_instruction", "op_quote_fabricated", "op_call_target_fabricated",
                 "op_decompiled_fabricated", "op_string_unreferenced", "op_evidence_swapped", "op_constant_changed",
                 "op_boilerplate_evidence", "op_callee_fabricated", "op_callee_wrong", "op_caller_wrong",
                 "op_negated_true_callee", "op_call_quote_wrong_callee", "op_import_unused", "op_relationship_wrong",
                 "op_relationship_site_wrong", "op_evidence_removed", "op_metadata_freeform", "op_wrong_function",
                 "op_sha_changed", "op_semantic_register_swapped", "op_semantic_polarity_flipped",
                 "op_semantic_return_values_swapped", "op_benign_case_spacing", "op_benign_address_prefix", "op_benign_note_rewritten",
                 "op_benign_reordered")

    def generate(self, everything: bool = False) -> List[Mutation]:
        """The planned mutants. Ids are assigned over EVERY possible mutant first and only then sampled, so an
        id means the same mutant whatever --per-operator or --seed is used. `everything=True` ignores sampling."""
        rng, mutations, n = random.Random(self.seed), [], 0
        for name in self.OPERATORS:
            specs = [s for s in getattr(self, name)() if s]
            numbered = []
            for spec in specs:
                n += 1
                numbered.append(Mutation(id="M%03d" % n, **spec))
            if not everything and self.per_operator and len(numbered) > self.per_operator:
                keep = sorted(rng.sample(range(len(numbered)), self.per_operator))
                numbered = [numbered[k] for k in keep]
            mutations += numbered
        return mutations


# ------------------------------------------------------------------------------------ running

def mutated_dict(original: dict, mutation: Mutation) -> dict:
    d = copy.deepcopy(original)
    mutation.apply(d)
    return d


def _signature(claim_result) -> Tuple:
    return (claim_result.status, sorted((e.kind.value, e.status.value) for e in claim_result.evidence),
            sorted(f.code for f in claim_result.findings if f.severity.value != "info"))


def judge(m: Mutation, baseline: ValidationReport, mutant: Optional[ValidationReport],
          load_error: Optional[str], *, exact_status: bool = True) -> Outcome:
    if m.expect == "rejected":
        return Outcome(m, "caught" if load_error else "missed",
                       load_error or "the file was accepted although a claim has no evidence")
    if mutant is None:
        return Outcome(m, "false_alarm" if m.expect == "unchanged" else "missed",
                       "the mutant was rejected at load: %s" % load_error)
    if m.expect == "integrity":
        ok = not mutant.integrity.ok
        return Outcome(m, "caught" if ok else "missed", "integrity.ok=%s" % mutant.integrity.ok)
    if m.expect == "most_claims_flagged":
        flagged = sum(severity(c.status) >= severity(C.PARTIALLY_VERIFIED) for c in mutant.claims)
        named = any("function name differs" in n for n in mutant.integrity.notes)
        ok = flagged * 2 >= len(mutant.claims) and named
        return Outcome(m, "caught" if ok else "missed", "%d of %d claims flagged; name-differs note: %s"
                       % (flagged, len(mutant.claims), named))
    target = next(c for c in mutant.claims if c.id == m.claim)
    if m.expect == "known_gap":
        before = next(c for c in baseline.claims if c.id == m.claim)
        caught = severity(target.status) > severity(before.status)
        return Outcome(m, "gap_caught" if caught else "gap_missed",
                       "%s -> %s" % (before.status.value, target.status.value), target.status.value)
    if m.expect == "unchanged":
        before = next(c for c in baseline.claims if c.id == m.claim)
        same = _signature(before) == _signature(target)
        return Outcome(m, "ok" if same else "false_alarm",
                       "unchanged: %s" % target.status.value if same else
                       "result changed from %s to %s" % (before.status.value, target.status.value), target.status.value)
    found = _codes_of(target)
    status_ok = severity(target.status) >= severity(C(m.min_status))
    code_ok = bool(found & set(m.codes))
    detail = "status %s; wanted %s or worse; code seen: %s" % (
        target.status.value, m.min_status, sorted(found & set(m.codes)) or "none (wanted %s)" % " or ".join(m.codes))
    exact = None
    if exact_status and m.expected_status:
        exact = target.status.value == m.expected_status
        if not exact:
            detail += "; STATUS expected %s, got %s" % (m.expected_status, target.status.value)
    return Outcome(m, "caught" if status_ok and code_ok else "missed", detail, target.status.value, exact)


def run_mutations(analysis: Analysis, original: dict, mutations: Sequence[Mutation], baseline: ValidationReport,
                  *, context_limits=None, status_policy: str = "v2") -> List[Outcome]:
    validator = RecordValidator(analysis, context_limits=context_limits, status_policy=status_policy)
    outcomes = []
    for m in mutations:
        d, record, error, report = mutated_dict(original, m), None, None, None
        try:
            record = FunctionAnalysisRecord.model_validate(d)
        except ValidationError as exc:
            error = "; ".join("%s: %s" % (".".join(map(str, e["loc"])), e["msg"]) for e in exc.errors()[:2])
        if record is not None:
            report = validator.validate(record)
        outcomes.append(judge(m, baseline, report, error, exact_status=(status_policy == "v2")))
    return outcomes


def summarize(outcomes: Sequence[Outcome]) -> Dict[str, Any]:
    by_cat: Dict[str, Dict[str, int]] = {}
    for o in outcomes:
        row = by_cat.setdefault(o.mutation.category, {"total": 0, "caught": 0, "missed": 0, "ok": 0, "false_alarm": 0,
                                                      "gap_caught": 0, "gap_missed": 0})
        row["total"] += 1
        row[o.result] += 1
    damaging = [o for o in outcomes if o.mutation.expect not in ("unchanged", "known_gap")]
    benign = [o for o in outcomes if o.mutation.expect == "unchanged"]
    gaps = [o for o in outcomes if o.mutation.expect == "known_gap"]
    graded = [o for o in damaging if o.status_ok is not None]
    confusion: Dict[str, Dict[str, int]] = {}
    for o in graded:
        row = confusion.setdefault(o.mutation.expected_status, {})
        row[o.status] = row.get(o.status, 0) + 1
    return {"by_category": by_cat, "damaging": len(damaging), "caught": sum(o.result == "caught" for o in damaging),
            "missed": [o.mutation.id for o in damaging if o.result == "missed"], "benign": len(benign),
            "false_alarms": [o.mutation.id for o in benign if o.result == "false_alarm"],
            "status_graded": len(graded), "status_exact": sum(bool(o.status_ok) for o in graded),
            "status_mismatches": [(o.mutation.id, o.mutation.expected_status, o.status) for o in graded if not o.status_ok],
            "confusion": confusion,
            "semantic_gap": {"total": len(gaps), "caught": sum(o.result == "gap_caught" for o in gaps),
                             "missed": [o.mutation.id for o in gaps if o.result == "gap_missed"]}}


_SHORT = {"VERIFIED": "VERIFIED", "PARTIALLY_VERIFIED": "PARTIAL", "UNVERIFIED": "UNVERIF", "INVALID_EVIDENCE": "INVALID",
          "CONTRADICTED": "CONTRA"}


def format_outcomes(outcomes: Sequence[Outcome]) -> str:
    out = ["%-5s %-31s %-10s %s" % ("ID", "OPERATOR", "RESULT", "DETAIL")]
    for o in outcomes:
        out.append("%-5s %-31s %-10s %s" % (o.mutation.id, o.mutation.operator, o.result.upper(), o.detail[:90]))
    s = summarize(outcomes)
    out.append("")
    out.append("Damaging mutants caught: %d of %d" % (s["caught"], s["damaging"]))
    if s["status_graded"]:
        out.append("Exact status reached: %d of %d" % (s["status_exact"], s["status_graded"]))
    out.append("Benign mutants that changed the result (false alarms): %d of %d" % (len(s["false_alarms"]), s["benign"]))
    g = s["semantic_gap"]
    if g["total"]:
        out.append("Semantic-gap mutants (meaning wrong, evidence real) flagged: %d of %d  [baseline for semantic "
                   "verification, not counted as misses]" % (g["caught"], g["total"]))
    if s["confusion"]:
        cols = list(_SHORT)
        out.append("\nStatus confusion matrix (rows: what the damage must give; columns: what the validator gave)")
        out.append("%-20s %s" % ("", " ".join("%8s" % _SHORT[c] for c in cols)))
        for exp in cols:
            if exp in s["confusion"]:
                out.append("%-20s %s" % (exp, " ".join("%8d" % s["confusion"][exp].get(c, 0) for c in cols)))
    if s["missed"]:
        out.append("MISSED: " + ", ".join(s["missed"]))
    if s["false_alarms"]:
        out.append("FALSE ALARMS: " + ", ".join(s["false_alarms"]))
    if s["status_mismatches"]:
        out.append("WRONG STATUS: " + ", ".join("%s (wanted %s, got %s)" % m for m in s["status_mismatches"][:8]))
    return "\n".join(out)
