"""An export containing BOTH real functions from SimpleKeyGen.

* checkSerial: reconstructed (see checkserial_fixture.py)
* __libc_csu_init (0x00101290): the REAL per-function record exported by BinProof from the real binary,
  copied verbatim from tests/data/real_function_0x00101290.json.

The neighbours of __libc_csu_init (_start, _init, frame_dummy, register_tm_clones, __do_global_dtors_aux)
are reconstructed from facts visible in the real record and the real validation report (names, call sites,
the DATA reference from _start); their code is invented and only needs to exist for the index, call graph
and cross-references.
"""

import json
import shutil
from pathlib import Path

from checkserial_fixture import make_checkserial_export
from fixture import fref, func_record, write

DATA = Path(__file__).parent / "data"
CSU, START, INIT, FRAME, DTORS, TMCLONES = (
    "0x00101290", "0x00101070", "0x00101000", "0x00101160", "0x00101110", "0x00101130")


def _index_entry(rec, address):
    return {"name": rec["name"], "address": address, "size_bytes": rec["size_bytes"],
            "instruction_count": rec["instruction_count"], "signature": rec["signature"],
            "is_thunk": rec["is_thunk"], "caller_count": 0, "callee_count": len(rec["call_sites"]),
            "decompile_status": "ok", "file": "functions/%s.json" % address}


_OLD_STRCPY, _NEW_STRCPY = "0x00101070", "0x001010a0"   # the invented strcpy thunk moves: 0x00101070 is the real _start


def make_combined_export(root: Path, *, callee_sig="undefined %s()"):
    make_checkserial_export(root)
    for path in sorted(root.rglob("*.json")):
        text = path.read_text()
        if _OLD_STRCPY in text or _OLD_STRCPY in path.name:
            path.write_text(text.replace(_OLD_STRCPY, _NEW_STRCPY))
        if _OLD_STRCPY in path.name:
            path.rename(path.with_name(path.name.replace(_OLD_STRCPY, _NEW_STRCPY)))
    real = json.loads((DATA / "real_function_0x00101290.json").read_text())
    shutil.copy(DATA / "real_function_0x00101290.json", root / "functions" / ("%s.json" % CSU))

    def stub(name, addr, size, asm, thunk=False):
        r = func_record(name, addr, asm, decomp="/* reconstructed */")
        r.update(is_thunk=thunk, parameters=[], size_bytes=size, signature=callee_sig % name)
        write(root / "functions" / ("%s.json" % addr), r)
        return r

    recs = {
        START: stub("_start", START, 0x26, [(START, "ENDBR64"), ("0x0010108a", "LEA R8,[0x00101290]")]),
        INIT: stub("_init", INIT, 0x1b, [(INIT, "ENDBR64")]),
        FRAME: stub("frame_dummy", FRAME, 4, [(FRAME, "JMP 0x00101130")], thunk=True),
        DTORS: stub("__do_global_dtors_aux", DTORS, 0x20, [(DTORS, "ENDBR64")]),
        TMCLONES: stub("register_tm_clones", TMCLONES, 0x30, [(TMCLONES, "ENDBR64")]),
    }

    idx = json.loads((root / "functions.json").read_text())
    idx["functions"] += [_index_entry(real, CSU)] + [_index_entry(r, a) for a, r in recs.items()]
    idx["functions"].sort(key=lambda f: f["address"])
    write(root / "functions.json", idx)

    cg = json.loads((root / "call_graph.json").read_text())
    for site in real["call_sites"]:
        cg["edges"].append({"from_function": CSU, "from_name": real["name"], "call_site": site["site"],
                            "to": site["target"], "to_name": site["target_name"], "to_is_external": False,
                            "thunk_target": site["thunk_target"]})
    cg["nodes"] += [{"address": CSU, "name": real["name"]}] + [{"address": a, "name": r["name"]} for a, r in recs.items()]
    write(root / "call_graph.json", cg)

    xr = json.loads((root / "xrefs.json").read_text())
    xr["xrefs"][CSU] = {"name": real["name"], "references_to": [
        {"from": "0x0010108a", "from_function": fref("_start", START), "type": "DATA", "is_call": False}]}
    for a, r in recs.items():
        xr["xrefs"][a] = {"name": r["name"], "references_to": []}
    write(root / "xrefs.json", xr)

    mf = json.loads((root / "manifest.json").read_text())
    mf["counts"]["functions"] = len(idx["functions"])
    write(root / "manifest.json", mf)
