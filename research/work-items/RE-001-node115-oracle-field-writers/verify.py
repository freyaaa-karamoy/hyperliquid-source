"""Rebuild the Clearinghouse Oracle field writers (psro, pmpo/pmep, mpcg) and compare them with node 115: bytes, literals and callees.

Reads the target only; neither the node nor the harness is executed.
"""
import argparse, hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(PACKET)]
import byte_progress, elf_index, fde_extents
from objects import objects

CFG = json.loads((PACKET / "targets.json").read_text())
REL = PACKET.relative_to(ROOT).as_posix()


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / CFG["target_path"]).read_bytes()
        if sha(self.data) != CFG["target_sha256"]:
            raise SystemExit("target digest mismatch")
        self.secs = [s for s in elf_index.sections(self.data) if s["address"] and s["name"] not in (".bss", ".tbss")]
        _, fdes = fde_extents.eh_frame_records(self.data)
        self.fde = {f["start"]: f["end"] for f in fdes}

    def read(self, va, n):
        for s in self.secs:
            if s["address"] <= va and va + n <= s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return self.data[o:o + n]
        raise ValueError(hex(va))


NORM = re.compile(r"17h[0-9a-f]{16}E|[.]llvm[.][0-9]+|[.]Lanon[.][0-9a-f]+[.]")


def norm(rows):
    """Relocation rows with compiler symbol disambiguators removed (they depend on the build path)."""
    return [{**r, "symbol": NORM.sub("", r["symbol"])} for r in rows]


def build():
    """Compile the Oracle model of RE-001-node115-oracle-writers with its own build.sh and read its objects.

    A key literal is compared on CFG literal_bytes bytes: the merged string section runs on past
    the key, and the writer passes the key length.
    """
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["bash", CFG["build_script"], tmp], check=True, cwd=ROOT, capture_output=True)
        out = {}
        for k, v in objects(sorted((Path(tmp) / "oracle").glob("replies.*.rcgu.o"))).items():
            for body, rows in v:
                for r in rows:
                    if "literal" in r:
                        r["literal"] = r["literal"][:2 * CFG["literal_bytes"]]
                out.setdefault(k, []).append((body, rows))
        return out


def masked(body, rows):
    b = bytearray(body)
    for r in rows:
        b[r["offset"]:r["offset"] + 4] = bytes(4)
    return bytes(b)


def operand(t, va, r):
    disp = struct.unpack("<i", t.read(va + r["offset"], 4))[0]
    return va + r["offset"] + disp - r["addend"]


def check_literal(t, va, r):
    want = bytes.fromhex(r["literal"])
    if t.read(operand(t, va, r), len(want)) != want:
        raise ValueError(f"{va:#x}+{r['offset']:#x}: literal differs")


def inspect(t, code, va, rows):
    """Classify every relocation operand of a byte-equal body."""
    res = {"literals": 0, "callees_equal": 0, "callees_other": []}
    for r in rows:
        if "literal" in r:
            check_literal(t, va, r)
            res["literals"] += 1
            continue
        at, base = operand(t, va, r), r["symbol"].split(".llvm.")[0]
        if r["kind"] not in (2, 4):
            res["callees_other"].append([r["offset"], base, "GOT", [], None])
            continue
        cands = [c for n, v in code.items() if n.split(".llvm.")[0] == base for c in v]
        end = t.fde.get(at)
        if end and any(len(b) == end - at and masked(b, q) == masked(t.read(at, end - at), q) for b, q in cands):
            res["callees_equal"] += 1
        else:
            res["callees_other"].append([r["offset"], base, hex(at), [len(b) for b, _ in cands], end and end - at])
    return res


def compare(t, rec, body):
    if t.fde.get(rec["start"]) != rec["end"]:
        raise ValueError("FDE extent differs")
    if len(body) != rec["end"] - rec["start"] or sha(body) != rec["body_sha256"]:
        raise ValueError("body differs from its digest")
    c = byte_progress.compare(body, t.read(rec["start"], len(body)), rec["relocations"])
    if c["non_relocation_difference_offsets"]:
        raise ValueError("bytes outside relocations differ")
    for r in rec["relocations"]:
        if "literal" in r:
            check_literal(t, rec["start"], r)
    return c["raw_equal_bytes"]


def find(t, code, w, va, end):
    """Best compiled body for one window: equal bytes and literals, fewest unproven callees."""
    tb = t.read(va, end - va)
    best = None
    for name, bodies in code.items():
        for body, rows in bodies if w["symbol"] in name else ():
            if len(body) != len(tb) or masked(body, rows) != masked(tb, rows):
                continue
            try:
                info = inspect(t, code, va, rows)
            except ValueError as e:
                print("rejected:", e)
                continue
            if best is None or len(info["callees_other"]) < len(best[3]["callees_other"]):
                best = (name, body, rows, info)
    if best is None:
        raise SystemExit(f"{va:#x}: no byte-equal body with equal literals")
    return best


def generate(t):
    code, blob, recs, windows, where = build(), bytearray(), [], [], {}
    for w in CFG["windows"]:
        va = int(w["start"], 16)
        end = t.fde[va]
        name, body, rows, info = find(t, code, w, va, end)
        d = sha(body)
        if d not in where:
            where[d] = len(blob)
            blob += body
        rec = {"id": CFG["prefix"] + format(va, "x"), "label": w["label"] + f" ({va:#x})", "start": va, "end": end,
               "symbol": name, "body_offset": where[d], "body_sha256": d,
               "source_offset": where[d], "source_body_sha256": d, "relocations": rows, **info}
        rec["raw_equal_bytes"] = compare(t, rec, body)
        recs.append(rec)
        win = {"id": rec["id"], "label": rec["label"], "component": w.get("component", CFG["component"]),
               "target": "node115", "start": va, "end": end, "target_body_sha256": sha(t.read(va, end - va)),
               "source": {"path": f"{REL}/bodies.bin", "encoding": "binary", "offset": where[d], "body_sha256": d},
               "source_kind": "first-party rebuild",
               "boundary_basis": "Complete node #115 .text FDE, rustc 1.95.0 ThinLTO rebuild, literals compared",
               "evidence": f"{REL}/README.md",
               "relocations": {"path": f"{REL}/records.json", "pointer": ["records", len(recs) - 1, "relocations"]}}
        if "dependency" in w:
            win["dependency"] = w["dependency"]
        windows.append(win)
    (PACKET / "bodies.bin").write_bytes(blob)
    docs = {"records": {"target_sha256": CFG["target_sha256"], "records": recs},
            "windows": {"target": {"sha256": CFG["target_sha256"]}, "windows": windows}}
    for name, doc in docs.items():
        (PACKET / f"{name}.json").write_text(json.dumps(doc, indent=1) + "\n")


def verify(t, doc, blob):
    if doc["target_sha256"] != CFG["target_sha256"]:
        raise ValueError("target digest differs")
    if [r["start"] for r in doc["records"]] != [int(w["start"], 16) for w in CFG["windows"]]:
        raise ValueError("window list differs")
    total = raw = 0
    for r in doc["records"]:
        n = r["end"] - r["start"]
        raw += compare(t, r, bytes(blob[r["body_offset"]:r["body_offset"] + n]))
        total += n
    return len(doc["records"]), total, raw


def controls(t, doc, blob):
    """Each damaged copy must be rejected."""
    copy = lambda: json.loads(json.dumps(doc))
    tests = []
    for field, change in (("end", lambda r: r["end"] - 1), ("start", lambda r: r["start"] + 1),
                          ("body_sha256", lambda r: "0" * 64), ("relocations", lambda r: r["relocations"][1:])):
        d = copy()
        d["records"][0][field] = change(d["records"][0])
        tests.append((d, blob))
    d = copy()
    lit = next((x for r in d["records"] for x in r["relocations"] if x.get("literal")), None)
    if lit is not None:
        lit["literal"] = format(int(lit["literal"][:2], 16) ^ 1, "02x") + lit["literal"][2:]
        tests.append((d, blob))
    first = doc["records"][0]
    o, n = first["body_offset"], first["end"] - first["start"]
    used = {r["offset"] + i for r in first["relocations"] for i in range(4)}
    bad = bytearray(blob)
    bad[o + next(i for i in range(n) if i not in used)] ^= 1
    d = copy()
    for r in d["records"]:
        if r["body_offset"] == o:
            r["body_sha256"] = sha(bytes(bad[o:o + n]))
    tests.append((d, bad))
    rejected = 0
    for d, b in tests:
        try:
            verify(t, d, b)
        except ValueError:
            rejected += 1
    return rejected, len(tests)


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '$ python3 verify.py --self-test --rebuild', 'PASS windows=15 bytes=5313 raw_equal=5171 differences_outside_relocations=0 literals_equal=3 callees_equal=2', '0x520a6d0 bytes=395 raw=386 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x2e470c0 bytes=395 raw=383 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x3919330 bytes=395 raw=386 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x520a530 bytes=410 raw=401 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x2e47800 bytes=410 raw=398 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x3919be0 bytes=410 raw=401 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x520bba0 bytes=410 raw=401 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x2e49310 bytes=410 raw=398 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x391a550 bytes=410 raw=401 relocations=3 literals=0 callees_equal=0 callees_other=3', '0x520cb30 bytes=280 raw=270 relocations=3 literals=1 callees_equal=0 callees_other=2', '0x2e476e0 bytes=280 raw=268 relocations=3 literals=1 callees_equal=0 callees_other=2', '0x391b660 bytes=280 raw=270 relocations=3 literals=1 callees_equal=1 callees_other=1', '0x520bd40 bytes=276 raw=270 relocations=2 literals=0 callees_equal=0 callees_other=2', '0x2e479a0 bytes=276 raw=268 relocations=2 literals=0 callees_equal=0 callees_other=2', '0x3919d80 bytes=276 raw=270 relocations=2 literals=0 callees_equal=1 callees_other=1', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17h45222978cce2471eE 0x222dec0 [1232] 815', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17h45222978cce2471eE 0x4163250 [1232] 799', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17h45222978cce2471eE 0x52e61a0 [1232] 815', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17h4ddb5432ed986bd6E 0x2222450 [1232] 1371', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17h4ddb5432ed986bd6E 0x412e100 [1232] 1371', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17h4ddb5432ed986bd6E 0x52bd130 [1232] 1596', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hc8754d063d4ab279E 0x2211720 [] 1131', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hc8754d063d4ab279E 0x415dd70 [] 1131', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hc8754d063d4ab279E 0x52a3cd0 [] 1321', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hd68588ff079f32daE 0x22096a0 [1327] 831', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hd68588ff079f32daE 0x4135360 [1327] 831', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hd68588ff079f32daE 0x528bbf0 [1327] 831', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hd7cb3cdba72bd585E 0x21feb40 [] 815', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hd7cb3cdba72bd585E 0x412e980 [] 799', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN10serde_core3ser10Serializer11collect_map17hd7cb3cdba72bd585E 0x52ef4a0 [] 815', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN3rmp6encode3str9write_str17h4a204664facf0609E 0x25e8750 [1270] 1184', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN3rmp6encode3str9write_str17h4a204664facf0609E 0x57cf860 [1270] 1201', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h7b2f4d19cc1541f7E 0x231e050 [] 142', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h7b2f4d19cc1541f7E 0x43bd910 [] 142', 'callee not shown equal (symbol, target, compiled sizes, target size): _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h7b2f4d19cc1541f7E 0x5963a10 [] 142', 'controls rejected=6/6', 'rebuild reproduced 15/15 bodies']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

EXPECTED_WINDOWS_JSON_SHA256 = 'f091265ac784586f623dfb83da7f8f141492f44c85c1304e24bd2b4db24ba148'

def windows_json_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_WINDOWS_JSON_SHA256 else 'windows.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    if windows_json_exact_mismatch(open(_exact_dir / 'windows.json', 'rb').read()):
        raise AssertionError('windows.json exact mismatch')
    ap = argparse.ArgumentParser()
    for f in ("generate", "rebuild", "self-test"):
        ap.add_argument("--" + f, action="store_true")
    a = ap.parse_args()
    t = Target()
    if a.generate:
        generate(t)
    doc = json.loads((PACKET / "records.json").read_text())
    blob = (PACKET / "bodies.bin").read_bytes()
    n, total, raw = verify(t, doc, blob)
    lits, same = (sum(r[k] for r in doc["records"]) for k in ("literals", "callees_equal"))
    print(f"PASS windows={n} bytes={total} raw_equal={raw} differences_outside_relocations=0 "
          f"literals_equal={lits} callees_equal={same}")
    others = set()
    for r in doc["records"]:
        size = r["end"] - r["start"]
        print(hex(r["start"]), f"bytes={size}", "raw=%d relocations=%d literals=%d callees_equal=%d callees_other=%d" % (
            r["raw_equal_bytes"], len(r["relocations"]), r["literals"], r["callees_equal"], len(r["callees_other"])))
        others |= {(c[1], c[2], str(c[3]), str(c[4])) for c in r["callees_other"]}
    for c in sorted(others):
        print("callee not shown equal (symbol, target, compiled sizes, target size):", *c)
    if a.self_test:
        bad, tried = controls(t, doc, blob)
        print(f"controls rejected={bad}/{tried}")
        if bad != tried:
            raise SystemExit("a control was accepted")
    if a.rebuild:
        code = build()
        for r in doc["records"]:
            body = blob[r["body_offset"]:r["body_offset"] + r["end"] - r["start"]]
            if not any(b == body and norm(q) == norm(r["relocations"]) for v in code.values() for b, q in v):
                raise SystemExit("rebuild did not reproduce " + r["id"])
        print(f"rebuild reproduced {n}/{n} bodies")


if __name__ == "__main__":
    main()
