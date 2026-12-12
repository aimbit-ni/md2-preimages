"""MD2-Kompression (Standard-IV = 0, ein roher 16-Byte-Block, N Durchlaeufe): Ziele ziehen, Plan -> C, loesen,
jede Loesung im frischen Prozess mit verify.py pruefen (+ 1-Bit-Negativkontrolle).

Ziele: aus Quellbloecken (Saat), weil fuer N <= 16 nur ein Anteil 2^-8(17-N) der 16-Byte-Werte erreichbar ist
(Pruefung im linken Block). Der Loeser sieht den Quellblock nicht.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REF = ROOT / "verify.py"
sys.path.insert(0, str(HERE))

from gen_c import generate  # noqa: E402
from gitter import cid  # noqa: E402


def ref_state(block: bytes, N: int, iv: bytes = bytes(16)) -> str:
    """Zielerzeugung ueber die Referenz als eigenen Prozess (keine gemeinsame Implementierung mit dem Loeser)."""
    out = subprocess.run([sys.executable, "-I", str(REF), "--passes", str(N), "--block", block.hex(), "--iv", iv.hex()],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["state"]


def verify(block_hex: str, N: int, target: str, iv: str = "00" * 16) -> dict:
    ok = subprocess.run([sys.executable, "-I", str(REF), "--passes", str(N), "--block", block_hex, "--iv", iv,
                         "--target", target], capture_output=True, text=True)
    rec = json.loads(ok.stdout)
    flipped = bytes.fromhex(block_hex)
    flipped = bytes([flipped[0] ^ 1]) + flipped[1:]
    neg = subprocess.run([sys.executable, "-I", str(REF), "--passes", str(N), "--block", flipped.hex(), "--iv", iv,
                          "--target", target], capture_output=True, text=True)
    nrec = json.loads(neg.stdout)
    return {"match": rec["match"] and ok.returncode == 0, "state": rec["state"],
            "neg_kontrolle_match": nrec["match"]}


def plan_for(N: int, plan: dict | None):
    """Standardplan: Nachrichtenbytes a_{n_free}..a_15 raten, die ersten 17-N festlegen (Tiefensuche)."""
    if plan is not None:
        return tuple(plan["F"]), [cid(0, 16 + i) if isinstance(i, int) else cid(*i) for i in plan["GL"]], \
            [cid(0, 16 + i) if isinstance(i, int) else cid(*i) for i in plan["GR"]]
    nf = max(0, 17 - N)
    F = tuple(range(nf))
    GL = [cid(0, 16 + i) for i in range(15, nf - 1, -1)]
    return F, GL, []


def build(N: int, plan: dict | None, outdir: Path) -> Path:
    F, GL, GR = plan_for(N, plan)
    src = generate(N, F, GL, GR)
    tag = hashlib.sha256(src.encode()).hexdigest()[:12]
    cfile = outdir / f"loeser_n{N:02d}_{tag}.c"
    exe = outdir / f"loeser_n{N:02d}_{tag}"
    cfile.write_text(src)
    if not exe.exists():
        subprocess.run(["gcc", "-O3", "-Wno-tautological-compare", "-o", str(exe), str(cfile)], check=True)
    return exe, F


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, nargs="+", required=True)
    ap.add_argument("--ziele", type=int, default=3)
    ap.add_argument("--saat", type=int, default=20261008)
    ap.add_argument("--budget", type=float, default=60.0, help="Sekunden je Ziel")
    ap.add_argument("--plan", help="JSON-Datei {N: {F, GL, GR}}")
    ap.add_argument("--out", default=str(HERE.parent / "runs"))
    a = ap.parse_args()
    outdir = Path(a.out)
    outdir.mkdir(parents=True, exist_ok=True)
    plans = json.loads(Path(a.plan).read_text()) if a.plan else {}
    log = open(outdir / "ergebnisse.jsonl", "a")
    for N in a.n:
        exe, F = build(N, plans.get(str(N)), outdir)
        for z in range(a.ziele):
            rnd = random.Random(f"{a.saat}-md2kompr-N{N}-z{z}")
            src = bytes(rnd.getrandbits(8) for _ in range(16))
            target = ref_state(src, N)
            t0 = time.time()
            rec = {"N": N, "ziel_nr": z, "saat": a.saat, "ziel": target, "loeser": exe.name, "F": list(F)}
            tries = 0
            found = None
            while time.time() - t0 < a.budget:
                fv = bytes(rnd.getrandbits(8) for _ in range(16))
                tries += 1
                try:
                    p = subprocess.run([str(exe), "00" * 16, target, fv.hex(), "1"], capture_output=True, text=True,
                                       timeout=max(1.0, a.budget - (time.time() - t0)))
                except subprocess.TimeoutExpired:
                    break
                if "UNERREICHBAR" in p.stdout:
                    rec["status"] = "unerreichbar"
                    break
                sols = [ln.split()[1] for ln in p.stdout.splitlines() if ln.startswith("LOESUNG")]
                if sols:
                    found = sols[0]
                    break
            rec["sek"] = round(time.time() - t0, 3)
            rec["festwert_versuche"] = tries
            if found:
                v = verify(found, N, target)
                rec.update({"status": "geloest" if v["match"] and not v["neg_kontrolle_match"] else "PRUEFFEHLER",
                            "block": found, "referenz": v,
                            "gleich_quellblock": found == src.hex()})
            else:
                rec.setdefault("status", f"offen bis {a.budget:.0f} s")
            print(json.dumps(rec), flush=True)
            log.write(json.dumps(rec) + "\n")
            log.flush()


if __name__ == "__main__":
    main()
