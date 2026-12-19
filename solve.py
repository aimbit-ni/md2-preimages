#!/usr/bin/env python3
"""Live arbitrary-target preimage solver for pass-reduced MD2 compression (N = 2..6).

Compiles standalone C11 solvers into a temporary build cache (never writing
binaries into the repository) and independently verifies every recovered 16-byte
block against ``verify.py`` (RFC 1319), including N-1, N+1, 1-bit flip negative
controls, and (when target is derived from a seed block) distinctness from the
source block.

Because only a 2^(-8*(17-N)) fraction of 16-byte states is reachable for N <= 16,
``--target-text`` and ``--random`` derive a 16-byte seed block, compute its
N-pass MD2 state as the target, and pass ONLY the target to the solver (never
the seed block). You can also supply any reachable 32-hex target directly via
``--target-hex``.

Examples:
  python3 solve.py --passes 4 --target-text "your-own-test-2026"
  python3 solve.py --passes 5 --random
  python3 solve.py --passes 6 --target-text "hello" --threads 8
"""
from __future__ import annotations

import argparse
import hashlib
import os
import platform
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CODE_DIR = ROOT / "code"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import verify  # noqa: E402
from gen_c import generate  # noqa: E402
from gitter import cid  # noqa: E402

ZERO_IV = bytes(16)


def find_compiler() -> str:
    for cand in (os.environ.get("CC"), "cc", "gcc", "clang"):
        if cand and shutil.which(cand):
            return cand
    raise RuntimeError("No C11 compiler found in PATH (install gcc or clang, or set CC=...)")


def cache_dir() -> Path:
    uid = os.getuid() if hasattr(os, "getuid") else 0
    tag = f"{platform.system().lower()}_{platform.machine().lower()}_{uid}"
    d = Path(tempfile.gettempdir()) / f"md2_live_solvers_{tag}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def build_n2_5(passes: int, cc: str) -> Path:
    nf = max(0, 17 - passes)
    F = tuple(range(nf))
    GL = [cid(0, 16 + i) for i in range(15, nf - 1, -1)]
    src = generate(passes, F, GL, [])
    cache = cache_dir()
    key = hashlib.sha256(f"{cc}:{passes}:{src}".encode()).hexdigest()[:12]
    cfile = cache / f"md2_n{passes:02d}_{key}.c"
    exe = cache / f"md2_n{passes:02d}_{key}"
    if not exe.is_file():
        cfile.write_text(src)
        cmd = [cc, "-O3", "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-Wno-tautological-compare", str(cfile), "-o", str(exe)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Compilation failed for MD2 N={passes}:\n{res.stderr}")
    return exe


def build_n6(cc: str) -> Path:
    src = CODE_DIR / "md2_n6.c"
    cache = cache_dir()
    key = hashlib.sha256(f"{cc}:{src}".encode()).hexdigest()[:10]
    exe = cache / f"md2_n6_{key}"
    if exe.is_file() and exe.stat().st_mtime >= src.stat().st_mtime:
        return exe
    cmd = [cc, "-O3", "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-pthread", str(src), "-o", str(exe)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Compilation failed for md2_n6.c:\n{res.stderr}")
    return exe


def check_controls(block: bytes, passes: int, target_hex: str) -> bool:
    hit = verify.compress(ZERO_IV, block, passes).hex() == target_hex
    bad_prev = verify.compress(ZERO_IV, block, passes - 1).hex() == target_hex
    bad_next = verify.compress(ZERO_IV, block, passes + 1).hex() == target_hex
    flipped = bytes([block[0] ^ 1]) + block[1:]
    bad_flip = verify.compress(ZERO_IV, flipped, passes).hex() == target_hex
    return hit and not bad_prev and not bad_next and not bad_flip


def main(argv: list[str] | None = None) -> int:
    default_threads = min(os.cpu_count() or 2, 8)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--passes", type=int, choices=(2, 3, 4, 5, 6), default=4, help="MD2 pass count (default: 4)")
    ap.add_argument("--target-hex", help="reachable 16-byte target state (32 hex chars)")
    ap.add_argument("--target-text", help="derive reachable target from any string via SHA-256 (solver never sees source block)")
    ap.add_argument("--random", action="store_true", help="derive reachable target from fresh os.urandom(16)")
    ap.add_argument("--threads", type=int, default=default_threads, help=f"CPU threads for N=6 (default: {default_threads})")
    ap.add_argument("--seed", type=int, default=1, help="solver search seed (default: 1)")
    ap.add_argument("--limit", type=float, default=120.0, help="time budget in seconds for N=2..5 (default: 120)")
    args = ap.parse_args(argv)

    if args.target_hex and args.target_text:
        ap.error("pass either --target-hex or --target-text, not both")

    src_block: bytes | None = None
    if args.target_hex:
        cleaned = args.target_hex.strip().lower()
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        if len(cleaned) != 32:
            ap.error(f"--target-hex must be 32 hex chars, got {len(cleaned)}")
        bytes.fromhex(cleaned)
        target_hex = cleaned
        origin = "explicit --target-hex"
    elif args.target_text is not None:
        src_block = hashlib.sha256(args.target_text.encode("utf-8")).digest()[:16]
        target_hex = verify.compress(ZERO_IV, src_block, args.passes).hex()
        origin = f'MD2_{args.passes}(SHA-256("{args.target_text}")[:16])'
    else:
        src_block = os.urandom(16)
        target_hex = verify.compress(ZERO_IV, src_block, args.passes).hex()
        origin = f"MD2_{args.passes}(os.urandom(16))"

    cc = find_compiler()
    t0 = time.perf_counter()

    if args.passes == 6:
        exe = build_n6(cc)
        cmd = [str(exe), target_hex, str(args.threads), str(args.seed), "16"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        wall = time.perf_counter() - t0
        if "UNREACHABLE" in proc.stdout:
            sys.exit(f"target {target_hex} is unreachable for MD2 N=6 (only 2^-88 of 128-bit states are reachable)")
        m = re.search(r"block_hex=([0-9a-fA-F]{32})", proc.stdout)
        if not m:
            sys.exit(f"no solution found (rc={proc.returncode}):\n{proc.stdout[-600:]}")
        found_hex = m.group(1).lower()
        used_threads = args.threads
    else:
        exe = build_n2_5(args.passes, cc)
        rng = random.Random(args.seed)
        found_hex = None
        while time.perf_counter() - t0 < args.limit:
            fv = bytes(rng.getrandbits(8) for _ in range(16))
            proc = subprocess.run(
                [str(exe), "00" * 16, target_hex, fv.hex(), "1"],
                capture_output=True, text=True,
                timeout=max(1.0, args.limit - (time.perf_counter() - t0)),
            )
            if "UNERREICHBAR" in proc.stdout:
                sys.exit(f"target {target_hex} is unreachable for MD2 N={args.passes}")
            sols = [ln.split()[1].lower() for ln in proc.stdout.splitlines() if ln.startswith("LOESUNG")]
            if sols:
                if src_block is None or sols[0] != src_block.hex():
                    found_hex = sols[0]
                    break
        wall = time.perf_counter() - t0
        if not found_hex:
            sys.exit(f"no distinct preimage found within {args.limit:.1f}s (try another --seed)")
        used_threads = 1

    found = bytes.fromhex(found_hex)
    ok = check_controls(found, args.passes, target_hex)
    distinct = (src_block is None) or (found != src_block)
    print(
        f"passes   {args.passes}/18 (md2-compress, 16 B)\n"
        f"origin   {origin}\n"
        f"target   {target_hex}\n"
        f"block    {found_hex}\n"
        f"wall     {wall:.4f} s ({used_threads} thread(s) on {platform.system()} {platform.machine()})\n"
        f"verified by verify.py (N+-1, 1-bit flip): {ok}"
        + (f" | distinct_from_source_block: {distinct}" if src_block is not None else "")
    )
    return 0 if (ok and distinct) else 1


if __name__ == "__main__":
    raise SystemExit(main())
