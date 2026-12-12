#!/usr/bin/env python3
"""Verify preimages of pass-reduced MD2 compression (RFC 1319).

Implements RFC 1319 MD2 (including the checksum erratum: C[j] ^= S[c ^ L]) from scratch
using only the Python 3 standard library.

Task (`md2-compress`): one raw 16-byte block M, standard IV (16 zero bytes), compression
truncated to the first `steps` passes (0..18; N=18 is full MD2). MD2 has no feed-forward;
the output state after `steps` passes is X[0..15].

Run:
  python3 verify.py                 # RFC self-tests + N1 degeneracy + all preimages.json + neg controls
  python3 verify.py --check-model   # also verify the MD2-4 and N18 indirect-matching counting model
  python3 verify.py --passes N --block HEX32 [--iv HEX32] [--target HEX32]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# RFC 1319, "PI_SUBST": permutation of 0..255 built from the digits of pi.
S = (
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6,
    19, 98, 167, 5, 243, 192, 199, 115, 140, 152, 147, 43, 217, 188,
    76, 130, 202, 30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24,
    138, 23, 229, 18, 190, 78, 196, 214, 218, 158, 222, 73, 160, 251,
    245, 142, 187, 47, 238, 122, 169, 104, 121, 145, 21, 178, 7, 63,
    148, 194, 16, 137, 11, 34, 95, 33, 128, 127, 93, 154, 90, 144, 50,
    39, 53, 62, 204, 231, 191, 247, 151, 3, 255, 25, 48, 179, 72, 165,
    181, 209, 215, 94, 146, 42, 172, 86, 170, 198, 79, 184, 56, 210,
    150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241, 69, 157,
    112, 89, 100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2, 27,
    96, 37, 173, 174, 176, 185, 246, 28, 70, 97, 105, 52, 64, 126, 15,
    85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197,
    234, 38, 44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65,
    129, 77, 82, 106, 220, 55, 200, 108, 193, 171, 250, 36, 225, 123,
    8, 12, 189, 177, 74, 120, 136, 149, 139, 227, 99, 232, 109, 233,
    203, 213, 254, 59, 0, 29, 57, 242, 239, 183, 14, 102, 88, 208, 228,
    166, 119, 114, 248, 235, 117, 75, 10, 49, 68, 80, 180, 143, 237,
    31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
)
assert sorted(S) == list(range(256))

FULL_PASSES = 18
IV = bytes(16)

RFC_VECTORS = (
    (b"", "8350e5a3e24c153df2275c9f80692773"),
    (b"a", "32ec01ec4a6dac72c0ab96fb34c0b5d1"),
    (b"abc", "da853b0d3f88d99b30283a69e6ded6bb"),
    (b"message digest", "ab4f496bfb2a530b219ff33031fe06b0"),
    (b"abcdefghijklmnopqrstuvwxyz", "4e8ddff3650292ab5a4108c3aa47940b"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
     "da33def2a42df13975352846c30338cd"),
    (b"1234567890" * 8, "d5976f79d83d3a0dc9806c3c66f3efd8"),
)


def compress(h: bytes, m: bytes, passes: int = FULL_PASSES) -> bytes:
    """MD2 compression over 48-byte state X = H || M || (H ^ M), truncated to `passes`."""
    if len(h) != 16 or len(m) != 16:
        raise ValueError("h and m must be 16 bytes")
    if not 0 <= passes <= FULL_PASSES:
        raise ValueError("passes must be in 0..18")
    x = list(h) + list(m) + [a ^ b for a, b in zip(h, m)]
    t = 0
    for j in range(passes):
        for k in range(48):
            x[k] ^= S[t]
            t = x[k]
        t = (t + j) & 0xFF
    return bytes(x[:16])


def pad(msg: bytes) -> bytes:
    i = 16 - (len(msg) % 16)
    return msg + bytes([i]) * i


def checksum(padded: bytes) -> bytes:
    """RFC 1319 checksum (with the published erratum: C[j] ^= S[c ^ L])."""
    c = [0] * 16
    last = 0
    for off in range(0, len(padded), 16):
        for j in range(16):
            c[j] ^= S[padded[off + j] ^ last]
            last = c[j]
    return bytes(c)


def digest(msg: bytes, passes: int = FULL_PASSES) -> bytes:
    p = pad(msg)
    p += checksum(p)
    h = IV
    for off in range(0, len(p), 16):
        h = compress(h, p[off:off + 16], passes)
    return h


def selftest() -> None:
    for msg, want in RFC_VECTORS:
        got = digest(msg).hex()
        if got != want:
            raise SystemExit(f"selftest FAILED for {msg!r}: {got} != {want}")
    # N=1 degeneracy: output after 1 pass depends only on H, never on M.
    assert compress(IV, b"\x00" * 16, 1) == compress(IV, b"\xff" * 16, 1)


def check_model() -> None:
    """Verify the grid/counting model for N=18 (direct vs indirect) and MD2-4."""
    root = Path(__file__).resolve().parent
    sys.path.insert(0, str(root / "code"))
    import gitter as G  # noqa: E402
    from gitter import Gitter, cid, mitm_eval, mitm_eval_sep  # noqa: E402

    # 1. Full MD2 (N=18, fixed CV): design (5,4,0) direct vs (6,4,0) indirect
    G.set_breite(16)
    g18 = Gitter.build(18, (), (cid(1, 47),))
    b18 = g18.base()

    gl_dir = [cid(0, 16 + i) for i in range(5)] + [cid(1, 21 + j) for j in range(4)]
    gr_dir = [cid(0, 16 + i) for i in range(5, 16)]
    r_dir = mitm_eval(g18, b18, gl_dir, gr_dir)
    assert r_dir["complete"] and r_dir["gL"] == 9 and r_dir["gR"] == 11 and r_dir["eMatch"] == 11 and r_dir["eEnd"] == -1
    cost_dir = 1 + max(r_dir["gL"], r_dir["gR"], r_dir["eMatch"])  # 12 bytes = 2^96

    gl_sep = [cid(0, 16 + i) for i in range(6)] + [cid(1, 22 + j) for j in range(4)]
    gr_sep = [cid(0, 16 + i) for i in range(6, 16)]
    r_sep_direct = mitm_eval(g18, b18, gl_sep, gr_sep)
    r_sep = mitm_eval_sep(g18, b18, gl_sep, gr_sep)
    assert r_sep_direct["match"] == 9 and r_sep_direct["eMatch"] == 11
    assert (r_sep["complete"] and r_sep["gL"] == 10 and r_sep["gR"] == 10
            and r_sep["match"] == 10 and r_sep["eMatch"] == 10 and r_sep["eEnd"] == -1
            and r_sep["trennbar_abgeleitet"] == 12)
    cost_sep = 1 + max(r_sep["gL"], r_sep["gR"], r_sep["eMatch"])  # 11 bytes = 2^88

    # 2. Width-4 toy MD2-4 (N=6): design (2,0,0) direct vs indirect
    G.set_breite(4)
    g4 = Gitter.build(6, (), (cid(1, 11),))
    b4 = g4.base()
    gl4 = [cid(0, 4 + i) for i in range(2)]
    gr4 = [cid(0, 4 + i) for i in range(2, 4)]
    r4_dir = mitm_eval(g4, b4, gl4, gr4)
    r4_sep = mitm_eval_sep(g4, b4, gl4, gr4)
    assert r4_dir["complete"] and r4_dir["match"] == 1 and r4_dir["eMatch"] == 3
    assert r4_sep["complete"] and r4_sep["match"] == 2 and r4_sep["eMatch"] == 2 and r4_sep["trennbar_abgeleitet"] == 4
    G.set_breite(16)

    print(f"model-check ok: N=18 direct=(5,4,0) gL={r_dir['gL']} gR={r_dir['gR']} eMatch={r_dir['eMatch']} "
          f"(2^{8 * cost_dir}); indirect=(6,4,0) gL={r_sep['gL']} gR={r_sep['gR']} match={r_sep['match']} "
          f"eMatch={r_sep['eMatch']} (2^{8 * cost_sep}, mem 2^{8 * r_sep['gL']}); "
          f"MD2-4 eMatch direct={r4_dir['eMatch']} indirect={r4_sep['eMatch']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--passes", type=int, default=FULL_PASSES)
    ap.add_argument("--block", help="16-byte block (hex): one compression")
    ap.add_argument("--iv", default=IV.hex(), help="chaining value for --block (hex)")
    ap.add_argument("--message", help="message (hex): padded + checksum, every compression reduced")
    ap.add_argument("--target", help="expected output (hex); exit code 1 on mismatch")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--check-model", action="store_true",
                    help="verify the MD2-4 and N=18 indirect-matching counting model")
    a = ap.parse_args(argv)

    selftest()
    if a.selftest:
        print(json.dumps({"selftest": "ok", "vectors": len(RFC_VECTORS)}))
        return 0

    if a.block is not None or a.message is not None:
        if (a.block is None) == (a.message is None):
            ap.error("give exactly one of --block / --message")
        if a.block is not None:
            out = compress(bytes.fromhex(a.iv), bytes.fromhex(a.block), a.passes)
            rec = {"mode": "compress", "passes": a.passes, "iv": a.iv, "block": a.block, "state": out.hex()}
        else:
            out = digest(bytes.fromhex(a.message), a.passes)
            rec = {"mode": "digest", "passes": a.passes, "message": a.message, "digest": out.hex()}
        if a.target is not None:
            rec["target"] = a.target.lower()
            rec["match"] = out.hex() == a.target.lower()
        print(json.dumps(rec))
        return 0 if rec.get("match", True) else 1

    print(f"self-test ok: {len(RFC_VECTORS)}/{len(RFC_VECTORS)} RFC 1319 Appendix A.5 vectors matched; N=1 degeneracy verified")

    root = Path(__file__).resolve().parent
    entries = json.loads((root / "preimages.json").read_text())
    ok = 0
    for idx, e in enumerate(entries):
        steps = e["steps"]
        iv = bytes.fromhex(e["iv_hex"])
        block = bytes.fromhex(e["block_hex"])
        src_block = bytes.fromhex(e["source_block_hex"])
        assert len(block) == 16 and len(src_block) == 16
        assert compress(iv, src_block, steps).hex() == e["target_hex"], "source block mismatch"
        distinct = block != src_block
        out = compress(iv, block, steps).hex()
        hit = out == e["target_hex"]
        flipped = bytes([block[0] ^ 1]) + block[1:]
        ctrl_step = any(compress(iv, block, n).hex() == e["target_hex"] for n in (steps - 1, steps + 1))
        ctrl_bit = compress(iv, flipped, steps).hex() == e["target_hex"]
        passed = hit and distinct and not ctrl_step and not ctrl_bit
        ok += int(passed)
        print(f"compress[{idx:02d}] steps={steps} z={e['target_index']}  target={e['target_hex']}  "
              f"distinct_from_src={distinct}  neg(N+-1,1bit)={'OK' if not (ctrl_step or ctrl_bit) else 'FAIL'}  "
              f"{'OK' if passed else 'FAIL'}")
    print(f"{ok}/{len(entries)} MD2-compress preimages verified")

    if a.check_model:
        check_model()

    print(f"TOTAL: {ok}/{len(entries)} PASS")
    return 0 if ok == len(entries) else 1


if __name__ == "__main__":
    raise SystemExit(main())
