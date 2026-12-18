# Pass-Reduced MD2 Preimages and Fixed-CV MITM Complexity Model

Verified **1-block unpadded** (`md2-compress`, 16 bytes, no RFC 1319 padding or checksum block) preimages for pass-reduced MD2 (`N = 2..6` passes, up to 33.33%) and a counting-verified indirect-matching MITM complexity model for full 18-pass MD2 with fixed chaining value, together with a standalone zero-dependency RFC 1319 verifier:

```bash
python3 verify.py                 # RFC 1319 self-tests + 15/15 verified preimages + controls
python3 verify.py --check-model   # also verify the N=18 and MD2-4 counting model
```

`verify.py` implements RFC 1319 MD2 (including the published checksum erratum), self-tests
against all **7 RFC 1319 Appendix A.5 test vectors**, verifies the N1 degeneracy property,
verifies every entry in [`preimages.json`](preimages.json), confirms every found block is
bytewise distinct from the source block used to generate its target, and checks `N ± 1`
and 1-bit-flip negative controls.

## Summary: Measured Preimages vs. Complexity Model

We strictly separate **measured concrete preimages** from **verified counting-model bounds**:

### (a) Measured, verified preimages (`md2-compress`, standard IV = `00..00`)

Task: one raw 16-byte message block `M`, standard MD2 chaining value `H = 0^128`,
compression truncated to `N` passes (`0..18`; `N = 18` is full MD2). MD2 has no
feed-forward; the output is `X[0..15]`. Targets are generated from seeded source blocks
(`seed=20261008`) because for `N <= 16` only a $2^{-8(17-N)}$ fraction of 16-byte outputs
is reachable (the left 16 columns impose `17 - N` checks). The solver never sees the source
block, and every verified preimage is distinct from its source block.

| Passes (`N`) | Status | Verified blocks | Notes |
|---:|---|---:|---|
| 1 | Degenerate | — | Output `X[0..15]` is independent of `M` (checked in `verify.py`) |
| **2** | **Solved (3/3)** | 3 | `<0.2 s` per target on 1 CPU core |
| **3** | **Solved (3/3)** | 3 | `<0.2 s` per target on 1 CPU core |
| **4** | **Solved (3/3)** | 3 | `<0.7 s` per target on 1 CPU core |
| **5** | **Solved (3/3)** | 3 | 1/3 in 48.5 s on 2013 Xeon E5-2650 v2 (120 s budget); 3/3 in 17.4–56.4 s on Apple Silicon (1 core) |
| **6** | **Solved (3/3)** | 3 | 3/3 (`4.921 s, 145.882 s, 170.520 s` on Apple M1 Max 8T at `5.50–5.57 B/s` via `code/md2_n6.c` Diagonal-NEON) |

### (b) Model + planted-mechanism verification for full 18-pass MD2 (fixed CV)

- **Indirect partial matching (`mitm_eval_sep`):** Extending the Aoki–Sasaki indirect
  matching principle to the MD2 byte grid produces design `(6, 4, 0)` for full `N = 18`
  MD2 compression (fixed chaining value `H`):
  - **Direct matching (`mitm_eval`):** **$2^{96}$** in this planning model (Muller, Asiacrypt
    2004 slides report **$2^{95}$** time, or $2^{104}$ for all solutions).
  - **Indirect matching (`mitm_eval_sep`, design `(6, 4, 0)`):** **$2^{88}$ time**
    ($2^8 \cdot (2^{80} + 2^{80} + 2^{80}) \approx 2^{89.6}$ byte-list operations) and
    **$2^{80}$ memory**.
- **Counting-mechanism verification (two independent checks):**
  1. **Exact width-4 toy `MD2-4` (`N = 6`, `code/pruef_breite.py`):** predicted
     `eMatch = 3` (direct) vs `2` (indirect) matches measured `3.000` vs `1.999–2.000`,
     and full enumeration finds the source block plus a second reference-verified solution.
  2. **Planted full `N = 18` sub-instances (`code/pruef18.py`):** `3 + 3` free guess bytes
     with remaining guess bytes planted from 20 random source blocks — direct matching
     produces 24 false hits across 20 runs (predicted 1/run) while indirect matching produces
     0 false hits (predicted $2^{-8}$/run) and recovers 20/20 source blocks with $2^{16}$
     L-table entries.
- **Notes:** `N = 18` ($2^{88}$ time / $2^{80}$ memory) is a counting-verified complexity bound (no full-size run executed); `code/gen_c.py` stores L-tables in a `uint64_t`-indexed array with 64-bit FNV-1a match keys for the concrete `N <= 5` and planted checks, so a full-size $2^{80}$-entry matching run would require a separate external-storage / wider-key implementation. KMMT (J. Cryptology 2010) fixed-CV comparison and padded MD2 (`md2-padded`) are out of scope.

## Files

- [`verify.py`](verify.py) — standalone zero-dependency RFC 1319 MD2 verifier, negative controls, and `--check-model`
- [`preimages.json`](preimages.json) — 15 verified `md2-compress` preimages (`N = 2..6`, 3 per step)
- [`code/`](code/) — sanitized planning model, C code generator, standalone `md2_n6.c` C11/NEON solver, and verification scripts
- [`METHOD.md`](METHOD.md) — byte-grid formulation, indirect matching, and cost table (`N = 2..18`)
- [`LICENSE`](LICENSE) — MIT License (Nikolaos Ioannidis)

## Citation

See [`CITATION.cff`](CITATION.cff) (or GitHub's *Cite this repository* button). To reference a specific result, cite the commit SHA:

```bibtex
@misc{ioannidis2026md2,
  title={Pass-Reduced {MD2} Preimages and Fixed-{CV} {MITM} Complexity Model},
  author={Ioannidis, Nikolaos},
  year={2026},
  publisher={GitHub},
  howpublished={\url{https://github.com/aimbit-ni/md2-preimages}}
}
```

## License

MIT, see [`LICENSE`](LICENSE).
