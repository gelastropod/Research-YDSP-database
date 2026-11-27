# Research-YDSP-database

A block-aligned document store built on top of the
[`fde-drive-0`](../Research-YDSP/Research-YDSP/fde-drive-0) encryption
constructions. It exists to **demonstrate ciphertext-level attacks against an
encrypted NoSQL-style database** and to compare how AES-ECB, AES-XTS and the
XEX ratchet construction behave under the same attacker.

## Threat model

- The database image file is the "disk". A legitimate client (`ydspdb`) reads
  and writes it exclusively through `fde_encrypt`/`fde_decrypt`, one 4 KiB
  sector per FDE data unit (block indices 0–255, exactly as in
  `fde-drive-0`'s drive model).
- The attacker (`ydsp-att`) can read and write the raw ciphertext image — the
  stolen-disk / malicious-storage assumption. **The attacker binary does not
  even link the crypto code.**
- Keys are the fixed `fde_default_keys` from `fde-drive-0` (demo only).

## Layout — everything is one AES block

```
sector (4 KiB = 256 blocks)              record (128 B = 8 blocks)
+------+------+-----+-------+------+     +-------+-----+------+------+
| rec0 | rec1 | ... | rec30 | TRLR |     | magic | id  | user | role |
+------+------+-----+-------+------+     +-------+-----+------+------+
 32 slots x 8 blocks                     +------+-----+------+------+
 slot 31 = sector trailer                | bal  | ctry| note | tail |
                                         +------+-----+------+------+
                                         each cell = one AES block
```

- Every document field is **exactly one 16-byte block**. A field value never
  shares its block with anything else, so cutting/pasting/corrupting a
  ciphertext block maps 1:1 onto a field.
- `magic`/`tail` are constant canary blocks; slot 31 is a constant trailer
  record. They cost a little space and give `verify` something to check.
- Under the XEX ratchet (`Δ_j = KH(Kh, S ‖ I_j ‖ C_{j-1})`) the mask chains on
  the previous ciphertext block *across the whole sector* — so the chain
  crosses record boundaries and ends in the trailer. Tampering with anything
  in a sector garbles at least the next block, and `verify` sees it.

## Build

Requires `cc`, OpenSSL (`libcrypto`) and the sibling `fde-drive-0` checkout:

```sh
make                    # builds build/ydspdb and build/ydsp-att
make FDE_DIR=/path/to/fde-drive-0   # if the sibling lives elsewhere
```

The FDE sources are compiled in place from `$(FDE_DIR)` — nothing is copied.

## Run the showcase

```sh
make demo               # or: sh scripts/demo.sh [ecb xts xex-blake3 ...]
```

Manual tour:

```sh
build/ydspdb create db.img --scheme ecb --sectors 4
build/ydspdb seed   db.img --scheme ecb        # 50 demo documents
build/ydspdb snap   db.img snap.img            # attacker's "before" copy

build/ydsp-att dump  db.img --sector 0         # ECB-penguin tag view
build/ydsp-att infer db.img --field role --self 0
build/ydsp-att transplant db.img --from 1 --to 0 --field role
build/ydsp-att rollback snap.img db.img --record 2
build/ydsp-att corrupt db.img --record 5 --field note
build/ydsp-att diff snap.img db.img

build/ydspdb get    db.img --scheme ecb --id 0
build/ydspdb verify db.img --scheme ecb
```

Repeat with `--scheme xts` and `--scheme xex-blake3` (any `fde_scheme` works:
`ctr-aes`, `cbc-blake3`, `xex-siphash`, ...).

## What falls out (details in [docs/attacks.md](docs/attacks.md))

| attack | ECB | XTS | XEX ratchet |
|---|---|---|---|
| equality / frequency inference | **leaks** (codebook) | hidden | hidden |
| field cut-and-paste | **controlled write** | 1 block garbage | 2 blocks garbage |
| record erasure (clone empty slot) | **silent** | detected | detected + neighbor |
| single-record rollback | **silent** | **silent** | detected downstream |
| blast radius of 1 ct block | 1 block | 1 block | **2 blocks** |
| whole-sector/image rollback | silent | silent | silent* |

\* none of these constructions provides freshness or authenticity — a real
deployment still needs MACs/versioning. The ratchet's contribution is
**propagation**: it removes the attacker's blockwise precision and turns
partial tampering into forward corruption that cheap canaries (or any
application-level checksum) can detect.

## Files

```
include/db.h       block-aligned layout + slot math
include/raw.h      raw image I/O (the attacker view, no crypto)
include/disk.h     sector-at-once crypt through fde_*
include/engine.h   document store API on the plaintext side
src/db.c           record pack/unpack, canaries, field names
src/raw.c          file-backed raw device I/O
src/disk.c         encrypted-sector read/write
src/engine.c       format/get/put/list/verify/seed through fde_*
src/ydspdb.c       legitimate client CLI (has keys)
src/ydsp_att.c     attacker CLI (raw ciphertext only, no crypto)
scripts/demo.sh    the showcase
docs/attacks.md    per-attack mechanics and expected results
```
