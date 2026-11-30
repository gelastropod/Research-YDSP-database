# Research-YDSP-database

A block-aligned document store built on top of the
[`fde-drive-0`](../Research-YDSP/Research-YDSP/fde-drive-0) encryption
constructions. It exists to **demonstrate ciphertext-level attacks against an
encrypted NoSQL-style database** and to compare how AES-ECB, AES-XTS and the
XEX ratchet construction behave under the same attacker.

## Threat model

- The database image file is the "disk". A legitimate client (`dem_db`) reads
  and writes it exclusively through `fde_encrypt`/`fde_decrypt`, one 4 KiB
  sector per FDE data unit (block indices 0–255, exactly as in
  `fde-drive-0`'s drive model).
- The attacker (`dem_att`) can read and write the raw ciphertext image — the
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
make                    # builds build/dem_db and build/dem_att
make FDE_DIR=/path/to/fde-drive-0   # if the sibling lives elsewhere
make OPENSSL_PREFIX=$HOME/openssl   # if system OpenSSL is older than 3.0.13
```

`FDE_DIR` defaults to the first of `../Research-YDSP/Research-YDSP/fde-drive-0`
and `../Research-YDSP/fde-drive-0` that exists.

OpenSSL must be **3.0.13 or newer**: `fde_worker_init` sets up an XEX-HMAC
RIPEMD-160 digest for every scheme (ECB included), and older default
providers lack it, so `create` fails with
`failed to configure XEX-HMAC digest RIPEMD-160`. On older systems build
3.0.13 into a prefix and pass `OPENSSL_PREFIX`.

The FDE sources are compiled in place from `$(FDE_DIR)` — nothing is copied.

A second record format, `ltr80`, models a CFTC Large Trader positions file:
80-byte records = 5 blocks each, 51 records + 1 trailer block per sector.
It exists to show **record-granular equality patterns**: an adversary who
knows the `record -> security` mapping from a previous leak can see *which*
records changed across encrypted snapshots — under ECB/XTS all changed
records are pinpointed; under the ratchet only the first changed record in
a sector is visible.

## Run the showcase

```sh
make demo               # or: sh scripts/demo.sh [ecb xts xex-blake3 ...]
make demo-ltr           # ltr80 variant: scripts/demo-ltr.sh
```

Manual tour:

```sh
build/dem_db create db.img --scheme ecb --sectors 4
build/dem_db seed   db.img --scheme ecb        # 50 demo documents
build/dem_db snap   db.img snap.img            # attacker's "before" copy

build/dem_att dump  db.img --sector 0          # ECB-penguin tag view
build/dem_att infer db.img --field role --self 0
build/dem_att transplant db.img --from 1 --to 0 --field role
build/dem_att rollback snap.img db.img --record 2
build/dem_att corrupt db.img --record 5 --field note
build/dem_att diff snap.img db.img

build/dem_db get    db.img --scheme ecb --id 0
build/dem_db verify db.img --scheme ecb

# ltr80 variant (add --fmt ltr80 to every command):
build/dem_db create ltr.img --scheme xts --fmt ltr80 --sectors 2
build/dem_db seed   ltr.img --scheme xts --fmt ltr80
build/dem_db snap   ltr.img ltr.snap
build/dem_db put    ltr.img --scheme xts --fmt ltr80 --id 10 --long 9999999
build/dem_att diff  ltr.snap ltr.img --fmt ltr80   # which record changed?
build/dem_att infer ltr.img --fmt ltr80            # block-position clusters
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
include/db.h       block-aligned rec8 layout + slot math
include/ltr.h      ltr80 (CFTC 80 B record) layout + slot math
include/raw.h      raw image I/O (the attacker view, no crypto)
include/disk.h     sector-at-once crypt through fde_*
include/engine.h   document store API on the plaintext side
src/db.c           rec8 pack/unpack, canaries, field names
src/ltr.c          ltr80 pack/parse/seed/verify/list
src/raw.c          file-backed raw device I/O
src/disk.c         encrypted-sector read/write
src/engine.c       format/get/put/list/verify/seed through fde_*
src/dem_db.c       legitimate client CLI (has keys)
src/dem_att.c      attacker CLI (raw ciphertext only, no crypto)
scripts/demo.sh    the rec8 showcase
scripts/demo-ltr.sh  the ltr80 showcase (equality patterns / snapshot diff)
docs/attacks.md    per-attack mechanics and expected results
```
