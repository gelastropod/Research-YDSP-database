# Research-YDSP-database

A fixed-length-record data file built on top of the
[`fde-drive-0`](../Research-YDSP/fde-drive-0) encryption constructions. It
exists to **demonstrate ciphertext-level attacks against an encrypted
structured data file** and to compare how AES-ECB, AES-XTS and the XEX
ratchet construction behave under the same attacker.

## Scenario

An investment firm stores proprietary positions as fixed-length records in a
structured data file, following industry formats such as the CFTC Large
Trader Reporting layout. An adversary who previously saw the plaintext file
retains the `record -> security` mapping after losing access to current
plaintext. Comparing successive encrypted disk snapshots then reveals:

- **ECB**: the file's structural skeleton (repeated blocks) and which
  records/securities changed — position adjustments are pinpointed.
- **XTS**: no structural leak, but changed records are still pinpointed.
- **XEX ratchet**: a record edit avalanches to the end of its 4 KiB sector —
  the first changed record is identifiable, but *which* later records
  changed is obscured.

## Threat model

- The data file is the "disk". A legitimate client (`dem_db`) reads and
  writes it exclusively through `fde_encrypt`/`fde_decrypt`, one 4 KiB
  sector per FDE data unit (block indices 0–255, exactly as in
  `fde-drive-0`'s drive model).
- The attacker (`dem_att`) can read and write the raw ciphertext file — the
  stolen-disk / malicious-storage assumption. **The attacker binary does not
  even link the crypto code.**
- Keys are the fixed `fde_default_keys` from `fde-drive-0` (demo only).

## Layout — `ltr80` (CFTC Large Trader records)

```
sector (4 KiB = 256 blocks)             record (80 B = 5 blocks)
+------+------+-----+-------+------+    +---+---+---+---+---+
| rec0 | rec1 | ... | rec50 | TRLR |    | b0| b1| b2| b3| b4|
+------+------+-----+-------+------+    +---+---+---+---+---+
 51 slots x 80 B                        16 B each
 1 spare block = sector trailer
```

An 80-byte record is exactly **5 AES blocks** and never straddles a sector,
so a record maps 1:1 onto a 5-block span — but individual *fields* straddle
block boundaries:

| block | cols | fields inside |
|---|---|---|
| b0 | 1–16  | report type, firm, reserved, account[1-9] |
| b1 | 17–32 | account[10-12], report date, exchange, put/call, commodity1[1-2] |
| b2 | 33–48 | commodity1[3-5], expiration, strike[1-5] |
| b3 | 49–64 | strike[6-7], exercise, **long position**, short[1-6] |
| b4 | 65–80 | short[7], commodity2, expiration2, reserved, record type |

Consequences:

- **b0** is a *structure block*: report type + firm + reserved + the
  account's leading zeros are shared by most records → one big equality
  cluster under ECB.
- **b3** is the *position block*: the `long`/`short` position quantities
  live almost entirely in cols 49–64 → a position adjustment is a
  1-block change at `blockpos 3`.
- No field occupies exactly one block, so attacks are *record-granular*:
  which records are equal, and which records changed — not surgical
  single-field edits.
- `verify` uses **spec-validity parsing** as the canary (right-justified
  numerics, choice fields, reserved spaces, printable AN) instead of magic
  bytes: a garbled block almost always fails to parse.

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

## Run the showcase

```sh
make compare            # concise run: tag view, equality pattern, snapshot diff
make demo-ltr           # full unabridged version + tamper step
```

Manual tour:

```sh
build/dem_db create ltr.img --scheme xts --fmt ltr80 --sectors 2
build/dem_db seed   ltr.img --scheme xts --fmt ltr80   # 58 position records
build/dem_db snap   ltr.img ltr.snap                   # attacker's "before" copy

build/dem_att dump  ltr.img --sector 0 --fmt ltr80     # ciphertext tag view
build/dem_att infer ltr.img --fmt ltr80                # block-position clusters
build/dem_att infer ltr.img --fmt ltr80 --whole        # duplicate records

build/dem_db put    ltr.img --scheme xts --fmt ltr80 --id 10 --long 9999999
build/dem_att diff  ltr.snap ltr.img --fmt ltr80       # which records changed?
```

Repeat with `--scheme ecb` and `--scheme xex-blake3` (any `fde_scheme`
works: `ctr-aes`, `cbc-blake3`, `xex-siphash`, ...).

## What falls out (details in [docs/attacks.md](docs/attacks.md))

| observation | ECB | XTS | XEX ratchet |
|---|---|---|---|
| block-position equality (file skeleton) | **leaks** | hidden | hidden |
| whole-record duplicates | **leaks** | hidden | hidden |
| which records changed (snapshot diff) | **pinpointed** | **pinpointed** | only first-in-sector |
| single-block tamper blast radius | 1 block | 1 block | **2 blocks** (garbles neighbour) |
| whole-sector/image rollback | silent | silent | silent* |

\* none of these constructions provides freshness or authenticity — a real
deployment still needs MACs/versioning. The ratchet's contribution is
**propagation**: it removes the attacker's blockwise precision and turns
partial tampering into forward corruption that spec-validity parsing (or
any application-level checksum) can detect.

## Also in the tree: `rec8`

An earlier layout (`--fmt rec8`, the default) models a document store with
128 B records where every field is exactly one block. It enables
*field-granular* attacks the ltr80 format does not — cut-and-paste of a
single field, record erasure, canary mechanics — see `docs/attacks.md`
sections 1–6 and `make demo`.

## Files

```
include/ltr.h      ltr80 (CFTC 80 B record) layout + slot math
include/db.h       rec8 block-aligned layout + slot math (legacy demo)
include/raw.h      raw image I/O (the attacker view, no crypto)
include/disk.h     sector-at-once crypt through fde_*
include/engine.h   record store API on the plaintext side
src/ltr.c          ltr80 pack/parse/seed/verify/list
src/db.c           rec8 pack/unpack, canaries, field names
src/raw.c          file-backed raw device I/O
src/disk.c         encrypted-sector read/write
src/engine.c       format/get/put/list/verify/seed through fde_*
src/dem_db.c       legitimate client CLI (has keys)
src/dem_att.c      attacker CLI (raw ciphertext only, no crypto)
scripts/compare.sh   concise ltr80 run (the demo to present)
scripts/demo-ltr.sh  full ltr80 showcase
scripts/demo.sh      the rec8 showcase
docs/attacks.md    per-attack mechanics and expected results
```
