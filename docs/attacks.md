# Attacks against the encrypted document store

Two record layouts are supported: `rec8` (default, 128 B docs, every field
one block, attacks 1-6) and `ltr80` (80 B CFTC-style records, 5 blocks each,
attack 7).

Notation: `P_j`/`C_j` are the j-th plaintext/ciphertext block *inside one
4 KiB sector* (`j = 0..255`), `S` is the sector index, `I_j` the in-sector
block index. The three compared constructions, as implemented in
`fde-drive-0`:

```
ECB:      C_j = AES_K(P_j)
XTS:      C_j = AES_K1(P_j ⊕ T_j) ⊕ T_j,   T_j = AES_K2(S)·α^j
XEX ratchet:  C_j = AES_Kd(P_j ⊕ Δ_j) ⊕ Δ_j,  Δ_j = KH(Kh, S ‖ I_j ‖ C_{j-1})
```

(`Kd`/`Kh` are the `xts_k1`/`hash_key` members of `fde_keys`.)

Everything below is executed by `dem_att`, which only reads/writes raw
ciphertext. Detection claims refer to `dem_db verify`, which checks each
record's `magic`/`tail` canaries and the sector trailer record.

---

## 1. Equality / frequency inference

**Command:** `dem_att infer db.img --field role --self 0`

The `role` field has a two-value domain (`user`, `admin`). The attacker also
owns one record (rec 0, "mallory") and knows their own plaintext — a standard
assumption (an inside user, or any value the attacker chose).

- **ECB**: `C = E(P)` — same plaintext block ⇒ same ciphertext, everywhere in
  the image. `infer` reports exactly 3 distinct `role` values over 124 slots:
  `user` (46 occupied records), `admin` (4), and zero (the empty slots). Since
  rec 0's role is `user`, every record in rec 0's cluster is `user`; the other
  occupied cluster is `admin` (recs 1, 17, 29, 41 — check with `list`). Same
  attack on `country`, `balance`; the constant `magic`/`tail`/empty-slot
  blocks also leak the entire layout for free.
- **XTS**: `T_j` differs per `(sector, index)` ⇒ every `role` ciphertext is
  distinct. Nothing to cluster.
- **XEX ratchet**: `Δ_j` additionally depends on `C_{j-1}` ⇒ distinct
  everywhere, even for identical plaintext at the same index of different
  sectors.

## 2. Cut-and-paste (controlled block substitution)

**Command:** `dem_att transplant db.img --from 1 --to 0 --field role`

The attacker copies the ciphertext of victim rec 1's `role` block over
mallory's `role` block.

- **ECB**: `E("admin")` decrypts to `admin` wherever it lands. Mallory's
  record now reads `role: "admin"`. All canaries intact — **silent and
  surgical**.
- **XTS**: the tweak binds `(sector, index)`, so a foreign block decrypts to
  an unpredictable garbage block. The write is not controlled, but it is
  still silent (1 damaged block, no canary hit).
- **XEX ratchet**: the pasted block garbles `role`, *and* `Δ_{next}` was
  computed over the original `C_j`, so the following `balance` block also
  garbles. Any single-block graft corrupts two blocks — the attacker's
  precision is gone even when it stays below the canaries.

## 3. Record erasure

**Command:** `dem_att transplant db.img --from 60 --to 1 --field magic --blocks 8`

Empty slots are zero plaintext. Rec 60 is empty; cloning its 8 blocks over
rec 1.

- **ECB**: `E(0)` blocks decrypt to zeros ⇒ rec 1 legitimately reads as
  *empty*. A record vanished and `verify` is clean — **silent delete**.
  (Equally: any record can be *duplicated* by cloning.)
- **XTS/XEX**: the foreign blocks decrypt to garbage ⇒ rec 1 is a corrupt
  non-empty record → `verify` flags it. Under XEX rec 2's `magic` garbles too.

## 4. Rollback (replay)

**Sequence:** `snap` → `put --id 2 --balance 1` →
`dem_att rollback snap.img db.img --record 2`

- **ECB / XTS**: restoring rec 2's 8 old blocks restores the old plaintext —
  balance is `250` again — with zero side effects: neighbouring records are
  cryptographically independent. **Silent rollback.**
- **XEX ratchet**: rec 2 also rolls back (the restored chain is
  self-consistent), *but* the last restored block is not the `C_{j-1}` that
  rec 3's `Δ` was computed over — rec 3's first block, its `magic` canary,
  garbles. `verify` flags rec 3: **the rollback is detected downstream**.
  The attack "works" but cannot hide.

## 5. Blast radius

**Commands:** `dem_att corrupt db.img --record 5 --field role`,
`--field note`

One ciphertext block is flipped. ECB/XTS: exactly that block's plaintext is
lost — `role` garbles, everything else verifies. XEX ratchet: the block and
its successor garble — `role`+`balance`. Corrupting `note` (field 6) reaches
the `tail` canary (field 7): ECB/XTS still verify clean, XEX flags
`rec 5: bad tail`.

## 6. Change footprint (snapshot diff)

**Sequence:** `snap` → `put --id 2 --balance 1` → `dem_att diff snap.img db.img`

An attacker comparing two stolen snapshots sees:

- **ECB/XTS**: exactly rec 2's `balance` block changed — surgical record-level
  change tracking. (ECB additionally reveals *what* — the new block equals the
  blocks of other records whose balance is `1`... if such a plaintext existed.)
- **XEX ratchet**: every block from rec 2's `balance` to the end of the
  sector changed — an avalanche footprint. The attacker still learns roughly
  where the write started, but cannot tell which later blocks were rewritten.

## 7. Equality patterns in ltr80 (`--fmt ltr80`)

A second record format models a **CFTC Large Trader** positions file: fixed
80-byte records = exactly 5 AES blocks, 51 records + one trailer block per
sector. Fields straddle blocks (no single-block field), so the showcase here
is *record-granular*: the adversary previously saw the plaintext file, knows
`record i -> security i`, and loses access except to ciphertext.

**Commands:** `dem_att infer db.img --fmt ltr80`,
`dem_att infer db.img --fmt ltr80 --whole`,
`dem_att diff snap.img db.img --fmt ltr80`

- **Block-position equality (ECB only)**: equal plaintext *in the same byte
  range* of two records produces an equal ciphertext block. The seeded file
  shares report type/firm/reserved prefixes, so block 0 (cols 1-16) and
  block 4 (cols 65-80, mostly reserved/option-2 spaces) cluster across most
  records — the file's *skeleton* is visible. XTS and the ratchet show 51+
  distinct values per position: nothing clusters.
- **Whole-record equality (ECB only)**: `--whole` clusters records whose 5
  ciphertext blocks are all identical — two identical positions are visible
  as duplicates.
- **Snapshot diff — the headline attack**: `snap` -> three `put`s adjusting
  `long`/`short` on records 10, 30, 45 -> `diff`.
  - **ECB/XTS**: three isolated one-block changes at `blockpos 3`
    (cols 49-64, the position fields). The adversary sees exactly which
    securities' positions changed — repeated observations across snapshots
    reveal trading frequency and rebalancing patterns without any decryption.
  - **XEX ratchet**: the change at rec 10 re-randomizes every block to the
    end of the sector; the diffs for recs 30 and 45 are absorbed into that
    avalanche. The adversary learns *a* change occurred near rec 10 and
    nothing about later records — matching the "first modified block is
    identifiable, subsequent changes are obscured" property.
- **Tamper detection**: `verify` parses each record against the format spec
  (printable, right-justified numerics, choice fields, reserved spaces). A
  single garbled block under any scheme almost always fails parse — but under
  the ratchet the *neighbour* record's first block garbles too, so tampering
  is not just detected, it is provably non-local.

## What is *not* defended

- **Whole-sector (or whole-image) rollback** is undetectable under all three:
  a sector restored in full is a self-consistent ciphertext. Freshness needs
  an external version/MAC — the ratchet is not AEAD.
- All constructions are deterministic; identical rewrites produce identical
  ciphertext. The ratchet improves *confidentiality margin* (no codebook,
  malleability propagation) — it is not a substitute for integrity
  protection.
- `verify`'s canaries are a demo device standing in for application-level
  integrity checks (checksums, signatures, Merkle structures).
