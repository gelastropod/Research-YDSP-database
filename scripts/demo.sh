#!/bin/sh
# CRLF-safe bootstrap: if this file was saved with CR line endings, run a
# CR-stripped copy of itself, then exit. The '#' swallows a stray \r.
if [ -z "${__lf_ok+x}" ]; then __lf_ok=1; export __lf_ok; tr -d '\r' <"$0" | sh -s -- "$@"; exit $?; fi #
# End-to-end showcase: same attacks against the same database image,
# protected by ECB, XTS and the XEX ratchet respectively.
#
#   sh scripts/demo.sh [schemes...]
#
# Environment: DB=build/dem_db ATT=build/dem_att WORK=demo-out

set -u
DB=${DB:-build/dem_db}
ATT=${ATT:-build/dem_att}
WORK=${WORK:-demo-out}
SCHEMES="${*:-ecb xts xex-blake3}"

mkdir -p "$WORK"

say()  { printf '\n=== %s ===\n' "$*"; }

for SCHEME in $SCHEMES; do
    IMG="$WORK/db-$SCHEME.img"
    SNAP="$WORK/db-$SCHEME.snap"

    say "scheme: $SCHEME"
    "$DB" create "$IMG" --scheme "$SCHEME" --sectors 4 || exit 1
    "$DB" seed   "$IMG" --scheme "$SCHEME" || exit 1
    "$DB" snap   "$IMG" "$SNAP" || exit 1

    say "OBSERVE  raw ciphertext, sector 0 (identical blocks => identical tags)"
    "$ATT" dump "$IMG" --sector 0 --count 1

    say "ATTACK 1 infer the 'role' field (attacker owns record 0 = mallory)"
    "$ATT" infer "$IMG" --field role --self 0

    say "ATTACK 2 cut-and-paste: victim's role block -> mallory's role block"
    "$ATT" transplant "$IMG" --from 1 --to 0 --field role
    "$DB" get "$IMG" --scheme "$SCHEME" --id 0
    "$DB" verify "$IMG" --scheme "$SCHEME"

    say "ATTACK 3 erase a record: clone the empty slot 60 onto record 1"
    "$ATT" transplant "$IMG" --from 60 --to 1 --field magic --blocks 8
    "$DB" get "$IMG" --scheme "$SCHEME" --id 1
    "$DB" verify "$IMG" --scheme "$SCHEME"

    say "restore image"
    "$DB" snap "$SNAP" "$IMG"

    say "legitimate update: record 2 balance 100 -> 1"
    "$DB" put "$IMG" --scheme "$SCHEME" --id 2 --balance 1
    say "attacker's change footprint (ciphertext diff vs snapshot)"
    "$ATT" diff "$SNAP" "$IMG"

    say "ATTACK 4 rollback: restore record 2's old ciphertext (balance=100)"
    "$ATT" rollback "$SNAP" "$IMG" --record 2
    "$DB" get "$IMG" --scheme "$SCHEME" --id 2
    "$DB" verify "$IMG" --scheme "$SCHEME"

    say "restore image"
    "$DB" snap "$SNAP" "$IMG"

    say "ATTACK 5 garble record 5's role block (blast radius)"
    "$ATT" corrupt "$IMG" --record 5 --field role
    "$DB" get "$IMG" --scheme "$SCHEME" --id 5
    "$DB" verify "$IMG" --scheme "$SCHEME"

    say "ATTACK 6 garble record 5's note block (reaches tail canary)"
    "$ATT" corrupt "$IMG" --record 5 --field note
    "$DB" get "$IMG" --scheme "$SCHEME" --id 5
    "$DB" verify "$IMG" --scheme "$SCHEME"

    say "restore image"
    "$DB" snap "$SNAP" "$IMG"
done

say "expected results (see docs/attacks.md)"
cat <<'EOF'
                            ECB         XTS         XEX ratchet
  equality inference        LEAKS       hidden      hidden
  cut-and-paste (field)     works       garbage     garbage + next block
  record erasure (clone)    silent      detected    detected + next block
  rollback one record       silent      silent      detected downstream
  blast radius per block    1 block     1 block     2 blocks
  whole-sector rollback     silent      silent      silent (needs MAC+version)
EOF
