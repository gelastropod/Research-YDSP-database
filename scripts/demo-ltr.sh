#!/bin/sh
# CRLF-safe bootstrap: if this file was saved with CR line endings, run a
# CR-stripped copy of itself, then exit. The '#' swallows a stray \r.
if [ -z "${__lf_ok+x}" ]; then __lf_ok=1; export __lf_ok; tr -d '\r' <"$0" | sh -s -- "$@"; exit $?; fi #
# ltr80 showcase: a CFTC Large Trader-style positions file (80-byte records,
# 5 blocks each, 51 records + 1 trailer block per sector). The headline
# attack is snapshot comparison: the attacker knows the record -> security
# mapping from a previous leak and watches WHICH records changed.
#
#   sh scripts/demo-ltr.sh [schemes...]
#
# Environment: DB=build/dem_db ATT=build/dem_att WORK=demo-out-ltr

set -u
DB=${DB:-build/dem_db}
ATT=${ATT:-build/dem_att}
WORK=${WORK:-demo-out-ltr}
SCHEMES="${*:-ecb xts xex-blake3}"

mkdir -p "$WORK"

say()  { printf '\n=== %s ===\n' "$*"; }

for SCHEME in $SCHEMES; do
    IMG="$WORK/ltr-$SCHEME.img"
    SNAP="$WORK/ltr-$SCHEME.snap"

    say "scheme: $SCHEME"
    "$DB" create "$IMG" --scheme "$SCHEME" --fmt ltr80 --sectors 2 || exit 1
    "$DB" seed   "$IMG" --scheme "$SCHEME" --fmt ltr80 || exit 1
    "$DB" snap   "$IMG" "$SNAP" || exit 1

    say "OBSERVE  raw ciphertext, sector 0 (5 tag columns = 5 record blocks)"
    "$ATT" dump "$IMG" --fmt ltr80 --sector 0 --count 1

    say "OBSERVE  equality pattern per block position + whole records"
    "$ATT" infer "$IMG" --fmt ltr80

    say "TRADES   positions change on records 10, 30 and 45"
    "$DB" put "$IMG" --scheme "$SCHEME" --fmt ltr80 --id 10 --long 9999999 \
        || exit 1
    "$DB" put "$IMG" --scheme "$SCHEME" --fmt ltr80 --id 30 --short 1111111 \
        || exit 1
    "$DB" put "$IMG" --scheme "$SCHEME" --fmt ltr80 --id 45 --long 0000001 \
        || exit 1

    say "ATTACK   snapshot diff: which securities traded?"
    "$ATT" diff "$SNAP" "$IMG" --fmt ltr80

    say "ATTACK   corrupt rec 20's last block: does the neighbour garble?"
    "$ATT" corrupt "$IMG" --fmt ltr80 --record 20 --blockpos 4
    "$DB" get    "$IMG" --scheme "$SCHEME" --fmt ltr80 --id 20
    "$DB" get    "$IMG" --scheme "$SCHEME" --fmt ltr80 --id 21
    "$DB" verify "$IMG" --scheme "$SCHEME" --fmt ltr80

    say "restore image"
    "$DB" snap "$SNAP" "$IMG"
done

say "expected results (see docs/attacks.md)"
cat <<'EOF'
  snapshot diff after 3 trades   ECB / XTS              XEX ratchet
    which records changed        all three identified   only the first (rec 10)
                                 (3 one-block runs)     avalanche to sector end
                                                        hides recs 30 + 45
  block-position equality        ECB: shared prefixes   distinct everywhere
    (report/firm, reserved,      form clusters;
      option-2 tail)             XTS/ratchet: hidden
  1-block tamper                 parse fails on that   parse fails on that
                                 record only           record AND its neighbour
                                                       (chain propagation)
EOF
