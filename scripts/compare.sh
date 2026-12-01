#!/bin/sh
# CRLF-safe bootstrap: if this file was saved with CR line endings, run a
# CR-stripped copy of itself, then exit. The '#' swallows a stray \r.
if [ -z "${__lf_ok+x}" ]; then __lf_ok=1; export __lf_ok; tr -d '\r' <"$0" | sh -s -- "$@"; exit $?; fi #
# Concise ltr80 showcase: the real attack commands, output trimmed to the
# lines that matter. One screen per scheme.
#
#   sh scripts/compare.sh [schemes...]
#
# Environment: DB=build/dem_db ATT=build/dem_att WORK=demo-out-ltr

set -u
DB=${DB:-build/dem_db}
ATT=${ATT:-build/dem_att}
WORK=${WORK:-demo-out-ltr}
SCHEMES="${*:-ecb xts xex-blake3}"

mkdir -p "$WORK"

say() { printf '\n=== %s ===\n' "$*"; }

for S in $SCHEMES; do
    IMG="$WORK/cmp-$S.img"
    SNAP="$WORK/cmp-$S.snap"

    say "scheme: $S"
    "$DB" create "$IMG" --scheme "$S" --fmt ltr80 --sectors 2 >/dev/null \
        || exit 1
    "$DB" seed   "$IMG" --scheme "$S" --fmt ltr80 >/dev/null || exit 1
    "$DB" snap   "$IMG" "$SNAP" || exit 1

    say "1/3  ciphertext view (first 10 records; same tag = same plaintext)"
    "$ATT" dump "$IMG" --fmt ltr80 --sector 0 --count 1 | head -14
    printf '     ...\n'
    "$ATT" dump "$IMG" --fmt ltr80 --sector 0 --count 1 | tail -2

    say "2/3  equality pattern: distinct ct values per blockpos"
    "$ATT" infer "$IMG" --fmt ltr80 | grep 'distinct'

    say "3/3  trades on recs 10/30/45 -> attacker's snapshot diff"
    for R in 10 30 45; do
        "$DB" put "$IMG" --scheme "$S" --fmt ltr80 --id "$R" \
            --long 9999999 >/dev/null || exit 1
    done
    "$ATT" diff "$SNAP" "$IMG" --fmt ltr80 | grep 'sector'
done

say "how to read it"
cat <<'EOF'
  1/3  ecb: repeated tags in b0/b4 = shared record structure leaks.
       xts/ratchet: every tag unique.
  2/3  ecb: ~2-10 distinct values per position = clusters to mine.
       xts/ratchet: ~102 = no equality pattern.
  3/3  ecb/xts: 3 runs of changed blocks -> all 3 traded securities named.
       ratchet: 1 run to sector end -> only the first change visible.
EOF
