#!/usr/bin/env bash
# Inbound routing scan: for every docs/status/TRACKER-<counterpart>.md, list the
# packets in that counterpart's outbox dated ON OR AFTER our watermark.
#
# Why this exists: conformance `ROUTING-2026-11-28-f-entity-core-py-...` was
# addressed To: us and sat unread for three days, because that tracker's
# watermark had not moved since 2026-11-20 and nothing listed what had arrived.
#
# Read-only, and NO git in a sibling tree: the tip is read from `.git/refs` (or
# `packed-refs`) as a file. The sibling checkout is whatever is on disk, NOT a
# fetch, and the output says so. Dates come from FILENAMES, never mtime.
# Both homes are globbed (docs/outbox and docs/archive/outbox); a counterpart
# with neither, or no tree at all, is printed as such, never as zero.
#
# A packet addressed to someone else that cites one of OUR filings (`SA-PY-N`)
# is listed too, tagged `SA-PY`: arch ruled SA-PY-57 on 2026-09-13 in a packet
# to go, nobody relayed it, and py held the ambiguity open until 2026-12-07.
# A ruling about us is inbound whoever it is addressed to.
#
# Usage: scripts/inbound-scan.sh [--all]   (--all: also packets not naming us)
set -euo pipefail

ME="entity-core-py"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIBLINGS="$(dirname "$ROOT")"
SHOW_ALL="${1:-}"
status=0

tip_of() {
    local git="$1/.git" ref
    ref="$(sed -n 's#^ref: ##p' "$git/HEAD" 2>/dev/null || true)"
    [ -n "$ref" ] || { echo "?"; return; }
    if [ -f "$git/$ref" ]; then
        cut -c1-8 "$git/$ref"
    else
        awk -v r="$ref" '$2 == r { print substr($1, 1, 8) }' "$git/packed-refs" 2>/dev/null || echo "?"
    fi
    echo "${ref#refs/heads/}" >&3
}

for tracker in "$ROOT"/docs/status/TRACKER-*.md; do
    cp="$(basename "$tracker" .md)"; cp="${cp#TRACKER-}"
    # Bold (this repo's trackers) or backticks (`../meta-tools/inbox mark`).
    mark="$(grep -m1 -oE 'through (\*\*|`)[0-9]{4}-[0-9]{2}-[0-9]{2}(\*\*|`)' "$tracker" | grep -oE '[0-9-]{10}' || true)"
    tree="$SIBLINGS/$cp"
    # The meta repo is not a sibling: this tree's checkout sits inside it.
    [ -d "$tree" ] || [ "$(basename "$(dirname "$SIBLINGS")")" != "$cp" ] || tree="$(dirname "$SIBLINGS")"
    if [ -z "$mark" ]; then
        echo "== $cp: NO WATERMARK LINE in $(basename "$tracker")"; status=1; continue
    fi
    if [ ! -d "$tree" ]; then
        echo "== $cp: COULD NOT LOOK (no tree at $tree), watermark $mark"; status=1; continue
    fi
    homes=()
    for h in docs/outbox docs/archive/outbox; do [ -d "$tree/$h" ] && homes+=("$tree/$h"); done
    if [ "${#homes[@]}" -eq 0 ]; then
        echo "== $cp: NO OUTBOX in either home, watermark $mark"; status=1; continue
    fi
    branch="$( { tip_of "$tree" >/dev/null; } 3>&1 )"
    echo "== $cp: watermark $mark, on disk $branch @ $(tip_of "$tree" 3>/dev/null) (not fetched)"
    find "${homes[@]}" -maxdepth 1 -name 'ROUTING-*.md' -printf '%f\t%h\n' | sort |
    while IFS=$'\t' read -r name dir; do
        date="${name:8:10}"
        [[ "$date" < "$mark" ]] && continue
        header="$(head -12 "$dir/$name")"
        # A field's value runs until the next bold label or a blank line: a
        # `**To:**` that wraps puts a recipient on a line of its own (go
        # `-14-e` named py on its second line, and this read only the first).
        field() {
            awk -v lab="$1" '
                $0 ~ "^\\*\\*" lab ":\\*\\*" { on = 1; print; next }
                on && (/^\*\*[A-Za-z]+:\*\*/ || /^[[:space:]]*$/) { on = 0 }
                on { print }' <<<"$header" | tr '\n' ' '
        }
        to="$(field To)"
        cc="$(field cc)"
        if grep -q "$ME" <<<"$to"; then tag="TO US"
        elif grep -q "$ME" <<<"$cc"; then tag="cc us"
        elif grep -qE 'SA-PY-[0-9]+' "$dir/$name"; then tag="SA-PY"
        else tag=""; fi
        [ -z "$tag" ] && [ "$SHOW_ALL" != "--all" ] && continue
        printf '  %-6s %s%s\n' "$tag" "$name" "$([ "$dir" != "${homes[0]}" ] && echo "  [archive]")"
    done
done
exit $status
