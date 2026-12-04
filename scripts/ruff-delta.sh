#!/bin/sh
# Ruff findings per changed Python file, BASE (default HEAD) against the working
# tree, read through `git show` so the working tree never moves. Exits 1 if any
# file got worse.
#
# Why it exists: the tree-wide count is standing debt (AGENTS.md, *Build & test*),
# so a change is judged by its delta, and the obvious way to take one — stash,
# count, pop — moved the tree under a background `make test` twice
# (docs/agents/memory/BUILD-TOOLCHAIN-AND-ENVIRONMENT.md).
#
#   RUFF  the ruff command (default `ruff`; the Makefile passes the dev image's)
#   BASE  the commit to compare against (default HEAD)
set -eu
RUFF=${RUFF:-ruff}
BASE=${BASE:-HEAD}

files=$( { git diff --name-only "$BASE" -- '*.py'; git ls-files --others --exclude-standard -- '*.py'; } | sort -u)
if [ -z "$files" ]; then
    echo "no changed Python files against $BASE"
    exit 0
fi

count() { grep -c ':[0-9][0-9]*:[0-9][0-9]*:' || true; }

worse=0
for f in $files; do
    [ -f "$f" ] || continue
    # Both sides through stdin: a path argument and a stdin file are not
    # filtered alike, and in the dev image the asymmetry read 17 -> 0.
    after=$($RUFF check --output-format concise --stdin-filename "$f" - < "$f" 2>/dev/null | count)
    if git cat-file -e "$BASE:$f" 2>/dev/null; then
        before=$(git show "$BASE:$f" | $RUFF check --output-format concise --stdin-filename "$f" - 2>/dev/null | count)
    else
        before=0
    fi
    echo "$before -> $after  $f"
    if [ "$after" -gt "$before" ]; then worse=1; fi
done
exit $worse
