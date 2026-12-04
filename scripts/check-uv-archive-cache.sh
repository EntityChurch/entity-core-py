#!/usr/bin/env bash
# Find truncated entries in podman's uv archive cache.
#
# ⛔ **This is the SECOND time this failure has cost a session**, and the first
# one is written up in `docs/agents/memory/BUILD-TOOLCHAIN-AND-ENVIRONMENT.md`
# with the package names and a near-identical diagnostic loop. The entry was
# right, it was findable, and it was re-derived from scratch anyway — so the
# diagnostic becomes a script the failure itself points at, rather than prose a
# reader has to think of opening.
#
# **The symptom.** `make build` / `make test` fails inside `uv sync --frozen`
# with something like:
#
#     AttributeError: module 'trove_classifiers' has no attribute 'classifiers'
#     ModuleNotFoundError: No module named 'packaging.version'
#
# ⚠ **The message blames a declaration and the declaration is fine.** An
# `archive-v0` entry has been unpacked **partially** — the package directory
# exists with its `py.typed` and metadata and without its `__init__.py` — so
# `import <pkg>` succeeds as an implicit *namespace package* and every
# attribute is missing. Nothing in the error names a cache.
#
# ⚠ **And `podman build --no-cache` does not clear it.** A `--mount=type=cache`
# volume is not a build layer; `--no-cache` rebuilds every layer against the
# same poisoned cache and fails identically. That is what makes this read like
# a code or version problem for as long as it does.
#
# ⚠ **Pinning `uv` does not fix it either**, and the `Dockerfile`'s
# `UV_VERSION` comment describes this symptom while attributing it to a uv
# version. The pin is in place and the failure still happened; the host built
# the same workspace on the same uv fine. uv was never the variable.
#
# Usage:
#   scripts/check-uv-archive-cache.sh          # report
#   scripts/check-uv-archive-cache.sh --fix    # remove only the named truncated entries
#
# ⛔ **Never bulk-`rm` `archive-v0`.** It is shared scratch under `/var/tmp`
# and other repos' builds use it. `--fix` deletes only entries this script can
# name and show to be truncated.
set -uo pipefail

FIX=0
[ "${1:-}" = "--fix" ] && FIX=1

ROOT="/var/tmp/buildah-cache-$(id -u)"
if [ ! -d "$ROOT" ]; then
	echo "no podman build cache at $ROOT — nothing to check"
	exit 0
fi

# The uv cache is the bucket holding uv's own layout, not every bucket: the
# other ids under here belong to other repos' cache mounts.
mapfile -t CACHES < <(find "$ROOT" -maxdepth 2 -type d -name archive-v0 2>/dev/null)
if [ "${#CACHES[@]}" -eq 0 ]; then
	echo "no uv archive-v0 cache under $ROOT — nothing to check"
	exit 0
fi

found=0
for archive in "${CACHES[@]}"; do
	# ⛔ **THE DISCRIMINATOR IS THE `RECORD`, NOT THE ABSENCE OF A `.py`**, and
	# the first draft of this script got that wrong in the direction that
	# matters: *"a package directory with no `.py`"* flagged **eleven** entries
	# in a bucket that `du` reports as 0 bytes — a dead placeholder bucket,
	# every package directory empty. A check that reports a clean cache as
	# broken is worse than no check, and it would have sent the next reader
	# deleting cache entries for nothing.
	#
	# So the discriminator is a **shortfall against the entry's own `RECORD`**:
	# it lists N `.py` files for this package and the directory holds fewer.
	#
	# ⛔ **IT USED TO REQUIRE *ZERO* `.py`, AND THAT MISSED THE THIRD
	# INSTANCE.** *2026-11-02.* `make test` died in `uv sync --frozen` with
	# `AttributeError: module 'pathspec' has no attribute 'GitIgnoreSpec'` —
	# the same mechanism, **partially** truncated rather than totally:
	# `pathspec/` held **3** of the 31 `.py` files its own `RECORD` lists, so
	# `import pathspec` worked, `__init__.py` was present, and the predicate
	# *"has files, none a `.py`"* said clean. **This script reported an intact
	# cache and the build failed anyway**, which is the one failure mode a check
	# exists to remove.
	#
	# ⚠ **A check derived from ONE instance encodes that instance's shape, not
	# the mechanism.** Both earlier instances happened to truncate a package to
	# nothing, so *zero* and *short* were indistinguishable in the evidence —
	# and the narrower reading shipped. Counting against the `RECORD` costs
	# nothing extra (it was already being read to decide the package had `.py`
	# files at all) and covers every degree of truncation, including the next.
	#
	# Checked against what the entry claims about itself rather than against a
	# list of package names: the six truncated the first time, the one the
	# second and the one the third were three different sets, so a name list is
	# always a list that is short by one.
	while IFS= read -r record; do
		entry="$(dirname "$(dirname "$record")")"
		grep -q '\.py,' "$record" 2>/dev/null || continue
		while IFS= read -r pkgdir; do
			[ -d "$pkgdir" ] || continue
			pkg="$(basename "$pkgdir")"
			case "$pkg" in
			*.dist-info | *.data | bin | __pycache__) continue ;;
			esac
			files="$(find "$pkgdir" -type f 2>/dev/null | wc -l)"
			[ "$files" -gt 0 ] || continue
			# What this entry's own RECORD says the package holds, and what it does.
			want="$(grep -c "^$pkg/.*\.py," "$record" 2>/dev/null)"
			[ "${want:-0}" -gt 0 ] || continue
			have="$(find "$pkgdir" -name '*.py' -not -path '*/__pycache__/*' -type f 2>/dev/null | wc -l)"
			[ "$have" -lt "$want" ] || continue
			echo "TRUNCATED: $pkgdir"
			echo "           ($have of the $want .py file(s) $(basename "$record") lists; $files file(s) total)"
			found=1
			if [ "$FIX" -eq 1 ]; then
				rm -rf "$entry"
				echo "           removed the archive entry $entry; uv will re-extract"
			fi
		done < <(find "$entry" -mindepth 1 -maxdepth 1 -type d 2>/dev/null)
	done < <(find "$archive" -mindepth 3 -maxdepth 3 -name RECORD -path '*.dist-info/*' 2>/dev/null)
done

if [ "$found" -eq 0 ]; then
	echo "uv archive cache looks intact (every entry's package dir matches its RECORD)"
	exit 0
fi

if [ "$FIX" -eq 0 ]; then
	cat <<'EOF'

Re-run with --fix to remove the entries named above, then `make build` again.
Each one re-downloads; nothing else in the cache is touched.
EOF
	exit 1
fi
echo
echo "re-run \`make build\` — the removed entries will re-download"
