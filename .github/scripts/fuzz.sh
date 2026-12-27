#!/usr/bin/env bash
# Fuzz every FuzzXxx target of every package in one module, one after another.
# `make fuzz` and the nightly workflow (fuzz.yml) both run this.
#
#   bash .github/scripts/fuzz.sh <module-dir>
#
# FUZZTIME is the budget per target, as a Go duration (default 30s). GO is the
# go command to use. A failing target does not stop the others; the exit status
# is non-zero if any failed. Go writes the failing input to
# <package>/testdata/fuzz/<Target>/.
set -uo pipefail

module=${1:?usage: fuzz.sh <module-dir>}
fuzztime=${FUZZTIME:-30s}
go=${GO:-go}
cd "$module" || exit 2
trap 'exit 130' INT # Ctrl-C stops the run, not only the current target

# In GitHub Actions these become annotations and folded log sections.
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  error() { echo "::error::$*"; }
  open() { echo "::group::$*"; }
  close() { echo "::endgroup::"; }
else
  error() { echo "fuzz: $*" >&2; }
  open() { echo "== $*"; }
  close() { :; }
fi

failed=0
ran=0
# `go test -fuzz` accepts exactly one package and one matching target, and
# `-list` over several packages does not say which package a target is in, so
# walk the packages.
if ! pkgs=$("$go" list ./...); then
  error "go list ./... failed in $module; nothing was fuzzed"
  exit 1
fi
for pkg in $pkgs; do
  # List, then filter, each with its own verdict. A package that does not
  # compile and a package with no targets both give an empty set; only the
  # second is fine.
  if ! list=$("$go" test -list '^Fuzz' "$pkg" 2>&1); then
    error "listing fuzz targets in $pkg failed"
    echo "$list"
    failed=1
    continue
  fi
  for t in $(grep '^Fuzz' <<<"$list" || true); do
    ran=$((ran + 1))
    open "fuzz $t in $pkg for $fuzztime"
    if ! "$go" test -run '^$' -fuzz "^${t}\$" -fuzztime "$fuzztime" "$pkg"; then
      error "fuzz target $t in $pkg failed"
      failed=1
    fi
    close
  done
done
# Every module this is run on has targets, so zero means discovery broke. A
# run that fuzzed nothing must not pass.
if [ "$ran" -eq 0 ]; then
  error "no fuzz target ran in $module"
  failed=1
fi
exit "$failed"
