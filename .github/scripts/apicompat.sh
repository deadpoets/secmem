#!/usr/bin/env bash
# Compare one module's exported API with its newest release, using gorelease,
# and append the report to the job summary.
#
# "Highest" is git's version sort, which puts v1.0.0-rc.5 ABOVE v1.0.0: once a
# release follows its candidates, the base stays the last candidate until a
# higher version is tagged.
#
# usage: apicompat.sh <module-dir> <tag-prefix>
#   core:          apicompat.sh . ''
#   nested module: apicompat.sh secmem-crypto 'secmem-crypto/'
#
# An incompatible change FAILS when the base is a stable v1 or later release.
# With a 0.x or a pre-release base it is a warning: 0.x minors may break, a
# release candidate may still be corrected, and failing would deadlock an
# intended break, since the base only moves after the merge being checked.
#
# The base is the highest stable version from v1 up. A candidate for v1.1.0
# does not replace v1.0.0 as the base, or a break could enter through it. With
# no such version, it is the highest version of any kind. Only tags reachable
# from HEAD count, so a branch for an older release line is compared with its
# own line, and only tags of the major version go.mod names.
#
# That last rule is how an intended v2 goes ahead. Go requires a new module
# path for it, so the pull request that makes the break also changes the module
# line to .../v2. No v2 tag exists yet, so there is nothing to compare, and v1
# users are not affected. A break without that change fails.
#
# The last line of the output is the verdict: COMPATIBLE, INCOMPATIBLE, NOT
# CHECKED or NO BASE. NOT CHECKED passes with a warning, unless gorelease itself
# broke; the reasons are given where it is printed.
set -u
dir="$1"
prefix="$2"
: "${GITHUB_STEP_SUMMARY:=/dev/null}"

verdict() { echo "apicompat: $*" | tee -a "$GITHUB_STEP_SUMMARY"; }

mod=$(cd "$dir" && GOWORK=off go list -m) || {
  echo "::error title=apicompat::cannot read the module in ${dir}"
  exit 1
}
# .../v2 and later name their major version; v0 and v1 share the bare path.
major='[01]'
[[ $mod =~ /v([0-9]+)$ ]] && major=${BASH_REMATCH[1]}

# The suffix setting sorts v1.0.0-rc.5 below v1.0.0; git's default is above.
tags=$(git -c versionsort.suffix=- tag --list "${prefix}v*" --merged HEAD --sort=-v:refname |
  grep -E "^${prefix}v${major}\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\$")
base=$(grep -E "^${prefix}v[1-9][0-9]*\.[0-9]+\.[0-9]+\$" <<<"$tags" | head -1)
gate=1
if [ -z "$base" ]; then
  base=$(head -1 <<<"$tags")
  gate=0
fi
if [ -z "$base" ]; then
  verdict "NO BASE: ${mod} has no release of this major version to compare with"
  exit 0
fi
# Nested-module tags are prefixed (secmem-crypto/v0.1.0); gorelease takes the
# bare module version.
version="${base#"$prefix"}"

# Failures to fetch, not findings. Publishing a version puts it on the git
# remote at once, but proxy.golang.org and sum.golang.org have it only minutes
# to half an hour later. A retract directive makes this worse: retractions are
# read from the newest version's go.mod, so everything that resolves the module
# needs exactly the version just published.
transient_re='unknown revision|404 Not Found|reading https://(proxy|sum)\.golang\.org|dial tcp|connection reset|i/o timeout|TLS handshake timeout|no such host'

# Match the headers and summary lines gorelease prints ("## incompatible
# changes", "There are incompatible changes."), not the bare word: Go puts a
# "+incompatible" suffix on some dependency versions, and an unrelated error
# that names one is not an API break.
incompatible_re='incompatible changes'

# gorelease loads the module against its RELEASED dependencies. When that fails
# to compile (secmem-crypto using core API that is not tagged yet), types are
# missing, and what it lists as incompatible may be nothing of the kind.
load_error_re='^## errors in (base|release) version|^Errors were found'

report=$(mktemp)
trap 'rm -f "$report"' EXIT
compare() {
  (cd "$dir" && GOWORK=off gorelease -base="$version") >"$report" 2>&1
}
transient() {
  [ "$status" -ne 0 ] && ! grep -qi "$incompatible_re" "$report" && grep -qEi "$transient_re" "$report"
}
compare
status=$?
if transient; then
  # GOPRIVATE makes go fetch this repository's modules from the git remote,
  # which has a new tag at once. Everything else still uses the proxy.
  export GOPRIVATE="${mod%/v[0-9]*},github.com/deadpoets/secmem"
  compare
  status=$?
fi

{
  echo "### \`${mod}\` vs \`${base}\`"
  echo '```'
  cat "$report"
  echo '```'
} >>"$GITHUB_STEP_SUMMARY"
cat "$report"

# gorelease exits non-zero for several reasons that are not "the tool broke".
# A red check nobody can act on gets ignored and then deleted, so each reason
# has its own answer.
if grep -qE "$load_error_re" "$report"; then
  echo "::warning title=apicompat NOT CHECKED for ${mod}::The module does not compile against its released dependencies, so its API could not be compared with ${base}. The released-deps job fails for the same reason. This is checked again once the dependency is released and go.mod requires it."
  verdict "NOT CHECKED against ${base}: the module does not compile against its released dependencies"
elif grep -qi "$incompatible_re" "$report"; then
  if [ "$gate" -eq 1 ]; then
    echo "::error title=API break in ${mod} vs ${base}::Exported API changed incompatibly, and ${base} is a stable release. Keep the old API (add the new one beside it, deprecate the old), or make the change in a new major version: go.mod's module line must then end in the new /vN."
    verdict "INCOMPATIBLE with ${base}"
    exit 1
  fi
  echo "::warning title=API break in ${mod} vs ${base}::Exported API changed incompatibly. Intended? Record it in CHANGELOG.md: the next tag must bump accordingly."
  verdict "INCOMPATIBLE with ${base} (allowed: not a stable v1 release)"
elif [ "$status" -eq 0 ]; then
  verdict "COMPATIBLE with ${base}"
elif transient; then
  # Passing is deliberate: this says nothing about the change, and failing
  # would teach people to ignore the check. It is not a clean result either.
  # CI runs again on main after the merge, and that run must be read.
  echo "::warning title=apicompat NOT CHECKED for ${mod}::The API was not compared with ${base}: a module could not be fetched, from the proxy or from the git remote. This is not a pass. Re-run the job before merging a change to exported API."
  verdict "NOT CHECKED against ${base}: a module could not be fetched. Re-run this job"
elif grep -qi "cannot suggest a release version" "$report"; then
  # gorelease declines when the base is not the newest version of the major,
  # which is the state of a pull request that raises a dependency's floor. The
  # comparison itself was made and is printed above.
  echo "::warning title=apicompat for ${mod}::gorelease suggested no version against base ${base}. Expected while a dependency floor-raise is in flight; the API comparison above is still valid."
  verdict "COMPATIBLE with ${base} (no version suggested)"
else
  # A parse error, a missing tool, an auth failure: never pass silently.
  echo "::error title=gorelease failed for ${mod}::exit ${status} — see log"
  verdict "NOT CHECKED against ${base}: gorelease failed"
  exit 1
fi
exit 0
