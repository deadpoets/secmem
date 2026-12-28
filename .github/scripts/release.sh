#!/usr/bin/env bash
# Tag and publish one module, refusing to do it wrong.
#
# usage: release.sh <module-dir> <version>
#   core:          release.sh . v0.3.0
#   nested module: release.sh secmem-crypto v0.3.1
#
# From main, or from a maintenance branch release/vX.Y for a patch release of
# that line (see the branch check below).
#
# Run it from anywhere in the checkout. It works out the tag name, verifies
# every precondition, shows you the tag it is about to create, and only then
# asks once for confirmation. Nothing is pushed until every check has passed.
#
# The preconditions, in order; each has its reason at the check:
#   - the branch may release this version, and is clean and level with origin
#   - the tag is new and continues the versions in the commit's history
#   - a final core release: README.md and SECURITY.md do not speak of a candidate
#   - CI passed on this commit
#   - the version is not on the proxy yet; no replace directive; every in-repo
#     dependency is the newest published
#   - the Go toolchain is current; the module builds and passes its tests
#   - gorelease accepts the version number. Only for a module with a stable v1
#     release: the core from v1.0.0 on, not secmem-crypto or secmem-lint at 0.x
#   - the changelog has a dated entry (a date other than today is only a warning)
#
# # Why this exists
#
# The release sequence has an ordering constraint that is invisible at the
# moment you get it wrong: a module's tag must be cut from a commit that
# already contains that module's go.mod, and for a dependent module that means
# AFTER the go.mod PR merges. Tag a moment early and you publish a version that
# claims a dependency it does not have. The Go module proxy and the checksum
# database are both append-only, so that version is permanent: it cannot be
# re-pointed or withdrawn, only superseded. secmem-crypto/v0.3.0 is exactly that
# mistake. A later go.mod retracts it, which warns people off the version but
# leaves it published.
#
# A checklist cannot prevent this, because the failure looks identical to
# success at the keyboard. A precondition check can, because the proxy will
# tell you the version is already taken and the go.mod will tell you the commit
# is wrong. So: no checklists. Run this.
set -euo pipefail

die() { printf '\n  REFUSING: %s\n\n' "$1" >&2; exit 1; }
ok()  { printf '  ok    %s\n' "$1"; }

[ $# -eq 2 ] || die "usage: release.sh <module-dir> <version>   e.g. release.sh secmem-crypto v0.3.1"
dir="$1"
version="$2"

cd "$(git rev-parse --show-toplevel)"
[ -d "$dir" ] || die "no such directory: $dir"

# Exactly the two forms this repository tags. Go ignores a tag that is not valid
# semver, and rc7 without the dot would sort above rc.8.
num='(0|[1-9][0-9]*)'
[[ $version =~ ^v$num\.$num\.$num(-rc\.[1-9][0-9]*)?$ ]] ||
  die "version must look like v1.2.3 or v1.2.3-rc.4, got: $version"

# Everything below judges this one commit, and this commit is what gets tagged,
# whatever another terminal does to the checkout meanwhile. Files are read, built
# and tested from an export of it, so a git-ignored file that exists only on this
# machine cannot make the build pass.
commit=$(git rev-parse HEAD)
src=$(mktemp -d)
notes=$(mktemp)
trap 'rm -rf "$src" "$notes"' EXIT
git archive "$commit" | tar -x -C "$src" || die "could not export $commit."
[ -f "$src/$dir/go.mod" ] || die "$dir has no go.mod at $commit."

# The tag name is the module path suffix plus the version. Deriving it rather
# than taking it as an argument removes the chance of tagging secmem-crypto's
# version under the core's tag namespace, which would publish it as a core
# release.
if [ "$dir" = "." ]; then
  prefix=""
else
  prefix="${dir%/}/"
fi
tag="${prefix}${version}"
module=$(cd "$src/$dir" && GOWORK=off go list -m)

# v2 and later must end the module path; v0 and v1 must not.
major="${version%%.*}"
case "$major" in v0 | v1) major="" ;; esac
pathmajor=""
[[ $module =~ /(v[0-9]+)$ ]] && pathmajor="${BASH_REMATCH[1]}"
[ "$major" = "$pathmajor" ] || die "$version does not fit the module path $module: Go could never select that tag."

printf '\nreleasing %s as %s\n\n' "$module" "$tag"

# semver_lt reports whether $1 is an older semver than $2. A release candidate is
# older than its release (v1.0.0-rc.5 < v1.0.0). A version that does not parse on
# either side reports "not older".
semver_lt() {
  python3 -c 'import re, sys
def parse(v):
    m = re.match(r"^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$", v or "")
    if not m:
        return None
    pre = [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in m.group(4).split(".")] if m.group(4) else []
    return tuple(int(x) for x in m.groups()[:3]), not pre, pre
a, b = parse(sys.argv[1]), parse(sys.argv[2])
sys.exit(0 if (a and b and a < b) else 1)' "$1" "$2"
}

# ---------------------------------------------------------------------------
# Preconditions. Each one is a way this has gone wrong or could.
# ---------------------------------------------------------------------------

# Tags come off main, with one exception: a maintenance branch release/vX.Y
# may publish patch releases of its own line (vX.Y.Z, no pre-release suffix)
# and nothing else. That is how an older line gets a fix after main has moved
# on to a version its users cannot take. The branch name is the permission:
# release/v0.8 can never tag v0.9.0 or v1.0.0, and a nested module's tag is
# held to the same line.
branch=$(git rev-parse --abbrev-ref HEAD)
case "$branch" in
  main) ;;
  release/v[0-9]*.[0-9]*)
    line="${branch#release/}"
    case "$version" in
      *-*) die "on maintenance branch '$branch': pre-releases come off main." ;;
      "$line".[0-9]*) ;;
      *) die "on maintenance branch '$branch', which may only release $line.Z, not $version." ;;
    esac ;;
  *) die "on branch '$branch'. Tags come off main, or off release/vX.Y for a patch of that line." ;;
esac
ok "on $branch"

[ -z "$(git status --porcelain)" ] || die "working tree is dirty. Commit or stash first."
ok "working tree clean"

git fetch --quiet origin "$branch" || die "origin has no branch '$branch'. Push it first."
[ "$(git rev-list --count "origin/$branch..$commit")" = "0" ] || die "local $branch has commits origin/$branch does not. Push first."
[ "$(git rev-list --count "$commit..origin/$branch")" = "0" ] || die "origin/$branch is ahead. Run: git pull --ff-only"
ok "$branch matches origin/$branch"

# Fetched first: ls-remote below fails the same way for "no such tag" and "no
# network", and the comparisons with other versions need every tag.
git fetch --quiet --tags origin || die "could not fetch origin's tags (or a local tag differs from origin's)."
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "tag $tag already exists. Pick the next version."
git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null 2>&1 && die "tag $tag already exists on origin. Pick the next version."
ok "tag $tag is free in git"

# The version must continue the history of the commit it names. Without this,
# v0.8.5 typed on main publishes main's code to every v0.8 user, and a nested
# module's next version typed on release/v0.8 publishes that branch's old code.
# So: higher than every version of this module in the commit's history, and
# every version of the same X.Y line is in that history.
vline="${version%-*}"
vline="${vline%.*}"
contained=$(git tag --list "${prefix}v*" --merged "$commit") || die "could not list the tags in this history."
for t in $contained; do
  semver_lt "${t#"$prefix"}" "$version" ||
    die "$version is not higher than $t, which this commit already contains.
             A patch for an older line comes off its release/vX.Y branch."
done
elsewhere=$(git tag --list "${prefix}${vline}.*" --no-merged "$commit") || die "could not list the $vline tags."
[ -z "$elsewhere" ] || die "$branch does not contain these releases of the $vline line: ${elsewhere//$'\n'/ }
             It is the wrong branch for $version."
# Before the line's first patch there is no such tag yet, but the branch exists.
# Core only: the branch is named after the core's version.
if [ -z "$prefix" ] && [ "$branch" = main ]; then
  rc=0
  git ls-remote --exit-code origin "refs/heads/release/$vline" >/dev/null 2>&1 || rc=$?
  case "$rc" in
    2) ;;
    0) die "origin has release/$vline. Patches of $vline come off that branch, not main." ;;
    *) die "could not ask origin whether release/$vline exists." ;;
  esac
fi
ok "$version follows the releases in this commit's history"

# pkg.go.dev shows README.md and SECURITY.md as they were tagged, for good. In a
# final release of the core they must not call the version a candidate. The search
# is over the whole text, because the phrase can wrap over two lines.
if [ -z "$prefix" ] && [[ $version != *-* ]]; then
  stale=$(cd "$src" && python3 - README.md SECURITY.md <<'PY'
import os, re, sys
found = []
for name in sys.argv[1:]:
    if not os.path.exists(name):
        found.append(f"{name} is missing")
        continue
    text = open(name, encoding="utf-8").read()
    lines = text.split("\n")
    hits = re.finditer(r"release\s+candidate|-rc\.[0-9]", text, re.I)
    for n in sorted({text.count("\n", 0, m.start()) for m in hits}):
        found.append(f"{name}:{n + 1}: {lines[n].strip()}")
sys.stdout.buffer.write("\n".join(found).encode())
PY
  ) || die "could not search README.md and SECURITY.md for a release candidate."
  [ -z "$stale" ] || die "$version is a final release, but its documents still speak of a candidate:
$stale
             Update them, merge, then release."
  ok "README.md and SECURITY.md do not speak of a release candidate"
fi

# CI ran the race detector, the skip audit and every platform; the go test below
# is one machine. Every ci.yml job must have succeeded on this very commit.
#
# ci.yml runs on a push to main only. A commit on a maintenance branch has no run
# of its own, so there the pull request it was squashed from counts, if its head
# is the same tree. A run of the commit's own always decides.
#
# One exception: released-deps tests secmem-crypto against the core that is
# already PUBLISHED. When that core is what is broken, only a core release can
# turn the job green, so it does not block one.
command -v gh >/dev/null 2>&1 || die "gh is needed to read CI's result for this commit."
api="repos/deadpoets/secmem"

# ci_verdict prints "ok...", "none" (ci.yml has no such run) or what is wrong, for
# the newest ci.yml run of commit $1 that matches the query $2. gh prints the
# body of an error answer on stdout, so its exit status is checked every time.
ci_verdict() {
  local run id status conclusion jobs bad
  run=$(gh api "$api/actions/workflows/ci.yml/runs?head_sha=$1&per_page=100&$2" \
    --jq 'if .total_count == 0 then "none" else (.workflow_runs | max_by(.run_number) | "\(.id) \(.status) \(.conclusion)") end' 2>/dev/null) ||
    { echo "GitHub did not say how ci.yml ended"; return; }
  [ "$run" != none ] || { echo none; return; }
  read -r id status conclusion <<<"$run"
  [[ $id =~ ^[0-9]+$ ]] || { echo "GitHub's answer about ci.yml was not understood"; return; }
  [ "$status" = completed ] || { echo "ci.yml has not finished ($status)"; return; }
  jobs=$(gh api --paginate "$api/actions/runs/$id/jobs?per_page=100" \
    --jq '.jobs[] | "\(.conclusion) \(.name)"' 2>/dev/null) ||
    { echo "GitHub did not list the jobs of run $id"; return; }
  [ -n "$jobs" ] || { echo "ci.yml ended as $conclusion without any job"; return; }
  bad=$(grep -v '^success ' <<<"$jobs") || true
  # A run that did not succeed must have a job that says why.
  [ "$conclusion" = success ] || [ -n "$bad" ] || { echo "ci.yml ended as $conclusion"; return; }
  if [ -z "$prefix" ] && [ "$bad" = "failure released-deps" ]; then
    echo "ok, except released-deps, which does not block a core release"
    return
  fi
  [ -z "$bad" ] || { echo "${bad//$'\n'/, }"; return; }
  echo ok
}

ci=$(ci_verdict "$commit" "event=push&branch=$branch")
cisource="this commit"
if [ "$ci" = none ] && [ "$branch" != main ]; then
  ci="ci.yml has no run for this commit, nor for a pull request into $branch with the same tree"
  if pr=$(gh api "$api/commits/$commit/pulls" \
    --jq "[.[] | select(.merged_at != null and .merge_commit_sha == \"$commit\" and .base.ref == \"$branch\") | .head.sha][0] // \"\"" 2>/dev/null) &&
    [ -n "$pr" ] &&
    prtree=$(gh api "$api/git/commits/$pr" --jq .tree.sha 2>/dev/null) &&
    [ "$prtree" = "$(git rev-parse "$commit^{tree}")" ]; then
    ci=$(ci_verdict "$pr" "event=pull_request")
    cisource="the pull request head ${pr:0:7}, the same tree"
  fi
fi
[ "$ci" != none ] || ci="ci.yml never ran"
[[ $ci == ok* ]] || die "CI is not green on $cisource: $ci.
             Wait for it, or fix or re-run the job, then re-run this."
ok "CI passed on $cisource${ci#ok}"

# http_code prints the status proxy.golang.org answered $1 with, or 000 when
# the answer cannot be trusted: curl itself prints 000 for a connection failure
# and exits non-zero, and any other non-zero exit is treated the same way. The
# fallback is deliberately OUTSIDE the substitution. An earlier revision wrote
# `$(curl ... || echo 000)`, which concatenated curl's own 000 with the echo's,
# and the 000000 that produced fell through to the "unexpected HTTP" branch
# instead of the "could not reach the proxy" message written for it.
http_code() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' "$1") || code="000"
  printf '%s' "${code:-000}"
}

# The check that would have caught secmem-crypto/v0.3.0. Once the proxy has a
# version, that version's content is fixed forever; re-tagging produces a
# checksum mismatch for anyone who already fetched it.
escaped=$(printf '%s' "$module" | sed 's/\([A-Z]\)/!\L\1/g')
code=$(http_code "https://proxy.golang.org/${escaped}/@v/${version}.info")
case "$code" in
  404|410) ok "$version is unpublished on proxy.golang.org" ;;
  200)     die "$module@$version is ALREADY PUBLISHED on proxy.golang.org.
             The proxy and sum.golang.org are append-only, so this version can
             never be changed — only superseded by a higher one. Pick the next
             version number." ;;
  000)     die "could not reach proxy.golang.org to check whether $version is taken.
             Re-run when you have network; publishing blind is how a version
             gets burned." ;;
  *)       die "proxy.golang.org returned HTTP $code for $version — unexpected, not proceeding." ;;
esac

# The ordering check, and the reason this script exists. Every require
# directive naming a module from THIS repo must already resolve to a published
# version at the commit being tagged. That is precisely what is false when you
# tag before the dependency's go.mod PR has merged: go.mod still names the old
# version, or names a new one nobody can fetch.
#
# Parsed via `go mod edit -json` rather than by reading go.mod as text — the
# require block has several legal shapes and a regex over it is exactly the
# kind of thing that quietly matches nothing and reports success.
# latest_version extracts .Version from a proxy @latest JSON body on stdin.
latest_version() {
  python3 -c 'import json,sys
try:
    print(json.load(sys.stdin).get("Version", ""))
except Exception:
    print("")' 2>/dev/null || printf ""
}

# version_lt reports whether this module's go.mod still points at a superseded
# release. SECMEM_ALLOW_STALE_DEP=1 disables the refusal for a deliberately
# older floor.
version_lt() {
  [ "${SECMEM_ALLOW_STALE_DEP:-0}" = "1" ] && return 1
  semver_lt "$1" "$2"
}

# A consumer's build ignores replace, so with one in go.mod the build below, and
# CI's, would test something nobody downloads.
(cd "$src/$dir" && GOWORK=off go mod edit -json) |
  python3 -c 'import json,sys; sys.exit(1 if json.load(sys.stdin).get("Replace") else 0)' ||
  die "$dir/go.mod has a replace directive (or cannot be read). Remove it before releasing."
ok "no replace directive"

repo_root_module=$(cd "$src" && GOWORK=off go list -m)
deps=$(cd "$src/$dir" && GOWORK=off go mod edit -json | python3 -c '
import json,sys
root = sys.argv[1]
d = json.load(sys.stdin)
for r in (d.get("Require") or []):
    p = r["Path"]
    if p == root or p.startswith(root + "/"):
        print(p, r["Version"])
' "$repo_root_module")

if [ -z "$deps" ]; then
  ok "no in-repo dependencies to order against"
else
  while read -r req reqver; do
    [ -n "$req" ] || continue
    reqesc=$(printf '%s' "$req" | sed 's/\([A-Z]\)/!\L\1/g')
    rcode=$(http_code "https://proxy.golang.org/${reqesc}/@v/${reqver}.info")
    [ "$rcode" = "200" ] || die "$dir/go.mod requires $req $reqver, which is NOT published (HTTP $rcode).
             Tagging now would publish a release pointing at a version that
             cannot be resolved. Release $req $reqver first, then re-run this."
    ok "in-repo dependency $req $reqver is published"

    # "Published" is NOT the invariant this gate exists for. The failure that
    # actually happened — secmem-crypto/v0.3.0, permanently inert — had a
    # go.mod requiring a version that was published just fine. It was simply
    # the OLD one, because the tag was cut before the floor-raise PR merged.
    # Checking only for publication passes that case and reports success, which
    # is the one outcome this script must never produce.
    #
    # So the required version must also be the newest published one. If the
    # dependency has moved ahead, this module's go.mod has not caught up and the
    # tag would claim a dependency it does not have.
    #
    # Body and status in one transfer, the status alone on the last line. A
    # failed transfer is replaced wholesale by an empty body and a 000 line —
    # the shape curl prints itself on a connection failure. As with http_code,
    # the fallback stays OUTSIDE the substitution; inside it, it appended a
    # second copy to what curl had already printed.
    latestbody=$(curl -s -w '
%{http_code}' "https://proxy.golang.org/${reqesc}/@latest") || latestbody=$'\n000'
    latestcode=$(printf '%s' "$latestbody" | tail -1)
    latest=$(printf '%s' "$latestbody" | sed '$d' | latest_version)
    if [ "$latestcode" != "200" ] || [ -z "$latest" ]; then
      # Fail closed. An unreachable proxy is exactly when a human is most
      # tempted to shrug and tag anyway.
      die "cannot determine the latest published $req (HTTP $latestcode).
             Refusing to tag: this is the check that catches a stale go.mod, and
             it does not get skipped because the proxy is unreachable. Retry
             when proxy.golang.org answers."
    fi
    if version_lt "$reqver" "$latest"; then
      die "$dir/go.mod requires $req $reqver, but $latest is published.
             This is the ordering footgun: the tag would claim a dependency it
             does not have, permanently. Merge the go.mod floor raise and
             re-run. If the older floor is deliberate, re-run with
             SECMEM_ALLOW_STALE_DEP=1 and record why in the changelog."
    fi
    # @latest can lag a new tag by many minutes, and never names a release
    # candidate while a final version exists. origin's tags (fetched above) have
    # neither gap. A final requirement is compared with final versions only.
    reqprefix="${req#"$repo_root_module"}"
    reqprefix="${reqprefix#/}"
    reqprefix="${reqprefix:+$reqprefix/}"
    reqtags=$(git tag --list "${reqprefix}v[01].*") || die "could not list the tags of $req."
    for t in $reqtags; do
      t="${t#"$reqprefix"}"
      case "$reqver" in *-*) ;; *) case "$t" in *-*) continue ;; esac ;; esac
      if version_lt "$reqver" "$t"; then
        die "$dir/go.mod requires $req $reqver, but $t is tagged on origin.
             Merge the go.mod floor raise and re-run. If the older floor is
             deliberate, re-run with SECMEM_ALLOW_STALE_DEP=1 and record why in
             the changelog."
      fi
    done
    ok "in-repo dependency $req $reqver is the newest published"
  done <<EOF
$deps
EOF
fi

# The build and test below are the last run before a version is permanent, so
# they run on the toolchain CI pins, and the pin is the newest release.
bash .github/scripts/go-current.sh --local ||
  die "the Go toolchain is not current (above). Move the pins, or fix the
             local go, and re-run."

# Build and test against the RELEASED dependency graph, not the workspace. The
# workspace masks a wrong go.mod by resolving siblings from disk.
printf '  ...   building and testing %s with GOWORK=off\n' "$module"
(cd "$src/$dir" && GOWORK=off go build ./... >/dev/null) || die "go build failed with GOWORK=off"
(cd "$src/$dir" && GOWORK=off go test -count=1 ./... >/dev/null) || die "go test failed with GOWORK=off"
ok "builds and tests against released dependencies"

# From v1 on the number has to fit the API change: new API needs a new minor
# version, and a break is refused. CI's apicompat job lets new API through, and
# passes when it could not compare. The base is the newest final release of this
# major version in the commit's history, so a maintenance branch is compared with
# its own line. -version is given on purpose: without it gorelease suggests a new
# minor version for every raised requirement, which would block security patches.
apibase=""
for t in $contained; do
  t="${t#"$prefix"}"
  case "$t" in v0.* | *-*) continue ;; "${version%%.*}".*) ;; *) continue ;; esac
  if [ -z "$apibase" ] || semver_lt "$apibase" "$t"; then apibase="$t"; fi
done
if [ -n "$apibase" ]; then
  # The same gorelease as CI, read from ci.yml so that there is one pin. It is
  # built with the module's own toolchain, or it could not read newer Go code.
  tool=$(grep -oE 'golang\.org/x/exp/cmd/gorelease@v[0-9A-Za-z.-]+' "$src/.github/workflows/ci.yml" | head -1) || true
  [ -n "$tool" ] || die "ci.yml does not say which gorelease to use."
  printf '  ...   comparing the API with %s\n' "$apibase"
  if ! report=$(cd "$src/$dir" && export GOWORK=off && toolchain=$(go env GOVERSION) &&
    GOTOOLCHAIN="$toolchain" go run "$tool" -base="$apibase" -version="$version" 2>&1) ||
    ! grep -q "is a valid semantic version for this release" <<<"$report"; then
    printf '%s\n' "$report" >&2
    die "gorelease does not accept $version after $apibase, or could not compare them (above).
             New API needs a new minor version. If a download failed, retry: the
             proxy can take half an hour to have a new tag."
  fi
  ok "gorelease accepts $version after $apibase"
else
  printf '  --    API not compared: %s has no stable v1 release in this history\n' "$module"
fi

# The changelog heading is NOT always the tag. Keep a Changelog numbers the
# primary module bare — "## [0.3.0]" for tag v0.3.0 — while nested modules are
# namespaced and keep the v: "## [secmem-crypto/v0.3.1]". Deriving one from the
# other is the whole reason this is a function: the first version of this check
# compared against the tag directly, which silently made a CORE release
# impossible while nested releases passed.
changelog_key() {
  if [ -z "$prefix" ]; then printf '%s' "${version#v}"; else printf '%s' "$tag"; fi
}
key=$(changelog_key)

# Each module has its own changelog, beside its go.mod.
changelog="${prefix}CHANGELOG.md"
[ -f "$src/$changelog" ] || die "there is no $changelog."

# Locate and extract in one step, in Python, so the key is matched with
# re.escape rather than hand-rolled shell quoting. An earlier revision escaped
# the key with sed for a grep and got it wrong — the '/' in a nested tag
# terminated the s/// command, so every lookup silently reported MISSING.
# Presence and extraction are the same question; asking it twice in two
# languages was the bug.
# The section is WRITTEN by Python with an explicit encoding rather than
# printed to stdout: this repo is maintained from Windows, where Python's
# stdout defaults to cp1252, and the changelogs are full of em-dashes. Redirecting
# stdout there raises UnicodeEncodeError and the release notes come out either
# mangled or empty. Only the date goes to stdout.
set +e
dated=$(python3 - "$key" "$notes" "$src/$changelog" <<'PY'
import re, sys
key, out, changelog = sys.argv[1:4]
text = open(changelog, encoding='utf-8').read()
start = re.search(r'^## \[' + re.escape(key) + r'\][^\n]*\n', text, re.M)
if not start:
    sys.exit(3)
dated = re.search(r'\] - (\d{4}-\d\d-\d\d)$', start.group().rstrip())
if not dated:
    sys.exit(5)
body = text[start.end():]
nxt = re.search(r'^## ', body, re.M)
section = (body[:nxt.start()] if nxt else body).strip()
if not section:
    sys.exit(4)
with open(out, 'w', encoding='utf-8', newline='\n') as f:
    f.write(section + '\n')
sys.stdout.write(dated.group(1))
PY
)
extract=$?
set -e
case "$extract" in
  0) ;;
  3) die "$changelog has no '## [${key}]' entry.
             (tag is ${tag}; the primary module is numbered bare in the
             changelog — '## [0.4.0]' for tag v0.4.0 — while nested modules
             keep their full prefix.)
             Write the entry, merge it, then release." ;;
  4) die "the '## [${key}]' section is empty. A release with no notes is worse
             than no release; write the entry properly first." ;;
  5) die "the '## [${key}]' heading has no date. Finish the entry, merge it, then
             release." ;;
  *) die "failed to read $changelog (python exit ${extract})" ;;
esac
ok "$changelog has an entry for [$key] ($(wc -l <"$notes" | tr -d ' ') lines)"

# The changelog dates a release by the day of its tag in US Eastern time. The zone
# is spelled out: Git Bash has no zone names, and takes an unknown one for UTC.
today=$(TZ=EST5EDT,M3.2.0,M11.1.0 date +%Y-%m-%d)

# ---------------------------------------------------------------------------
# Confirm, then act.
# ---------------------------------------------------------------------------

printf '\n  all preconditions passed\n\n'
printf '  tag     %s\n' "$tag"
printf '  commit  %s\n' "$(git log --format='%h %s' -1 "$commit")"
printf '  module  %s\n\n' "$module"
# Only a warning: a refusal near midnight would cost a pull request and a CI run.
[ "$dated" = "$today" ] ||
  printf '  warn  %s dates this release %s, but today is %s in US Eastern time\n\n' "$changelog" "$dated" "$today"

if [ "${RELEASE_YES:-}" = "1" ]; then
  printf '  RELEASE_YES=1 set, skipping confirmation\n'
elif [ -e /dev/tty ]; then
  read -r -p "  create and push this tag? [y/N] " reply </dev/tty
  case "$reply" in
    [yY]) ;;
    *) printf '\n  aborted, nothing changed\n\n'; exit 0 ;;
  esac
else
  die "no terminal to confirm on. Set RELEASE_YES=1 if you really mean it."
fi

# Annotated and signed, matching every existing tag in this repo. -s, not -a:
# -a signs only where tag.gpgSign happens to be configured, and the verify
# below then refused a perfectly good but unsigned tag. A failed signing
# creates no tag, so there is nothing to clean up on this branch.
git tag -s -F - "$tag" "$commit" <<EOF || die "could not create the signed tag $tag; nothing was created or pushed.
             Check the signing setup: git config gpg.format / user.signingkey."
$module $version

See $changelog under [$key].

Not independently audited — see SECURITY.md.
EOF

# Verify what was just created, and take it back when it does not verify. An
# earlier revision died here with the tag left in place, and every later run
# then died at the "already exists locally" check above until somebody deleted
# it by hand — a stuck script for a signing problem that is trivial to fix.
if ! verify=$(git tag -v "$tag" 2>&1); then
  printf '%s\n' "$verify" >&2
  if git tag -d "$tag" >/dev/null; then
    die "tag $tag did not verify after creation — deleted it again, nothing pushed.
             Check the signing setup (git config gpg.format / user.signingkey;
             for SSH signing also gpg.ssh.allowedSignersFile) and re-run."
  fi
  die "tag $tag did not verify after creation AND could not be deleted.
             Remove it by hand (git tag -d $tag) before re-running. Nothing pushed."
fi
ok "tag created and signature verifies"

if ! git push origin "refs/tags/$tag"; then
  git tag -d "$tag" >/dev/null || true
  die "the push failed, so the local tag was deleted. Re-run; if the tag did reach
             origin, the re-run says so."
fi
ok "tag pushed"

# The GitHub Release. Deliberately AFTER the push and deliberately non-fatal:
# the tag is the release as far as Go is concerned, and it is already public by
# this point. Failing the script here would report an error for a release that
# actually succeeded, which is a worse outcome than a missing sidebar entry the
# maintainer can add later.
#
# --latest only for the primary module's final releases. Otherwise a nested
# module's patch release would claim the repository's "Latest" badge and a
# visitor would land on secmem-crypto instead of secmem. A pre-release (a
# version with a "-" suffix, e.g. v1.0.0-rc.1) is marked as one and never
# takes the badge: go get does not select it on its own, and the release page
# must not present it as current either.
#
# A maintenance-branch release takes the badge only while no newer final
# release of the primary module exists: v0.8.1 is the current release until
# v1.0.0 ships, and a v0.8.2 cut after that is not.
newer_final_exists() {
  git fetch --quiet --tags origin || return 0 # cannot tell: do not claim the badge
  git tag -l 'v[0-9]*' | python3 -c 'import re, sys
def parse(v):
    m = re.match(r"^v(\d+)\.(\d+)\.(\d+)$", v.strip())
    return tuple(int(x) for x in m.groups()) if m else None
mine = parse(sys.argv[1])
sys.exit(0 if any(t and t > mine for t in map(parse, sys.stdin)) else 1)' "$version"
}
if command -v gh >/dev/null 2>&1; then
  release_flags="--latest=false"
  case "$version" in
    *-*) release_flags="--prerelease --latest=false" ;;
    *) if [ -z "$prefix" ] && ! newer_final_exists; then release_flags="--latest"; fi ;;
  esac
  if gh release create "$tag" --title "$tag" --notes-file "$notes" $release_flags >/dev/null 2>&1; then
    ok "GitHub Release created from the changelog section"
  else
    printf '  warn  could not create the GitHub Release (tag IS published).\n'
    printf '        retry:  gh release create %s --title %s --notes-file <(section of %s)\n' "$tag" "$tag" "$changelog"
  fi
else
  printf '  warn  gh not found; tag is published but no GitHub Release was created\n'
fi

printf '\n  published %s\n' "$tag"
printf '  note: proxy.golang.org negative-caches a version it was asked about\n'
printf '        before publication, so %s.info may 404 for a while even though\n' "$version"
printf '        the module resolves. Check with:\n'
printf '          GOPROXY=proxy.golang.org go list -m %s@%s\n\n' "$module" "$version"
