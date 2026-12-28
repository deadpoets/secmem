#!/usr/bin/env bash
# Test release.sh in throwaway repositories. Run it after changing that script.
#
# usage: release-test.sh [path to the release.sh to test]
#
# Each case is a small module with a local bare repository as its origin. gh, curl
# and go-current.sh are replaced by stubs, and the stub for git refuses to sign a
# tag or to push, so nothing is ever tagged or published: a case passes the gate
# when release.sh prints "all preconditions passed". Releases of the module are
# served to Go from a directory. gorelease itself is the real one that ci.yml pins,
# which the first run may have to download.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script=$(realpath "${1:-$here/release.sh}")
tool=$(grep -oE 'golang\.org/x/exp/cmd/gorelease@\S+' "$here/../workflows/ci.yml" | head -1)

work=$(mktemp -d)
name="secmem-release-test-$$-$RANDOM" # unique: Go keeps downloads by module path
module="example.com/$name"
modcache=$(go env GOMODCACHE)
modcache=${modcache//\\//}
cleanup() {
  rm -rf "$work" "$modcache/example.com/$name"@* "$modcache/cache/download/example.com/$name"
}
trap cleanup EXIT

# A file:// URL needs a drive path on Windows.
proxydir="$work/proxy"
mkdir -p "$proxydir" "$work/bin"
if command -v cygpath >/dev/null; then proxyurl="file:///$(cygpath -m "$proxydir")"; else proxyurl="file://$proxydir"; fi
GOPROXY="$proxyurl,$(go env GOPROXY)"
export GOPROXY GONOSUMDB=example.com GOWORK=off GOFLAGS="${GOFLAGS:-} -modcacherw"

realgit=$(command -v git)
cat >"$work/bin/git" <<STUB
#!/usr/bin/env bash
case "\$1 \${2:-}" in "push "* | "tag -s") echo "stub: refused" >&2; exit 1 ;; esac
exec "$realgit" "\$@"
STUB
cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf 404
STUB
cat >"$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
case "$*" in */jobs*) echo "success all" ;; *) echo "1 completed success" ;; esac
STUB
chmod +x "$work/bin/"*

today=$(TZ=EST5EDT,M3.2.0,M11.1.0 date +%Y-%m-%d)

# newrepo makes a module with one function, and documents without a candidate.
newrepo() {
  repo=$(mktemp -d "$work/repo.XXXXXX")
  git init -q --bare "$repo.origin"
  git init -q -b main "$repo"
  cd "$repo"
  git config user.name test
  git config user.email test@example.com
  git config core.autocrlf false
  git remote add origin "$repo.origin"
  mkdir -p .github/scripts .github/workflows
  cp "$script" .github/scripts/release.sh
  echo 'exit 0' >.github/scripts/go-current.sh
  echo "      - run: go install $tool" >.github/workflows/ci.yml
  printf 'module %s\n\ngo 1.26.0\n' "$module" >go.mod
  printf 'package secmem\n\nfunc A() {}\n' >secmem.go
  echo "The library." >README.md
  echo "The policy." >SECURITY.md
}

# entry writes a changelog with one entry, for version $1 dated $2.
entry() { printf '# Changelog\n\n## [%s] - %s\n\nNotes.\n' "$1" "${2:-$today}" >CHANGELOG.md; }

commit() {
  git add -A
  git commit -qm "$1"
  git push -q origin HEAD
}

tagged() {
  git update-ref "refs/tags/$1" HEAD
  git push -q origin "refs/tags/$1"
}

# published puts the commit's module on the proxy as version $1.
published() {
  python3 - "$proxydir" "$module" "$1" <<'PY'
import json, os, sys, zipfile
root, module, version = sys.argv[1:]
d = os.path.join(root, *module.split("/"), "@v")
os.makedirs(d, exist_ok=True)
with open(os.path.join(d, "list"), "a", newline="\n") as f:
    f.write(version + "\n")
with open(os.path.join(d, version + ".info"), "w") as f:
    json.dump({"Version": version, "Time": "2026-01-01T00:00:00Z"}, f)
with open("go.mod", "rb") as src, open(os.path.join(d, version + ".mod"), "wb") as f:
    f.write(src.read())
with zipfile.ZipFile(os.path.join(d, version + ".zip"), "w") as z:
    for name in ("go.mod", "secmem.go"):
        z.write(name, f"{module}@{version}/{name}")
PY
}

failed=0
# expect runs release.sh for version $2. $3 is "pass" or "refuse", $4 a text the
# output must have. A fifth argument is a text it must not have.
expect() {
  local out got=refuse
  out=$(PATH="$work/bin:$PATH" RELEASE_YES=1 bash .github/scripts/release.sh . "$2" 2>&1) || true
  case "$out" in *"all preconditions passed"*) got=pass ;; esac
  if [ "$got" = "$3" ] && [[ $out == *"$4"* ]] && { [ $# -lt 5 ] || [[ $out != *"$5"* ]]; }; then
    printf 'ok    %s\n' "$1"
    return
  fi
  printf 'FAIL  %s: want %s with "%s", got %s:\n%s\n\n' "$1" "$3" "$4" "$got" "$out"
  failed=1
}

# The two groups use repositories of their own, so they run at the same time.

documents() {
  # --- a final release whose documents speak of a candidate -------------------
  newrepo
  entry 1.0.0
  printf 'The library.\n\nAsk for a release\ncandidate by version.\n' >README.md
  commit first
  expect "README names a candidate" v1.0.0 refuse "README.md:3: Ask for a release"
  echo "The library." >README.md
  echo "The latest v1.0.0-rc.6." >SECURITY.md
  commit second
  expect "SECURITY.md names a candidate" v1.0.0 refuse "SECURITY.md:1: The latest v1.0.0-rc.6."
  entry 1.0.0-rc.7
  commit third
  expect "a candidate may name candidates" v1.0.0-rc.7 pass ""
  echo "The policy." >SECURITY.md
  entry 1.0.0
  commit fourth
  expect "clean documents, first stable release" v1.0.0 pass "do not speak of a release candidate" "warn"
  expect "no stable release to compare with" v1.0.0 pass "API not compared: $module"

  # --- the changelog's date ---------------------------------------------------
  entry 1.0.0 2020-02-02
  commit fifth
  expect "another date is only a warning" v1.0.0 pass "warn  CHANGELOG.md dates this release 2020-02-02, but today is $today"

  return "$failed"
}

api() {
  # --- the version number against the API -------------------------------------
  newrepo
  entry 1.0.0
  commit first
  tagged v1.0.0
  entry 1.0.1
  commit second
  expect "the base cannot be downloaded" v1.0.1 refuse "error downloading module"
  published v1.0.0
  expect "a patch without new API" v1.0.1 pass "gorelease accepts v1.0.1 after v1.0.0"
  printf '\nfunc B() {}\n' >>secmem.go
  commit third
  expect "new API in a patch" v1.0.1 refuse "gorelease does not accept v1.0.1 after v1.0.0"
  entry 1.1.0
  commit fourth
  expect "new API in a minor" v1.1.0 pass "gorelease accepts v1.1.0 after v1.0.0"
  tagged v1.1.0
  published v1.1.0
  printf 'package secmem\n\nfunc B() {}\n' >secmem.go
  entry 1.2.0
  commit fifth
  expect "a break in a minor" v1.2.0 refuse "gorelease does not accept v1.2.0 after v1.1.0"
  git checkout -q -b release/v1.0 v1.0.0
  entry 1.0.1
  commit patch
  expect "a maintenance branch compares with its own line" v1.0.1 pass "gorelease accepts v1.0.1 after v1.0.0"
  return "$failed"
}

documents >"$work/documents.log" 2>&1 &
first=$!
api >"$work/api.log" 2>&1 &
second=$!
wait "$first" || failed=1
wait "$second" || failed=1
cat "$work/documents.log" "$work/api.log"
[ "$failed" -eq 0 ] && printf '\nall cases passed\n'
exit "$failed"
