#!/usr/bin/env bash
# The image's vulnerability scan in CI (sdk decision 0031, the same policy
# `qsdk publish` applies to a release): Trivy, pinned by version and digest,
# on IMAGE (a name the local Docker holds) or FILE.tar (`docker save`, or
# build-push-action's `type=docker,dest=`). A finding of a severity in
# SCAN_FAIL_ON (default CRITICAL; a comma list, e.g. HIGH,CRITICAL) fails.
# Exceptions live in .trivyignore.yaml (SCAN_IGNOREFILE), Trivy's own
# format, which `qsdk publish --scan-allowlist` reads too:
#
#   vulnerabilities:
#     - id: CVE-2026-0001
#       statement: why it does not reach us, and what will fix it
#       expired_at: 2027-01-31
#
# (expired_at an unquoted date: Trivy reads it as a YAML timestamp.) An entry without a statement or an expiry, or past its expiry, fails the
# job before the scan. Counts by severity and what fails go to the job's
# summary.
#
#   .github/scan-image.sh IMAGE|FILE.tar
set -euo pipefail

TRIVY_IMAGE=docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
FAIL_ON=${SCAN_FAIL_ON:-CRITICAL}
IGNORE=${SCAN_IGNOREFILE:-.trivyignore.yaml}
[[ $# -eq 1 ]] || { echo "usage: $0 IMAGE|FILE.tar" >&2; exit 2; }
target=$1
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

if [[ -f "$IGNORE" ]]; then
  awk -v today="$(date -u +%F)" '
    function flush() {
      if (id != "") {
        if (stmt == "") { print "no statement: " id; bad = 1 }
        if (until == "") { print "no expired_at: " id; bad = 1 }
        else if (substr(until, 1, 10) < today) { print "expired on " substr(until, 1, 10) ": " id; bad = 1 }
      }
      id = ""; stmt = ""; until = ""
    }
    /^[[:space:]]*-[[:space:]]*id:/ { flush(); sub(/^[[:space:]]*-[[:space:]]*id:[[:space:]]*/, ""); id = $0; next }
    /^[[:space:]]*statement:/ { sub(/^[[:space:]]*statement:[[:space:]]*/, ""); stmt = $0; next }
    /^[[:space:]]*expired_at:/ { sub(/^[[:space:]]*expired_at:[[:space:]]*/, ""); gsub(/["\047]/, ""); until = $0; next }
    /^[^[:space:]#-]/ { flush() }
    END { flush(); exit bad }' "$IGNORE" || {
    echo "error: $IGNORE: every exception needs a statement and an expired_at not past" >&2
    exit 1
  }
fi

out=$(mktemp)
trap 'rm -f "$out"' EXIT
run=(docker run --rm -v trivy-cache:/root/.cache/trivy)
ignore=()
if [[ -f "$IGNORE" ]]; then
  run+=(-v "$(realpath "$IGNORE"):/scan/trivyignore.yaml:ro")
  ignore=(--ignorefile /scan/trivyignore.yaml)
fi
if [[ -f "$target" ]]; then
  run+=(-v "$(realpath "$target"):/scan/image.tar:ro")
  source=(--input /scan/image.tar)
else
  run+=(-v /var/run/docker.sock:/var/run/docker.sock:ro)
  source=("$target")
fi
"${run[@]}" "$TRIVY_IMAGE" image --quiet --scanners vuln --format json --timeout 20m \
  "${ignore[@]}" "${source[@]}" >"$out"

jq -r --arg name "$target" '
  [.Results[]?.Vulnerabilities[]?] | unique_by([.VulnerabilityID, .PkgName, .InstalledVersion]) as $v
  | "### Image scan: \($name)\n\n" +
    ([ "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN" ]
      | map(. as $s | "\($s) \([$v[] | select(.Severity == $s)] | length)") | join(" · "))' "$out" |
  tee -a "$summary"
blocking=$(jq -r --arg fail "$FAIL_ON" '
  ($fail | split(",")) as $f
  | [.Results[]?.Vulnerabilities[]? | select(.Severity as $s | $f | index($s))]
  | unique_by([.VulnerabilityID, .PkgName, .InstalledVersion])[]
  | "- \(.Severity) \(.VulnerabilityID) in \(.PkgName) \(.InstalledVersion) (\(if (.FixedVersion // "") == "" then "no fix yet" else "fixed in \(.FixedVersion)" end))"' "$out")
if [[ -n "$blocking" ]]; then
  printf '\nFails (%s; an exception goes in %s with a statement and an expired_at):\n%s\n' \
    "$FAIL_ON" "$IGNORE" "$blocking" | tee -a "$summary"
  exit 1
fi
echo "nothing at $FAIL_ON" | tee -a "$summary"
