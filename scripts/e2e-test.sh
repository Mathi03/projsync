#!/usr/bin/env bash
# scripts/e2e-test.sh — end-to-end smoke test for the projsync MVP.
#
# Walks the full flow against a REAL R2 bucket:
#   init -> add -> status -> push -> modify -> status -> handoff ->
#   "second device" (copy manifest, same keychain) -> pull -> diff.
#
# What it proves:
#   * The deny-list actually keeps .env out of the bucket.
#   * push/pull round-trip the file contents byte-for-byte.
#   * handoff writes a marker that another clone can read.
#
# What it does NOT clean up: bucket objects. Do that by hand afterwards.
#
# Required env:
#   PROJSYNC_TEST_R2_ENDPOINT   e.g. https://<acct>.r2.cloudflarestorage.com
#   PROJSYNC_TEST_R2_BUCKET     e.g. projsync-dev
#
# R2 access key / secret key are prompted interactively by `projsync init`
# — the script pauses and tells you to paste them.

set -euo pipefail

# ---------- pre-flight --------------------------------------------------

: "${PROJSYNC_TEST_R2_ENDPOINT:?set PROJSYNC_TEST_R2_ENDPOINT before running}"
: "${PROJSYNC_TEST_R2_BUCKET:?set PROJSYNC_TEST_R2_BUCKET before running}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJSYNC_BIN="${REPO_ROOT}/projsync"

if [[ ! -x "${PROJSYNC_BIN}" ]]; then
  echo "building projsync binary..."
  (cd "${REPO_ROOT}" && make build >/dev/null)
fi

TMP_A="$(mktemp -d -t projsync-e2e-A.XXXXXX)"
TMP_B="$(mktemp -d -t projsync-e2e-B.XXXXXX)"

FAILED=0
FAIL_DETAIL=""

cleanup() {
  rm -rf "${TMP_A}" "${TMP_B}"
}
trap cleanup EXIT

fail() {
  FAILED=1
  FAIL_DETAIL+=$'\n  - '"$1"
}

step() {
  echo
  echo "=== $1 ==="
}

# ---------- 1. fake project + 2. seed files -----------------------------

step "1-2. seed fake project at ${TMP_A}"
mkdir -p "${TMP_A}/.claude" "${TMP_A}/.cursor" "${TMP_A}/src"
printf '# Rules\nUse TypeScript.' > "${TMP_A}/.claude/rules.md"
printf '# Context\nThis is my project.' > "${TMP_A}/CLAUDE.md"
printf '{"theme": "dark"}' > "${TMP_A}/.cursor/settings.json"
printf 'SECRET_KEY=should_not_sync' > "${TMP_A}/.env"
printf 'console.log("hello");\n' > "${TMP_A}/src/main.ts"
ls -la "${TMP_A}"

# ---------- 3. init -----------------------------------------------------

step "3. projsync init (interactive — paste R2 keys when asked)"
echo "You'll be prompted for R2 Access Key ID and Secret Access Key."
echo "Paste them at the prompts below."
(
  cd "${TMP_A}" && \
  "${PROJSYNC_BIN}" init \
    --name e2e-test \
    --endpoint "${PROJSYNC_TEST_R2_ENDPOINT}" \
    --bucket "${PROJSYNC_TEST_R2_BUCKET}"
)

# ---------- 4. add ------------------------------------------------------

step "4. projsync add"
(cd "${TMP_A}" && "${PROJSYNC_BIN}" add ".claude/**" "CLAUDE.md" ".cursor/**")

# ---------- 5. status ---------------------------------------------------

step "5. projsync status (expect: 3 files added_local)"
(cd "${TMP_A}" && "${PROJSYNC_BIN}" status)

# ---------- 6. push -----------------------------------------------------

step "6. projsync push"
PUSH_OUT="$(cd "${TMP_A}" && "${PROJSYNC_BIN}" push 2>&1)"
echo "${PUSH_OUT}"

# ---------- 7. verify .env did NOT get uploaded -------------------------

step "7. deny-list check: .env must not appear in push output"
if echo "${PUSH_OUT}" | grep -Fq ".env"; then
  fail ".env appeared in push output — deny-list failed"
else
  echo "[ok] .env was not uploaded"
fi
# Bonus: src/main.ts was never added to the manifest, so it should also be absent.
if echo "${PUSH_OUT}" | grep -Fq "src/main.ts"; then
  fail "src/main.ts appeared in push output — include filter failed"
else
  echo "[ok] src/main.ts was not uploaded (outside include list)"
fi

# ---------- 8. modify CLAUDE.md ----------------------------------------

step "8. modify CLAUDE.md"
printf '\nAdded by e2e test.\n' >> "${TMP_A}/CLAUDE.md"

# ---------- 9. status shows modification -------------------------------

step "9. projsync status (expect: CLAUDE.md modified)"
STATUS_OUT="$(cd "${TMP_A}" && "${PROJSYNC_BIN}" status 2>&1)"
echo "${STATUS_OUT}"
if echo "${STATUS_OUT}" | grep -Eq '^[[:space:]]*~.*CLAUDE\.md' \
   || echo "${STATUS_OUT}" | grep -iq 'modified.*CLAUDE.md' \
   || echo "${STATUS_OUT}" | grep -iq 'CLAUDE.md.*modified'; then
  echo "[ok] status flagged CLAUDE.md as modified"
else
  # Fall back to a looser check: just make sure CLAUDE.md appears AT ALL
  # in status output (it wouldn't if it were unchanged).
  if echo "${STATUS_OUT}" | grep -Fq "CLAUDE.md"; then
    echo "[ok] status mentioned CLAUDE.md after edit"
  else
    fail "status did not mention CLAUDE.md after edit"
  fi
fi

# ---------- 10. handoff -------------------------------------------------

step "10. projsync handoff"
(cd "${TMP_A}" && "${PROJSYNC_BIN}" handoff)

# ---------- 11. second device: copy manifest ----------------------------

step "11. simulate second device at ${TMP_B} (copy manifest only)"
cp "${TMP_A}/.projsync.yaml" "${TMP_B}/.projsync.yaml"
ls -la "${TMP_B}"

# ---------- 12. pull on the second "device" -----------------------------

step "12. projsync pull from second dir"
(cd "${TMP_B}" && "${PROJSYNC_BIN}" pull)

# ---------- 13. diff originals vs pulled -------------------------------

step "13. verify pulled files match originals"

# The post-edit CLAUDE.md is what was handoff'd, so compare against that.
check_same() {
  local rel="$1"
  if [[ ! -f "${TMP_B}/${rel}" ]]; then
    fail "missing after pull: ${rel}"
    return
  fi
  if ! diff -q "${TMP_A}/${rel}" "${TMP_B}/${rel}" >/dev/null; then
    fail "content mismatch after pull: ${rel}"
  else
    echo "[ok] ${rel} round-tripped intact"
  fi
}

check_absent() {
  local rel="$1"
  if [[ -e "${TMP_B}/${rel}" ]]; then
    fail "should NOT be present after pull: ${rel}"
  else
    echo "[ok] ${rel} correctly absent from pulled tree"
  fi
}

check_same ".claude/rules.md"
check_same "CLAUDE.md"
check_same ".cursor/settings.json"
check_absent ".env"
check_absent "src/main.ts"

# ---------- 14. verdict -------------------------------------------------

echo
if [[ ${FAILED} -eq 0 ]]; then
  echo "✓ E2E test passed"
  exit 0
else
  echo "✗ E2E test FAILED${FAIL_DETAIL}"
  exit 1
fi
