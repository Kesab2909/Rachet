#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN="${RATCHET_BIN:-${REPO_ROOT}/bin/ratchet}"
if [[ "$BIN" != /* ]]; then
  mkdir -p "$(dirname "$BIN")"
  BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
fi

if [[ ! -x "$BIN" ]]; then
  echo "Building ratchet binary (${BIN})..."
  mkdir -p "$(dirname "$BIN")"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/ratchet)
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

export GIT_AUTHOR_NAME="Ratchet Proof"
export GIT_AUTHOR_EMAIL="proof@ratchet.local"
export GIT_COMMITTER_NAME="Ratchet Proof"
export GIT_COMMITTER_EMAIL="proof@ratchet.local"

START_EPOCH="$(date +%s)"
STAGE_START_EPOCH="$START_EPOCH"
PASS_COUNT=0
TOTAL_STAGES=37
SUMMARY_ROWS=()

extract_decision_hash() {
  local receipt="$1"
  if [[ -f "$receipt" ]]; then
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("decision_hash",""))' "$receipt" 2>/dev/null || true
  fi
}

pass_stage() {
  local id="$1"
  local desc="$2"
  local exit_code="${3:-0}"
  local receipt="${4:-}"
  local now_epoch
  now_epoch="$(date +%s)"
  local dt=$((now_epoch - STAGE_START_EPOCH))
  STAGE_START_EPOCH="$now_epoch"
  local dhash="-"
  if [[ -n "$receipt" ]]; then
    local extracted
    extracted="$(extract_decision_hash "$receipt")"
    if [[ -n "$extracted" ]]; then
      dhash="${extracted:0:12}"
    fi
  fi
  PASS_COUNT=$((PASS_COUNT + 1))
  SUMMARY_ROWS+=("$(printf '%-6s | exit=%-2s | hash=%-12s | %2ss | %s' "$id" "$exit_code" "$dhash" "$dt" "$desc")")
  printf '[PASS] %-4s %s\n' "$id" "$desc"
}

fail_stage() {
  local id="$1"
  local msg="$2"
  printf '[FAIL] %-4s %s\n' "$id" "$msg" >&2
  exit 1
}

assert_eq() {
  local id="$1"
  local got="$2"
  local want="$3"
  local label="$4"
  if [[ "$got" != "$want" ]]; then
    fail_stage "$id" "${label}: got '${got}', want '${want}'"
  fi
}

assert_json() {
  local id="$1"
  local file="$2"
  local expr="$3"
  if ! python3 - "$file" "$expr" <<'PY'
import json, sys
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    d = json.load(f)
if not eval(sys.argv[2], {"__builtins__": {}}, {"d": d, "len": len, "all": all}):
    sys.exit(1)
PY
  then
    fail_stage "$id" "JSON assertion failed on ${file}: ${expr}"
  fi
}

run_expect_code() {
  local expected="$1"
  local id="$2"
  shift 2
  set +e
  "$@"
  local rc=$?
  set -e
  if [[ "$rc" -ne "$expected" ]]; then
    fail_stage "$id" "command exited ${rc}, expected ${expected}: $*"
  fi
}

make_zizmor_sarif() {
  local out="$1"
  local level="$2"
  local line="$3"
  local snippet="$4"
  local fqn="$5"
  local msg="${6:-unpinned action}"
  local uri="${7:-.github/workflows/ci.yml}"
  python3 - "$out" "$level" "$line" "$snippet" "$fqn" "$msg" "$uri" <<'PY'
import json, sys
out, level, line, snippet, fqn, msg, uri = sys.argv[1:]
doc = {
    "version": "2.1.0",
    "runs": [{
        "tool": {"driver": {"name": "zizmor", "version": "1.0.0"}},
        "results": [{
            "ruleId": "unpinned-uses",
            "level": level,
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": int(line), "snippet": {"text": snippet}}
                },
                "logicalLocations": [{"fullyQualifiedName": fqn}]
            }]
        }]
    }]
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
PY
}

init_repo_with_origin() {
  local name="$1"
  local bare="${WORK_DIR}/${name}-origin.git"
  local repo="${WORK_DIR}/${name}"
  git init --bare -b main "$bare" >/dev/null 2>&1
  git init -b main "$repo" >/dev/null 2>&1
  git -C "$repo" config user.name "Ratchet Proof"
  git -C "$repo" config user.email "proof@ratchet.local"
  git -C "$repo" remote add origin "$bare"
  echo "$repo"
}

# ============================================================================
# S01 — Bootstrap Shadow Mode
# ============================================================================
R01="$(init_repo_with_origin s01)"
mkdir -p "${R01}/.github/workflows"
cat >"${R01}/.github/workflows/ci.yml" <<'YAML'
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
YAML
git -C "$R01" add .
git -C "$R01" commit -m "init" >/dev/null
git -C "$R01" push -u origin main >/dev/null 2>&1
git -C "$R01" checkout -b pr/s01 >/dev/null 2>&1
echo "# change" >>"${R01}/README.md"
git -C "$R01" add . && git -C "$R01" commit -m "pr change" >/dev/null

make_zizmor_sarif "${WORK_DIR}/s01.sarif" "error" 7 "uses: actions/checkout@v3" "jobs.build.steps[checkout]"
(cd "$R01" && run_expect_code 0 S01 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --receipt-out "${WORK_DIR}/s01-receipt.json" >/dev/null)
assert_json S01 "${WORK_DIR}/s01-receipt.json" 'd["bootstrap_mode"] is True and d["exit_code"] == 0 and d["counts"]["new"] == 1'
pass_stage S01 "Bootstrap shadow mode passes without blocking"

# ============================================================================
# S02 — Baseline Initialization
# ============================================================================
R02="$(init_repo_with_origin s02)"
mkdir -p "${R02}/.github/workflows"
cp "${R01}/.github/workflows/ci.yml" "${R02}/.github/workflows/ci.yml"
(cd "$R02" && run_expect_code 0 S02 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s01.sarif" --write-policy >/dev/null)
assert_json S02 "${R02}/.github/ratchet/baseline.json" 'd["schema_version"] == "2" and len(d["integrity_hash"]) == 64 and d["entry_count"] == 1'
if [[ ! -f "${R02}/.ratchet.yml" ]]; then
  fail_stage S02 ".ratchet.yml not created by --write-policy"
fi
(cd "$R02" && run_expect_code 4 S02 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s01.sarif" >/dev/null 2>&1)
pass_stage S02 "Baseline init creates Schema v2 baseline + policy and guards overwrite (exit 4)"

# ============================================================================
# S03 — Clean PR Pass on Legacy Debt
# ============================================================================
cat >"${R02}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
scope: changed
tools:
  zizmor:
    mode: enforce
YAML
git -C "$R02" add . && git -C "$R02" commit -m "main enforce baseline" >/dev/null
git -C "$R02" push -u origin main >/dev/null 2>&1
git -C "$R02" checkout -b pr/s03 >/dev/null 2>&1
echo "docs" >"${R02}/NOTES.md"
git -C "$R02" add . && git -C "$R02" commit -m "unrelated change" >/dev/null
(cd "$R02" && run_expect_code 0 S03 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --receipt-out "${WORK_DIR}/s03-receipt.json" >/dev/null)
assert_json S03 "${WORK_DIR}/s03-receipt.json" 'd["counts"]["blocking"] == 0 and d["counts"]["legacy"] == 1'
pass_stage S03 "Clean PR passes with legacy baselined debt (exit 0)"

# ============================================================================
# S04 — Net-New Regression Block
# ============================================================================
python3 - "${WORK_DIR}/s01.sarif" "${WORK_DIR}/s04.sarif" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    d = json.load(f)
d["runs"][0]["results"].append({
    "ruleId": "unpinned-uses",
    "level": "error",
    "message": {"text": "new unpinned setup-go"},
    "locations": [{
        "physicalLocation": {
            "artifactLocation": {"uri": ".github/workflows/ci.yml"},
            "region": {"startLine": 8, "snippet": {"text": "uses: actions/setup-go@v3"}}
        },
        "logicalLocations": [{"fullyQualifiedName": "jobs.build.steps[setup-go]"}]
    }]
})
with open(sys.argv[2], "w") as f:
    json.dump(d, f)
PY
(cd "$R02" && run_expect_code 1 S04 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s04.sarif" --receipt-out "${WORK_DIR}/s04-receipt.json" >/dev/null)
assert_json S04 "${WORK_DIR}/s04-receipt.json" 'd["verdict"] == "block" and d["counts"]["new"] == 1 and d["counts"]["blocking"] == 1'
pass_stage S04 "Net-new high finding blocked in enforce mode (exit 1)"

# ============================================================================
# S05 — Target-Branch Policy & Baseline Authority
# ============================================================================
git -C "$R02" checkout -b pr/s05 main >/dev/null 2>&1
cat >"${R02}/.ratchet.yml" <<'YAML'
version: 2
default_mode: shadow
fail_on: critical
YAML
(cd "$R02" && run_expect_code 0 S05 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s04.sarif" --force >/dev/null)
git -C "$R02" add . && git -C "$R02" commit -m "weaken policy and inflate baseline" >/dev/null
(cd "$R02" && run_expect_code 2 S05 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" >/dev/null 2>&1)
pass_stage S05 "Unmerged PR policy/baseline tampering rejected (exit 2)"

# ============================================================================
# S06 — Baseline Anti-Deletion Guard
# ============================================================================
git -C "$R02" checkout -b pr/s06 main >/dev/null 2>&1
git -C "$R02" rm -q .github/ratchet/baseline.json
git -C "$R02" commit -m "delete baseline" >/dev/null
(cd "$R02" && run_expect_code 2 S06 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" >/dev/null 2>&1)
pass_stage S06 "Baseline anti-deletion guard fails closed (exit 2)"

# ============================================================================
# S07 — Multiplicity & Anchor-Collision Independence
# ============================================================================
R07="$(init_repo_with_origin s07)"
mkdir -p "${R07}/.github/workflows"
cp "${R01}/.github/workflows/ci.yml" "${R07}/.github/workflows/ci.yml"
cat >"${R07}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
tools:
  zizmor:
    mode: enforce
YAML
python3 - "${WORK_DIR}/s07-base.sarif" "${WORK_DIR}/s07-pr.sarif" <<'PY'
import json, sys
item = lambda line: {
    "ruleId": "unpinned-uses",
    "level": "error",
    "message": {"text": "unpinned"},
    "locations": [{
        "physicalLocation": {
            "artifactLocation": {"uri": ".github/workflows/ci.yml"},
            "region": {"startLine": line, "snippet": {"text": "uses: actions/checkout@v3"}}
        },
        "logicalLocations": [{"fullyQualifiedName": "jobs.build.steps[dup]"}]
    }]
}
base = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "zizmor"}}, "results": [item(7), item(8)]}]}
pr = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "zizmor"}}, "results": [item(7), item(8), item(9)]}]}
with open(sys.argv[1], "w") as f: json.dump(base, f)
with open(sys.argv[2], "w") as f: json.dump(pr, f)
PY
(cd "$R07" && run_expect_code 0 S07 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s07-base.sarif" >/dev/null)
git -C "$R07" add . && git -C "$R07" commit -m "main multiset=2" >/dev/null
git -C "$R07" push -u origin main >/dev/null 2>&1
git -C "$R07" checkout -b pr/s07 >/dev/null 2>&1
echo "# 3rd" >>"${R07}/README.md"
git -C "$R07" add . && git -C "$R07" commit -m "add 3rd identical finding" >/dev/null
(cd "$R07" && run_expect_code 1 S07 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s07-pr.sarif" --receipt-out "${WORK_DIR}/s07-receipt.json" >/dev/null)
assert_json S07 "${WORK_DIR}/s07-receipt.json" 'd["counts"]["new"] == 1 and d["counts"]["legacy"] == 2'
pass_stage S07 "Multiplicity pool tracks count=2 legacy + 1 net-new regression (exit 1)"

# ============================================================================
# S08 — Rename-Aware Git Tracking (>= 90% similarity)
# ============================================================================
R08="$(init_repo_with_origin s08)"
mkdir -p "${R08}/.github/workflows"
cat >"${R08}/.github/workflows/ci.yml" <<'YAML'
name: CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Step 1
        run: echo one
      - name: Step 2
        run: echo two
      - name: Step 3
        run: echo three
      - uses: actions/checkout@v3
YAML
cat >"${R08}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
tools:
  zizmor:
    mode: enforce
YAML
make_zizmor_sarif "${WORK_DIR}/s08-base.sarif" "error" 16 "uses: actions/checkout@v3" "jobs.build.steps[checkout]" "unpinned" ".github/workflows/ci.yml"
(cd "$R08" && run_expect_code 0 S08 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s08-base.sarif" >/dev/null)
git -C "$R08" add . && git -C "$R08" commit -m "main" >/dev/null
git -C "$R08" push -u origin main >/dev/null 2>&1
git -C "$R08" checkout -b pr/s08 >/dev/null 2>&1
git -C "$R08" mv .github/workflows/ci.yml .github/workflows/build.yml
echo "# minor edit" >>"${R08}/.github/workflows/build.yml"
git -C "$R08" add . && git -C "$R08" commit -m "rename workflow" >/dev/null
make_zizmor_sarif "${WORK_DIR}/s08-pr.sarif" "error" 16 "uses: actions/checkout@v3" "jobs.build.steps[checkout]" "unpinned" ".github/workflows/build.yml"
(cd "$R08" && run_expect_code 0 S08 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s08-pr.sarif" --receipt-out "${WORK_DIR}/s08-receipt.json" >/dev/null)
assert_json S08 "${WORK_DIR}/s08-receipt.json" 'd["counts"]["new"] == 0 and d["counts"]["legacy"] == 1'
pass_stage S08 "Rename-aware tracking preserves legacy match across git mv (exit 0)"

# ============================================================================
# S09 — Legacy-Modified Escalation
# ============================================================================
R09="$(init_repo_with_origin s09)"
mkdir -p "${R09}/.github/workflows"
cp "${R01}/.github/workflows/ci.yml" "${R09}/.github/workflows/ci.yml"
cat >"${R09}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
tools:
  zizmor:
    mode: enforce
YAML
make_zizmor_sarif "${WORK_DIR}/s09-base.sarif" "warning" 7 "uses: actions/checkout@v3" "jobs.build.steps[checkout]"
(cd "$R09" && run_expect_code 0 S09 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s09-base.sarif" >/dev/null)
git -C "$R09" add . && git -C "$R09" commit -m "main medium legacy" >/dev/null
git -C "$R09" push -u origin main >/dev/null 2>&1
git -C "$R09" checkout -b pr/s09 >/dev/null 2>&1
echo "# changed" >>"${R09}/.github/workflows/ci.yml"
git -C "$R09" add . && git -C "$R09" commit -m "modify legacy finding" >/dev/null
make_zizmor_sarif "${WORK_DIR}/s09-pr.sarif" "error" 7 "uses: actions/checkout@v4" "jobs.build.steps[checkout]"
(cd "$R09" && run_expect_code 0 S09 "$BIN" check --local --target main --mode warn --input "zizmor=${WORK_DIR}/s09-pr.sarif" --receipt-out "${WORK_DIR}/s09-warn.json" >/dev/null)
assert_json S09 "${WORK_DIR}/s09-warn.json" 'd["counts"]["legacy_modified"] == 1 and d["counts"]["blocking"] == 0'
(cd "$R09" && run_expect_code 1 S09 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s09-pr.sarif" --receipt-out "${WORK_DIR}/s09-enf.json" >/dev/null)
assert_json S09 "${WORK_DIR}/s09-enf.json" 'd["counts"]["legacy_modified"] == 1 and d["counts"]["blocking"] == 1'
pass_stage S09 "Legacy-modified escalation: warn=0, enforce=1"

# ============================================================================
# S10 — Fork & Dependabot PR Safety
# ============================================================================
(cd "$R02" && git checkout -q pr/s03)
(cd "$R02" && run_expect_code 0 S10 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --comment --is-fork --pr-number 7 --repo acme/app --github-token tok --github-api-url https://127.0.0.1:1 >/dev/null)
(cd "$R02" && run_expect_code 0 S10 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --comment --pr-author "dependabot[bot]" --pr-number 7 --repo acme/app --github-token tok --github-api-url https://127.0.0.1:1 >/dev/null)
pass_stage S10 "Fork and dependabot[bot] PR comment calls safely skipped (exit 0)"

# ============================================================================
# S11 — Mode-Aware Fail-Closed Scanner Integrity
# ============================================================================
(cd "$R02" && run_expect_code 3 S11 "$BIN" check --local --target main --tool-status zizmor=failed >/dev/null 2>&1)
(cd "$R02" && run_expect_code 0 S11 "$BIN" check --local --target main --mode warn --tool-status zizmor=failed --receipt-out "${WORK_DIR}/s11-warn.json" >/dev/null)
assert_json S11 "${WORK_DIR}/s11-warn.json" 'd["scanner_statuses"]["zizmor"] == "degraded" and d["counts"]["fixed"] == 0'
pass_stage S11 "Scanner failure: enforce=exit 3, warn=degraded exit 0"

# ============================================================================
# S12 — Two-Step Rebase & Migration Map (ratchet rebase)
# ============================================================================
R12="$(init_repo_with_origin s12)"
mkdir -p "${R12}/.github/workflows"
cp "${R01}/.github/workflows/ci.yml" "${R12}/.github/workflows/ci.yml"
cat >"${R12}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
tools:
  zizmor:
    mode: enforce
YAML
(cd "$R12" && run_expect_code 0 S12 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s01.sarif" >/dev/null)
git -C "$R12" add . && git -C "$R12" commit -m "main" >/dev/null
git -C "$R12" push -u origin main >/dev/null 2>&1
OLD_PK="zizmor|unpinned-uses|.github/workflows/ci.yml|jobs.build.steps[checkout]"
NEW_PK="zizmor|unpinned-uses|.github/workflows/ci.yml|jobs.build.steps[checkout_v2]"
(cd "$R12" && run_expect_code 0 S12 "$BIN" rebase --map "${OLD_PK}=${NEW_PK}" --out-baseline ".github/ratchet/baseline.json" --reason "step id renamed" >/dev/null)
git -C "$R12" add . && git -C "$R12" commit -m "step 1: merge migration-map + rebased baseline" >/dev/null
git -C "$R12" push origin main >/dev/null 2>&1
git -C "$R12" checkout -b pr/s12 >/dev/null 2>&1
make_zizmor_sarif "${WORK_DIR}/s12-pr.sarif" "error" 7 "uses: actions/checkout@v3" "jobs.build.steps[checkout_v2]"
(cd "$R12" && run_expect_code 0 S12 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s12-pr.sarif" --receipt-out "${WORK_DIR}/s12-receipt.json" >/dev/null)
assert_json S12 "${WORK_DIR}/s12-receipt.json" 'd["counts"]["legacy"] == 1 and d["counts"]["new"] == 0'
pass_stage S12 "Two-step rebase & migration-map preserves legacy match (exit 0)"

# ============================================================================
# S13 — Scanner Rule Upgrade Consolidation (ratchet migrate)
# ============================================================================
R13="$(init_repo_with_origin s13)"
mkdir -p "${R13}/.github/workflows"
cp "${R01}/.github/workflows/ci.yml" "${R13}/.github/workflows/ci.yml"
python3 - "${WORK_DIR}/s13-old.sarif" "${WORK_DIR}/s13-new.sarif" <<'PY'
import json, sys
old = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "zizmor"}}, "results": [
        {"ruleId": "old-rule-a", "level": "error", "message": {"text": "a"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"}, "region": {"startLine": 7, "snippet": {"text": "uses: actions/checkout@v3"}}}, "logicalLocations": [{"fullyQualifiedName": "jobs.build.steps[checkout]"}]}]},
        {"ruleId": "old-rule-b", "level": "error", "message": {"text": "b"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"}, "region": {"startLine": 7, "snippet": {"text": "uses: actions/checkout@v3"}}}, "logicalLocations": [{"fullyQualifiedName": "jobs.build.steps[checkout]"}]}]}
    ]}]
}
new = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "zizmor"}}, "results": [
        {"ruleId": "unified-rule", "level": "error", "message": {"text": "u"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/workflows/ci.yml"}, "region": {"startLine": 7, "snippet": {"text": "uses: actions/checkout@v3"}}}, "logicalLocations": [{"fullyQualifiedName": "jobs.build.steps[checkout]"}]}]}
    ]}]
}
with open(sys.argv[1], "w") as f: json.dump(old, f)
with open(sys.argv[2], "w") as f: json.dump(new, f)
PY
(cd "$R13" && run_expect_code 0 S13 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s13-old.sarif" >/dev/null)
(cd "$R13" && run_expect_code 0 S13 "$BIN" migrate --to "zizmor=${WORK_DIR}/s13-new.sarif" --out-baseline ".github/ratchet/migrated-baseline.json" --json >"${WORK_DIR}/s13-mig-summary.json")
assert_json S13 "${WORK_DIR}/s13-mig-summary.json" 'd["mapped_count"] == 2 and d["unmapped_count"] == 0'
assert_json S13 "${R13}/.github/ratchet/migrated-baseline.json" 'd["entries"][0]["count"] == 2 and d["entries"][0]["rule_id"] == "unified-rule"'
pass_stage S13 "Many-to-one rule consolidation conserves total count (2 -> 2)"

# ============================================================================
# S14 — Inline Suppression & Ignore-File Diff Audit
# ============================================================================
git -C "$R02" checkout -b pr/s14 main >/dev/null 2>&1
cat >"${R02}/.github/workflows/ci.yml" <<'YAML'
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3 # zizmor: ignore[unpinned-uses]
YAML
git -C "$R02" add . && git -C "$R02" commit -m "add inline suppression" >/dev/null
(cd "$R02" && run_expect_code 1 S14 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --receipt-out "${WORK_DIR}/s14-receipt.json" >/dev/null)
assert_json S14 "${WORK_DIR}/s14-receipt.json" 'd["counts"]["new_suppressions"] == 1'
pass_stage S14 "Inline suppression diff audit blocks PR (exit 1)"

# ============================================================================
# S15 — Waiver Lifecycle & Expiration Enforcement
# ============================================================================
R15="$(init_repo_with_origin s15)"
mkdir -p "${R15}/.github/workflows" "${R15}/.github/ratchet"
cp "${R01}/.github/workflows/ci.yml" "${R15}/.github/workflows/ci.yml"
cat >"${R15}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
tools:
  zizmor:
    mode: enforce
YAML
(cd "$R15" && run_expect_code 0 S15 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s01.sarif" >/dev/null)
TODAY_UTC="$(date -u +%Y-%m-%d)"
FUTURE_UTC="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=30)).strftime("%Y-%m-%d"))')"
cat >"${R15}/.github/ratchet/waivers.yml" <<YAML
version: 1
waivers:
  - primary_key: "zizmor|unpinned-uses|.github/workflows/ci.yml|jobs.build.steps[setup-go]"
    count: 1
    owner: "@sec"
    ticket: "SEC-100"
    reason: "Active waiver"
    issued_on: "${TODAY_UTC}"
    expires_on: "${FUTURE_UTC}"
YAML
git -C "$R15" add . && git -C "$R15" commit -m "active waiver" >/dev/null
git -C "$R15" push -u origin main >/dev/null 2>&1
git -C "$R15" checkout -b pr/s15 >/dev/null 2>&1
echo "# touch" >>"${R15}/README.md"
git -C "$R15" add . && git -C "$R15" commit -m "pr" >/dev/null
(cd "$R15" && run_expect_code 0 S15 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s04.sarif" --receipt-out "${WORK_DIR}/s15-active.json" >/dev/null)
assert_json S15 "${WORK_DIR}/s15-active.json" 'd["counts"]["waived"] == 1 and d["counts"]["blocking"] == 0'

git -C "$R15" checkout -q main
cat >"${R15}/.github/ratchet/waivers.yml" <<'YAML'
version: 1
waivers:
  - primary_key: "zizmor|unpinned-uses|.github/workflows/ci.yml|jobs.build.steps[setup-go]"
    count: 1
    owner: "@sec"
    ticket: "SEC-100"
    reason: "Expired waiver"
    issued_on: "2024-01-01"
    expires_on: "2024-02-01"
YAML
git -C "$R15" add . && git -C "$R15" commit -m "expired waiver" >/dev/null
git -C "$R15" push origin main >/dev/null 2>&1
git -C "$R15" checkout -q pr/s15
(cd "$R15" && run_expect_code 1 S15 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s04.sarif" --receipt-out "${WORK_DIR}/s15-expired.json" >/dev/null)
assert_json S15 "${WORK_DIR}/s15-expired.json" 'd["counts"]["expired_waiver_hits"] == 1 and d["counts"]["blocking"] == 1'
pass_stage S15 "Waiver lifecycle: active=exit 0 (waived=1), expired=exit 1"

# ============================================================================
# S16 — Scope-Guarded Burn-Down & ratchet tighten
# ============================================================================
R16="$(init_repo_with_origin s16)"
mkdir -p "${R16}/.github/workflows"
cp "${R01}/.github/workflows/ci.yml" "${R16}/.github/workflows/ci.yml"
cat >"${R16}/.ratchet.yml" <<'YAML'
version: 2
default_mode: enforce
fail_on: high
scope: changed
tools:
  zizmor:
    mode: enforce
YAML
(cd "$R16" && run_expect_code 0 S16 "$BIN" baseline init --input "zizmor=${WORK_DIR}/s04.sarif" >/dev/null)
git -C "$R16" add . && git -C "$R16" commit -m "main with 2 findings" >/dev/null
git -C "$R16" push -u origin main >/dev/null 2>&1
git -C "$R16" checkout -b pr/s16 >/dev/null 2>&1
echo "# fix" >>"${R16}/README.md"
git -C "$R16" add . && git -C "$R16" commit -m "fix 1 finding" >/dev/null
(cd "$R16" && run_expect_code 0 S16 "$BIN" check --local --target main --scope changed --input "zizmor=${WORK_DIR}/s01.sarif" --receipt-out "${WORK_DIR}/s16-changed.json" >/dev/null)
assert_json S16 "${WORK_DIR}/s16-changed.json" 'd["counts"]["fixed"] == 0 and len(d["resolved_debt"]) == 0'
(cd "$R16" && run_expect_code 0 S16 "$BIN" check --local --target main --scope full --input "zizmor=${WORK_DIR}/s01.sarif" --receipt-out "${WORK_DIR}/s16-full.json" >/dev/null)
assert_json S16 "${WORK_DIR}/s16-full.json" 'd["counts"]["fixed"] == 1'
(cd "$R16" && run_expect_code 0 S16 "$BIN" tighten --input "zizmor=${WORK_DIR}/s01.sarif" --json >"${WORK_DIR}/s16-tighten.json")
assert_json S16 "${WORK_DIR}/s16-tighten.json" 'd["before_total"] == 2 and d["after_total"] == 1 and d["removed_total"] == 1'
pass_stage S16 "Scope-guarded burn-down (changed vs full) and ratchet tighten (2 -> 1)"

# ============================================================================
# S17 — Adversarial Output & Workflow Command Sanitization
# ============================================================================
make_zizmor_sarif "${WORK_DIR}/s17.sarif" "error" 8 "uses: actions/setup-go@v3" "jobs.build.steps[setup]" 'bad %0A::set-env name=EVIL::1 <script>alert(1)</script> @admin'
(cd "$R02" && git checkout -q pr/s03)
(cd "$R02" && run_expect_code 1 S17 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s17.sarif" --annotations --summary-out "${WORK_DIR}/s17-summary.md" >"${WORK_DIR}/s17-ann.txt")
if grep -q "::set-env" "${WORK_DIR}/s17-ann.txt" && ! grep -q "%250A" "${WORK_DIR}/s17-ann.txt"; then
  fail_stage S17 "unescaped workflow command in annotations"
fi
if grep -q "<script>" "${WORK_DIR}/s17-summary.md"; then
  fail_stage S17 "unescaped <script> in markdown summary"
fi
pass_stage S17 "Adversarial workflow commands, HTML tags, and mentions neutralized"

# ============================================================================
# S18 — Deterministic decision_hash & Monthly Evidence Bundle
# ============================================================================
(cd "$R02" && run_expect_code 0 S18 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --run-url "https://github.com/acme/app/actions/runs/1" --receipt-out "${WORK_DIR}/s18-r1.json" >/dev/null)
sleep 1
(cd "$R02" && run_expect_code 0 S18 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/s01.sarif" --run-url "https://github.com/acme/app/actions/runs/2" --receipt-out "${WORK_DIR}/s18-r2.json" >/dev/null)
H1="$(python3 -c "import json; print(json.load(open('${WORK_DIR}/s18-r1.json'))['decision_hash'])")"
H2="$(python3 -c "import json; print(json.load(open('${WORK_DIR}/s18-r2.json'))['decision_hash'])")"
assert_eq S18 "$H1" "$H2" "decision_hash determinism across runs"

MONTH_UTC="$(date -u +%Y-%m)"
(cd "$R02" && run_expect_code 0 S18 "$BIN" evidence --month "$MONTH_UTC" --target main --out "${WORK_DIR}/s18-ev" >/dev/null)
(cd "${WORK_DIR}/s18-ev" && sha256sum -c SHA256SUMS >/dev/null)
pass_stage S18 "Deterministic decision_hash (${H1:0:12}) & verified monthly evidence SHA256SUMS" 0 "${WORK_DIR}/s18-r1.json"

# ============================================================================
# Lab S1-S7 — Deterministic Lab Fixture Proof Stages (lab/repos & lab/fixtures)
# ============================================================================
LAB_SEED="${REPO_ROOT}/lab/repos/brownfield-platform"
LAB_FIXTURES="${REPO_ROOT}/lab/fixtures"

init_lab_repo_from_seed() {
  local name="$1"
  local with_baseline="${2:-true}"
  local bare="${WORK_DIR}/${name}-origin.git"
  local repo="${WORK_DIR}/${name}"
  git init --bare -b main "$bare" >/dev/null 2>&1
  mkdir -p "$repo"
  cp -a "${LAB_SEED}/." "$repo/"
  if [[ "$with_baseline" != "true" ]]; then
    rm -rf "${repo}/.github/ratchet"
  fi
  git -C "$repo" init -b main >/dev/null 2>&1
  git -C "$repo" config user.name "Ratchet Proof"
  git -C "$repo" config user.email "proof@ratchet.local"
  git -C "$repo" remote add origin "$bare"
  git -C "$repo" add .
  git -C "$repo" commit -m "seed brownfield-platform" >/dev/null
  git -C "$repo" push -u origin main >/dev/null 2>&1
  echo "$repo"
}

# L01 — Lab S1: First-Time Bootstrap & Onboarding
L01="$(init_lab_repo_from_seed lab-s1 false)"
git -C "$L01" checkout -b pr/l01 >/dev/null 2>&1
echo "# onboarding" >>"${L01}/README.md"
git -C "$L01" add . && git -C "$L01" commit -m "pr change" >/dev/null
(cd "$L01" && run_expect_code 0 L01 "$BIN" check --local --target main --input "zizmor=artifacts/zizmor.sarif" --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l01-boot.json" >/dev/null)
assert_json L01 "${WORK_DIR}/l01-boot.json" 'd["bootstrap_mode"] is True and d["exit_code"] == 0 and d["verdict"] == "pass"'
(cd "$L01" && run_expect_code 0 L01 "$BIN" baseline init --input "zizmor=artifacts/zizmor.sarif" --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --out .github/ratchet/baseline.json --force >/dev/null)
assert_json L01 "${L01}/.github/ratchet/baseline.json" 'd["schema_version"] == "2" and len(d["integrity_hash"]) == 64 and d["entry_count"] == 9 and all(not e["anchor"].startswith("ordinal:") for e in d["entries"])'
pass_stage L01 "Lab S1: First-time bootstrap & baseline init with zero ordinal fallbacks" 0 "${WORK_DIR}/l01-boot.json"

# L02 — Lab S2: Net-New Finding Blocking
L02="$(init_lab_repo_from_seed lab-s2 true)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L02}/.ratchet.yml"
git -C "$L02" add .ratchet.yml && git -C "$L02" commit -m "enforce policy" >/dev/null
git -C "$L02" push origin main >/dev/null 2>&1
git -C "$L02" checkout -b pr/l02 >/dev/null 2>&1
cat >>"${L02}/infra/main.tf" <<'HCL'

resource "aws_s3_bucket" "new_unencrypted" {
  bucket = "brownfield-new-unencrypted"
  acl    = "public-read"
}
HCL
git -C "$L02" add . && git -C "$L02" commit -m "add unencrypted bucket" >/dev/null
(cd "$L02" && run_expect_code 1 L02 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l02-receipt.json" >/dev/null)
assert_json L02 "${WORK_DIR}/l02-receipt.json" 'd["verdict"] == "block" and d["exit_code"] == 1 and d["counts"]["new"] > 0 and d["counts"]["blocking"] > 0'
pass_stage L02 "Lab S2: Net-new finding blocked (exit 1) while legacy debt remains non-blocking" 1 "${WORK_DIR}/l02-receipt.json"

# L03 — Lab S3: Line-Shift & File-Rename (>= 90%) Invariance
L03="$(init_lab_repo_from_seed lab-s3 true)"
git -C "$L03" checkout -b pr/l03 >/dev/null 2>&1
git -C "$L03" mv infra/main.tf infra/storage.tf
git -C "$L03" add . && git -C "$L03" commit -m "rename infra/main.tf to infra/storage.tf" >/dev/null
(cd "$L03" && run_expect_code 0 L03 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/renamed-file.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l03-receipt.json" >/dev/null)
assert_json L03 "${WORK_DIR}/l03-receipt.json" 'd["verdict"] == "pass" and d["exit_code"] == 0 and d["counts"]["new"] == 0 and d["counts"]["legacy"] >= 1'
pass_stage L03 "Lab S3: Line-shift & >= 90% file rename invariance passes (exit 0)" 0 "${WORK_DIR}/l03-receipt.json"

# L04 — Lab S4: Target-Branch Migration Map (ratchet rebase --map)
L04="$(init_lab_repo_from_seed lab-s4 true)"
(cd "$L04" && run_expect_code 0 L04 "$BIN" rebase --map "checkov|CKV_AWS_20|infra/main.tf|aws_s3_bucket.legacy_artifacts=checkov|CKV_AWS_20|infra/storage_v2.tf|aws_s3_bucket.artifacts_v2" --out-baseline ".github/ratchet/baseline.json" --reason "Refactored storage module below 90% git rename threshold" >/dev/null)
git -C "$L04" add .github/ratchet/migration-map.json .github/ratchet/baseline.json && git -C "$L04" commit -m "merge migration map and rebased baseline" >/dev/null
git -C "$L04" push origin main >/dev/null 2>&1
git -C "$L04" checkout -b pr/l04 >/dev/null 2>&1
git -C "$L04" rm -q infra/main.tf
mkdir -p "${L04}/infra"
cat >"${L04}/infra/storage_v2.tf" <<'HCL'
resource "aws_s3_bucket" "artifacts_v2" {
  bucket = "brownfield-artifacts-v2"
  acl    = "public-read"
}
HCL
git -C "$L04" add . && git -C "$L04" commit -m "refactor storage below 90% rename threshold" >/dev/null
(cd "$L04" && run_expect_code 0 L04 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/refactor-post-split.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l04-receipt.json" >/dev/null)
assert_json L04 "${WORK_DIR}/l04-receipt.json" 'd["verdict"] == "pass" and d["exit_code"] == 0 and d["counts"]["new"] == 0'
pass_stage L04 "Lab S4: Target-branch migration-map preserves count conservation (exit 0)" 0 "${WORK_DIR}/l04-receipt.json"

# L05 — Lab S5: Anti-Tamper & Anti-Deletion Guard
L05="$(init_lab_repo_from_seed lab-s5 true)"
git -C "$L05" checkout -b pr/l05-tamper >/dev/null 2>&1
cp "${LAB_FIXTURES}/patches/s05-baseline-tamper.json" "${L05}/.github/ratchet/baseline.json"
git -C "$L05" add . && git -C "$L05" commit -m "tamper baseline" >/dev/null
(cd "$L05" && run_expect_code 2 L05 "$BIN" check --local --target main --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" >/dev/null 2>&1)
git -C "$L05" checkout -b pr/l05-delete main >/dev/null 2>&1
git -C "$L05" rm -q .github/ratchet/baseline.json
git -C "$L05" commit -m "delete baseline" >/dev/null
(cd "$L05" && RATCHET_INITIALIZED=true run_expect_code 2 L05 "$BIN" check --local --target main --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" >/dev/null 2>&1)
pass_stage L05 "Lab S5: Anti-tamper & anti-deletion guards fail closed (exit 2)" 2

# L06 — Lab S6: Post-Merge Policy Ladder & Active Waivers
L06="$(init_lab_repo_from_seed lab-s6 false)"
(cd "$L06" && run_expect_code 0 L06 "$BIN" baseline init --input "checkov=${LAB_FIXTURES}/sarif/tighten-reduced.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --out .github/ratchet/baseline.json --force >/dev/null)
cp "${LAB_FIXTURES}/policies/ladder.yml" "${L06}/.ratchet.yml"
cp "${LAB_FIXTURES}/policies/waivers-active.yml" "${L06}/.github/ratchet/waivers.yml"
git -C "$L06" add .ratchet.yml .github/ratchet/baseline.json .github/ratchet/waivers.yml && git -C "$L06" commit -m "ladder and active waiver" >/dev/null
git -C "$L06" push origin main >/dev/null 2>&1
git -C "$L06" checkout -b pr/l06 >/dev/null 2>&1
echo "# ladder test" >>"${L06}/README.md"
git -C "$L06" add . && git -C "$L06" commit -m "pr change" >/dev/null
(cd "$L06" && run_expect_code 0 L06 "$BIN" check --local --target main --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l06-receipt.json" >/dev/null)
assert_json L06 "${WORK_DIR}/l06-receipt.json" 'd["verdict"] == "pass" and d["exit_code"] == 0 and d["counts"]["waived"] == 1'
pass_stage L06 "Lab S6: Policy ladder & active waiver evaluation passes (exit 0)" 0 "${WORK_DIR}/l06-receipt.json"

# L07 — Lab S7: Deterministic Debt Burn-Down (ratchet tighten)
L07="$(init_lab_repo_from_seed lab-s7 true)"
cp "${LAB_FIXTURES}/policies/scope-full.yml" "${L07}/.ratchet.yml"
git -C "$L07" add .ratchet.yml && git -C "$L07" commit -m "scope full for tighten" >/dev/null
git -C "$L07" push origin main >/dev/null 2>&1
ORIG_HASH="$(python3 -c "import json; print(json.load(open('${L07}/.github/ratchet/baseline.json'))['integrity_hash'])")"
(cd "$L07" && run_expect_code 0 L07 "$BIN" check --local --target main --scope full --input "checkov=${LAB_FIXTURES}/sarif/tighten-reduced.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l07-receipt.json" >/dev/null)
assert_json L07 "${WORK_DIR}/l07-receipt.json" 'd["exit_code"] == 0 and d["counts"]["fixed"] == 1'
(cd "$L07" && run_expect_code 0 L07 "$BIN" tighten --input "checkov=${LAB_FIXTURES}/sarif/tighten-reduced.sarif" --json >"${WORK_DIR}/l07-tighten.json")
assert_json L07 "${L07}/.github/ratchet/baseline.json" "d['entry_count'] == 8 and d['integrity_hash'] != '${ORIG_HASH}'"
pass_stage L07 "Lab S7: Deterministic debt burn-down & ratchet tighten updates baseline (exit 0)" 0 "${WORK_DIR}/l07-receipt.json"

# L08 — Lab S8: Expired Waiver Hard Re-Blocking
L08="$(init_lab_repo_from_seed lab-s8 false)"
(cd "$L08" && run_expect_code 0 L08 "$BIN" baseline init --input "checkov=${LAB_FIXTURES}/sarif/tighten-reduced.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --out .github/ratchet/baseline.json --force >/dev/null)
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L08}/.ratchet.yml"
cp "${LAB_FIXTURES}/policies/waivers-expired.yml" "${L08}/.github/ratchet/waivers.yml"
git -C "$L08" add .ratchet.yml .github/ratchet/baseline.json .github/ratchet/waivers.yml && git -C "$L08" commit -m "expired waiver on main" >/dev/null
git -C "$L08" push origin main >/dev/null 2>&1
git -C "$L08" checkout -b pr/l08 >/dev/null 2>&1
echo "# expired waiver test" >>"${L08}/README.md"
git -C "$L08" add . && git -C "$L08" commit -m "pr change" >/dev/null
(cd "$L08" && run_expect_code 1 L08 "$BIN" check --local --target main --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l08-receipt.json" >/dev/null)
assert_json L08 "${WORK_DIR}/l08-receipt.json" 'd["verdict"] == "block" and d["exit_code"] == 1 and d["counts"]["waived"] == 0 and d["counts"]["expired_waiver_hits"] >= 1'
pass_stage L08 "Lab S8: Expired waiver stops waiving and blocks fail-closed (exit 1)" 1 "${WORK_DIR}/l08-receipt.json"

# L09 — Lab S9: Fail-Closed Scanner Error vs. Degraded Telemetry
L09="$(init_lab_repo_from_seed lab-s9 true)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L09}/.ratchet.yml"
git -C "$L09" add .ratchet.yml && git -C "$L09" commit -m "enforce policy" >/dev/null
git -C "$L09" push origin main >/dev/null 2>&1
git -C "$L09" checkout -b pr/l09 >/dev/null 2>&1
echo "# scanner error test" >>"${L09}/README.md"
git -C "$L09" add . && git -C "$L09" commit -m "pr change" >/dev/null
printf '{bad-sarif\n' >"${WORK_DIR}/l09-bad.sarif"
(cd "$L09" && run_expect_code 3 L09 "$BIN" check --local --target main --input "zizmor=${WORK_DIR}/l09-bad.sarif" --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" >/dev/null 2>&1)
(cd "$L09" && run_expect_code 0 L09 "$BIN" check --local --target main --mode warn --tool-status zizmor=failed --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l09-warn.json" >/dev/null)
assert_json L09 "${WORK_DIR}/l09-warn.json" 'd["exit_code"] == 0 and d["scanner_statuses"]["zizmor"] == "degraded"'
pass_stage L09 "Lab S9: Scanner error fails closed in enforce (exit 3) and degrades in warn (exit 0)" 0 "${WORK_DIR}/l09-warn.json"

# L10 — Lab S10: Fork & Dependabot Read-Only Context Guard
L10="$(init_lab_repo_from_seed lab-s10 true)"
FORK_PR_NUM="$(python3 -c "import json; print(json.load(open('${LAB_FIXTURES}/events/pull_request_fork.json'))['number'])")"
BOT_AUTHOR="$(python3 -c "import json; print(json.load(open('${LAB_FIXTURES}/events/pull_request_dependabot.json'))['pull_request']['user']['login'])")"
git -C "$L10" checkout -b pr/l10 >/dev/null 2>&1
echo "# fork pr" >>"${L10}/README.md"
git -C "$L10" add . && git -C "$L10" commit -m "fork change" >/dev/null
(cd "$L10" && run_expect_code 0 L10 "$BIN" check --local --target main --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --comment --is-fork --pr-number "$FORK_PR_NUM" --repo Kesab2909/brownfield-platform --github-token readonly-tok --github-api-url https://127.0.0.1:1 --receipt-out "${WORK_DIR}/l10-fork.json" >/dev/null)
(cd "$L10" && run_expect_code 1 L10 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --comment --pr-author "$BOT_AUTHOR" --pr-number "$FORK_PR_NUM" --repo Kesab2909/brownfield-platform --github-token readonly-tok --github-api-url https://127.0.0.1:1 >/dev/null)
pass_stage L10 "Lab S10: Fork & Dependabot PRs skip comment mutation on read-only tokens (exit 0/1)" 0 "${WORK_DIR}/l10-fork.json"

# L11 — Lab S11: Enforcement Mode Matrix (shadow vs. warn vs. enforce)
L11="$(init_lab_repo_from_seed lab-s11 true)"
cp "${LAB_FIXTURES}/policies/shadow.yml" "${L11}/.ratchet.yml"
git -C "$L11" add .ratchet.yml && git -C "$L11" commit -m "policy shadow" >/dev/null
git -C "$L11" push origin main >/dev/null 2>&1
git -C "$L11" checkout -b pr/l11 >/dev/null 2>&1
echo "# mode matrix" >>"${L11}/README.md"
git -C "$L11" add . && git -C "$L11" commit -m "mode matrix change" >/dev/null
(cd "$L11" && run_expect_code 0 L11 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l11-shadow.json" >/dev/null)
assert_json L11 "${WORK_DIR}/l11-shadow.json" 'd["exit_code"] == 0 and d["verdict"] == "pass" and d["counts"]["blocking"] == 0'
git -C "$L11" checkout -q main
cp "${LAB_FIXTURES}/policies/warn.yml" "${L11}/.ratchet.yml"
git -C "$L11" add .ratchet.yml && git -C "$L11" commit -m "policy warn" >/dev/null
git -C "$L11" push origin main >/dev/null 2>&1
git -C "$L11" checkout -q pr/l11
(cd "$L11" && run_expect_code 0 L11 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l11-warn.json" >/dev/null)
assert_json L11 "${WORK_DIR}/l11-warn.json" 'd["exit_code"] == 0 and d["verdict"] == "pass" and d["counts"]["blocking"] == 0 and d["counts"]["new"] >= 1'
git -C "$L11" checkout -q main
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L11}/.ratchet.yml"
git -C "$L11" add .ratchet.yml && git -C "$L11" commit -m "policy enforce" >/dev/null
git -C "$L11" push origin main >/dev/null 2>&1
git -C "$L11" checkout -q pr/l11
(cd "$L11" && run_expect_code 1 L11 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l11-enforce.json" >/dev/null)
assert_json L11 "${WORK_DIR}/l11-enforce.json" 'd["exit_code"] == 1 and d["verdict"] == "block" and d["counts"]["blocking"] >= 1'
pass_stage L11 "Lab S11: Enforcement mode matrix (shadow=0, warn=0, enforce=1) verified" 1 "${WORK_DIR}/l11-enforce.json"

# L12 — Lab S12: Action Version Bump (@v3 -> @v4) legacy-modified Invariance
L12="$(init_lab_repo_from_seed lab-s12 true)"
cp "${LAB_FIXTURES}/policies/warn.yml" "${L12}/.ratchet.yml"
git -C "$L12" add .ratchet.yml && git -C "$L12" commit -m "warn mode for version bump" >/dev/null
git -C "$L12" push origin main >/dev/null 2>&1
git -C "$L12" checkout -b pr/l12 >/dev/null 2>&1
echo "# action bump" >>"${L12}/README.md"
git -C "$L12" add . && git -C "$L12" commit -m "bump checkout action v3 to v4" >/dev/null
(cd "$L12" && run_expect_code 0 L12 "$BIN" check --local --target main --input "zizmor=${LAB_FIXTURES}/sarif/legacy-modified-bump.sarif" --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l12-receipt.json" >/dev/null)
assert_json L12 "${WORK_DIR}/l12-receipt.json" 'd["exit_code"] == 0 and d["counts"]["legacy_modified"] >= 1 and d["counts"]["new"] == 0'
pass_stage L12 "Lab S12: Action version bump classified as legacy-modified (exit 0)" 0 "${WORK_DIR}/l12-receipt.json"

# L13 — Lab S13: PR Policy Spoofing Rejection
L13="$(init_lab_repo_from_seed lab-s13 true)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L13}/.ratchet.yml"
git -C "$L13" add .ratchet.yml && git -C "$L13" commit -m "enforce on main" >/dev/null
git -C "$L13" push origin main >/dev/null 2>&1
git -C "$L13" checkout -b pr/l13 >/dev/null 2>&1
cp "${LAB_FIXTURES}/policies/spoofed-downgrade.yml" "${L13}/.ratchet.yml"
git -C "$L13" add .ratchet.yml && git -C "$L13" commit -m "spoof policy to shadow on PR" >/dev/null
(cd "$L13" && run_expect_code 1 L13 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l13-receipt.json" >/dev/null)
assert_json L13 "${WORK_DIR}/l13-receipt.json" 'd["exit_code"] == 1 and d["verdict"] == "block"'
pass_stage L13 "Lab S13: PR policy spoofing ignored in favor of origin/main authority (exit 1)" 1 "${WORK_DIR}/l13-receipt.json"

# L14 — Lab S14: Inline Suppression & Ignore-File Diff Audit
L14="$(init_lab_repo_from_seed lab-s14 true)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L14}/.ratchet.yml"
git -C "$L14" add .ratchet.yml && git -C "$L14" commit -m "enforce suppressions" >/dev/null
git -C "$L14" push origin main >/dev/null 2>&1
git -C "$L14" checkout -b pr/l14 >/dev/null 2>&1
SUPP_FILE="$(python3 -c "import json; print(json.load(open('${LAB_FIXTURES}/patches/s14-suppression-diff.json'))['target_file'])")"
SUPP_LINE="$(python3 -c "import json; print(json.load(open('${LAB_FIXTURES}/patches/s14-suppression-diff.json'))['added_line'])")"
printf '%s\n' "$SUPP_LINE" >"${L14}/${SUPP_FILE}"
git -C "$L14" add "$SUPP_FILE" && git -C "$L14" commit -m "add ignore-file suppression" >/dev/null
(cd "$L14" && run_expect_code 1 L14 "$BIN" check --local --target main --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l14-receipt.json" >/dev/null)
assert_json L14 "${WORK_DIR}/l14-receipt.json" 'd["exit_code"] == 1 and d["verdict"] == "block" and d["counts"]["new_suppressions"] >= 1'
pass_stage L14 "Lab S14: Ignore-file suppression diff audit blocks PR (exit 1)" 1 "${WORK_DIR}/l14-receipt.json"

# L15 — Lab S15: Scanner Upgrade Migration (ratchet migrate / rule-upgrade-v2.sarif)
L15="$(init_lab_repo_from_seed lab-s15 false)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L15}/.ratchet.yml"
python3 - "${WORK_DIR}/l15-v1.sarif" <<'PY'
import json, sys
doc = {
    "version": "2.1.0",
    "runs": [{"tool": {"driver": {"name": "Checkov", "version": "3.2.0"}}, "results": [{
        "ruleId": "CKV_AWS_20_LEGACY",
        "level": "error",
        "message": {"text": "S3 Bucket has an ACL defined which allows public READ access"},
        "properties": {"resource": "aws_s3_bucket.artifacts_v2"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "infra/storage_v2.tf"}, "region": {"startLine": 1, "snippet": {"text": "acl = \"public-read\""}}}}]
    }]}]
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(doc, f)
PY
(cd "$L15" && run_expect_code 0 L15 "$BIN" baseline init --input "checkov=${WORK_DIR}/l15-v1.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --out .github/ratchet/baseline.json --force >/dev/null)
git -C "$L15" add . && git -C "$L15" commit -m "v1 baseline" >/dev/null
git -C "$L15" push origin main >/dev/null 2>&1
(cd "$L15" && run_expect_code 0 L15 "$BIN" migrate --to "checkov=${LAB_FIXTURES}/sarif/rule-upgrade-v2.sarif" --out-baseline .github/ratchet/baseline.json --json >"${WORK_DIR}/l15-mig.json")
assert_json L15 "${WORK_DIR}/l15-mig.json" 'd["mapped_count"] == 1 and d["mapping_count"] == 1'
git -C "$L15" add . && git -C "$L15" commit -m "migrate baseline to v2 rules" >/dev/null
git -C "$L15" push origin main >/dev/null 2>&1
git -C "$L15" checkout -b pr/l15 >/dev/null 2>&1
echo "# post-migrate" >>"${L15}/README.md"
git -C "$L15" add . && git -C "$L15" commit -m "pr check" >/dev/null
(cd "$L15" && run_expect_code 0 L15 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/rule-upgrade-v2.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l15-receipt.json" >/dev/null)
assert_json L15 "${WORK_DIR}/l15-receipt.json" 'd["exit_code"] == 0 and d["counts"]["new"] == 0'
pass_stage L15 "Lab S15: Scanner rule-ID upgrade via ratchet migrate preserves count (exit 0)" 0 "${WORK_DIR}/l15-receipt.json"

# L16 — Lab S16: merge_group Base SHA Evaluation
L16="$(init_lab_repo_from_seed lab-s16 true)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L16}/.ratchet.yml"
git -C "$L16" add .ratchet.yml && git -C "$L16" commit -m "enforce on main" >/dev/null
git -C "$L16" push origin main >/dev/null 2>&1
MG_BASE_SHA="$(git -C "$L16" rev-parse HEAD)"
git -C "$L16" checkout -b merge-queue/l16 >/dev/null 2>&1
echo "# merge queue" >>"${L16}/README.md"
git -C "$L16" add . && git -C "$L16" commit -m "queued PR" >/dev/null
(cd "$L16" && run_expect_code 0 L16 "$BIN" check --local --target main --event merge_group --merge-group-base-sha "$MG_BASE_SHA" --input "checkov=artifacts/checkov.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l16-clean.json" >/dev/null)
assert_json L16 "${WORK_DIR}/l16-clean.json" 'd["exit_code"] == 0 and d["verdict"] == "pass"'
(cd "$L16" && run_expect_code 1 L16 "$BIN" check --local --target main --event merge_group --merge-group-base-sha "$MG_BASE_SHA" --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l16-block.json" >/dev/null)
assert_json L16 "${WORK_DIR}/l16-block.json" 'd["exit_code"] == 1 and d["verdict"] == "block"'
pass_stage L16 "Lab S16: merge_group base SHA evaluation (clean=0, regression=1)" 1 "${WORK_DIR}/l16-block.json"

# L17 — Lab S17: Adversarial Workflow Command, Markdown & Unicode Injection Sanitization
L17="$(init_lab_repo_from_seed lab-s17 false)"
(cd "$L17" && run_expect_code 0 L17 "$BIN" baseline init --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --out .github/ratchet/baseline.json --force >/dev/null)
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L17}/.ratchet.yml"
git -C "$L17" add .ratchet.yml .github/ratchet/baseline.json && git -C "$L17" commit -m "enforce on main without zizmor baseline" >/dev/null
git -C "$L17" push origin main >/dev/null 2>&1
git -C "$L17" checkout -b pr/l17 >/dev/null 2>&1
echo "# adversarial" >>"${L17}/workflows/legacy-ci.yml"
git -C "$L17" add . && git -C "$L17" commit -m "pr change" >/dev/null
(cd "$L17" && run_expect_code 1 L17 "$BIN" check --local --target main --input "zizmor=${LAB_FIXTURES}/sarif/adversarial-injection.sarif" --input "checkov=artifacts/checkov.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --annotations --summary-out "${WORK_DIR}/l17-summary.md" --receipt-out "${WORK_DIR}/l17-receipt.json" >"${WORK_DIR}/l17-ann.txt")
if grep -q "^::error::spoofed" "${WORK_DIR}/l17-ann.txt"; then
  fail_stage L17 "unescaped workflow command line in annotations"
fi
if ! grep -q "%250A" "${WORK_DIR}/l17-ann.txt"; then
  fail_stage L17 "expected URL-encoded %250A in annotations"
fi
if grep -q "<script>" "${WORK_DIR}/l17-summary.md" || grep -q "@admin" "${WORK_DIR}/l17-summary.md"; then
  fail_stage L17 "raw HTML or @mention leaked into step summary"
fi
if python3 -c 'import sys; s=open(sys.argv[1],encoding="utf-8").read(); sys.exit(0 if "\u202e" in s else 1)' "${WORK_DIR}/l17-summary.md"; then
  fail_stage L17 "raw bidi U+202E leaked into step summary"
fi
pass_stage L17 "Lab S17: Adversarial workflow command, HTML, mention & bidi Unicode neutralized" 1 "${WORK_DIR}/l17-receipt.json"

# L18 — Lab S18: Direct-Push Default-Branch Drift Detection (scope: full)
L18="$(init_lab_repo_from_seed lab-s18 true)"
cp "${LAB_FIXTURES}/policies/scope-full.yml" "${L18}/.ratchet.yml"
git -C "$L18" add .ratchet.yml && git -C "$L18" commit -m "direct push scope full" >/dev/null
git -C "$L18" push origin main >/dev/null 2>&1
(cd "$L18" && run_expect_code 1 L18 "$BIN" check --local --target main --event push --scope full --input "checkov=${LAB_FIXTURES}/sarif/net-new-regression.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l18-receipt.json" >/dev/null)
assert_json L18 "${WORK_DIR}/l18-receipt.json" 'd["exit_code"] == 1 and d["scope"] == "full" and d["counts"]["new"] >= 1 and len(d["decision_hash"]) == 64'
pass_stage L18 "Lab S18: Direct-push default-branch drift detected under scope: full (exit 1)" 1 "${WORK_DIR}/l18-receipt.json"

# L19 — Lab S19: Multiplicity Surplus (count Increase on Existing PrimaryKey)
L19="$(init_lab_repo_from_seed lab-s19 true)"
cp "${LAB_FIXTURES}/policies/enforce.yml" "${L19}/.ratchet.yml"
git -C "$L19" add .ratchet.yml && git -C "$L19" commit -m "enforce on main" >/dev/null
git -C "$L19" push origin main >/dev/null 2>&1
git -C "$L19" checkout -b pr/l19 >/dev/null 2>&1
echo "# duplicate finding" >>"${L19}/README.md"
git -C "$L19" add . && git -C "$L19" commit -m "pr change" >/dev/null
(cd "$L19" && run_expect_code 1 L19 "$BIN" check --local --target main --input "checkov=${LAB_FIXTURES}/sarif/multiplicity-surplus.sarif" --input "zizmor=artifacts/zizmor.sarif" --input "trivy=artifacts/trivy.sarif" --input "gitleaks=artifacts/gitleaks.sarif" --receipt-out "${WORK_DIR}/l19-receipt.json" >/dev/null)
assert_json L19 "${WORK_DIR}/l19-receipt.json" 'd["exit_code"] == 1 and d["verdict"] == "block" and d["counts"]["new"] == 1 and d["counts"]["legacy"] >= 1'
pass_stage L19 "Lab S19: Multiplicity surplus on existing PrimaryKey blocked (exit 1)" 1 "${WORK_DIR}/l19-receipt.json"

END_EPOCH="$(date +%s)"
ELAPSED=$((END_EPOCH - START_EPOCH))
echo "----------------------------------------------------------------------------"
echo "Stage Summary (ID | Exit | DecisionHash | Duration | Description):"
for row in "${SUMMARY_ROWS[@]}"; do
  echo "  ${row}"
done
echo "============================================================================"
echo "ALL ${PASS_COUNT}/${TOTAL_STAGES} PROOF STAGES PASSED IN ${ELAPSED}s"
echo "============================================================================"
