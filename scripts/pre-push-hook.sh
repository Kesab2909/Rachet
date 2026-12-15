#!/usr/bin/env bash
# ratchet-managed-pre-push
# Fail-closed local Git pre-push hook for Ratchet security gate.
set -euo pipefail

fail() {
  printf 'ratchet pre-push: error: %s\n' "$1" >&2
  exit 4
}

if ! command -v git >/dev/null 2>&1; then
  fail "git executable not found on PATH"
fi

target="${RATCHET_TARGET:-main}"
if [[ -z "$target" || ! "$target" =~ ^[A-Za-z0-9._/-]+$ ]]; then
  fail "invalid RATCHET_TARGET: ${target}"
fi
if [[ "$target" == /* || "$target" == -* || "$target" == */ || "$target" == *.lock || "$target" == *".."* || "$target" == *"//"* ]]; then
  fail "unsafe RATCHET_TARGET ref name: ${target}"
fi

resolve_ratchet_bin() {
  if [[ -n "${RATCHET_BIN:-}" ]]; then
    if [[ ! -f "$RATCHET_BIN" || ! -x "$RATCHET_BIN" ]]; then
      fail "RATCHET_BIN is missing or not executable: ${RATCHET_BIN}"
    fi
    printf '%s\n' "$RATCHET_BIN"
    return 0
  fi

  local repo_root=""
  if repo_root="$(git rev-parse --show-toplevel 2>/dev/null)"; then
    if [[ -f "${repo_root}/bin/ratchet" && -x "${repo_root}/bin/ratchet" ]]; then
      printf '%s\n' "${repo_root}/bin/ratchet"
      return 0
    fi
  fi

  local path_bin=""
  if path_bin="$(command -v ratchet 2>/dev/null)"; then
    if [[ -f "$path_bin" && -x "$path_bin" ]]; then
      printf '%s\n' "$path_bin"
      return 0
    fi
  fi

  fail "ratchet binary not found or not executable (set RATCHET_BIN or run 'make build')"
}

validate_ref() {
  local ref="$1"
  local allow_delete="$2"

  if [[ "$allow_delete" == "true" && "$ref" == "(delete)" ]]; then
    return 0
  fi
  if [[ ! "$ref" =~ ^refs/[A-Za-z0-9._/-]+$ ]]; then
    fail "malformed or unsafe ref name: ${ref}"
  fi
  if [[ "$ref" == *".."* || "$ref" == *"//"* || "$ref" == */ || "$ref" == *.lock ]]; then
    fail "unsafe ref path traversal or trailing segment: ${ref}"
  fi
}

validate_sha() {
  local sha="$1"
  if [[ ! "$sha" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    fail "malformed object SHA: ${sha}"
  fi
}

ratchet_bin="$(resolve_ratchet_bin)"

ref_count=0
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line%$'\r'}"
  if [[ -z "$line" ]]; then
    continue
  fi

  local_ref=""
  local_sha=""
  remote_ref=""
  remote_sha=""
  extra=""
  IFS=' ' read -r local_ref local_sha remote_ref remote_sha extra <<< "$line"

  if [[ -z "$local_ref" || -z "$local_sha" || -z "$remote_ref" || -z "$remote_sha" || -n "$extra" ]]; then
    fail "malformed pre-push stdin line (expected 4 fields): ${line}"
  fi

  validate_ref "$local_ref" "true"
  validate_sha "$local_sha"
  validate_ref "$remote_ref" "false"
  validate_sha "$remote_sha"
  ref_count=$((ref_count + 1))
done

if [[ "$ref_count" -eq 0 ]]; then
  fail "empty stdin: expected at least one ref update line"
fi

set +e
"$ratchet_bin" check --local --target "$target"
rc=$?
set -e

exit "$rc"
