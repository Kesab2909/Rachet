#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN="${RATCHET_BIN:-${REPO_ROOT}/bin/ratchet}"
RUNS="${BENCHMARK_RUNS:-10}"
OUT_PATH=""

fail() {
  printf 'benchmark: error: %s\n' "$1" >&2
  exit 4
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      if [[ $# -lt 2 || -z "$2" ]]; then
        fail "--out requires a non-empty file path"
      fi
      OUT_PATH="$2"
      shift 2
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

if [[ ! "$RUNS" =~ ^[1-9][0-9]*$ ]]; then
  fail "BENCHMARK_RUNS must be a positive integer, got '${RUNS}'"
fi
if [[ "$RUNS" -gt 1000 ]]; then
  fail "BENCHMARK_RUNS must be <= 1000, got '${RUNS}'"
fi
if [[ -n "$OUT_PATH" && "$OUT_PATH" == *".."* ]]; then
  fail "--out path must not contain '..': ${OUT_PATH}"
fi
if ! command -v python3 >/dev/null 2>&1; then
  fail "python3 is required for high-resolution timing and percentile calculation"
fi
if ! command -v git >/dev/null 2>&1; then
  fail "git is required"
fi

if [[ ! -x "$BIN" ]]; then
  echo "Building ratchet binary (${BIN})..." >&2
  mkdir -p "$(dirname "$BIN")"
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/ratchet)
fi
if [[ ! -x "$BIN" ]]; then
  fail "ratchet binary is not executable: ${BIN}"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

SEED_DIR="${REPO_ROOT}/lab/repos/brownfield-platform"
if [[ ! -d "$SEED_DIR" ]]; then
  fail "seeded repository missing: ${SEED_DIR}"
fi

SANDBOX="${WORK_DIR}/repo"
BARE="${WORK_DIR}/origin.git"
git init --bare -b main "$BARE" >/dev/null 2>&1
mkdir -p "$SANDBOX"
cp -a "${SEED_DIR}/." "$SANDBOX/"
git -C "$SANDBOX" init -b main >/dev/null 2>&1
git -C "$SANDBOX" config user.name "Ratchet Benchmark"
git -C "$SANDBOX" config user.email "bench@ratchet.local"
git -C "$SANDBOX" remote add origin "$BARE"
git -C "$SANDBOX" add .
git -C "$SANDBOX" commit -m "seed brownfield-platform" >/dev/null
git -C "$SANDBOX" push -u origin main >/dev/null 2>&1
git -C "$SANDBOX" checkout -b pr/bench >/dev/null 2>&1
echo "# benchmark run" >>"${SANDBOX}/README.md"
git -C "$SANDBOX" add README.md && git -C "$SANDBOX" commit -m "bench pr" >/dev/null

python3 - "$BIN" "$SANDBOX" "$WORK_DIR" "$RUNS" "$OUT_PATH" <<'PY'
import json
import math
import os
import shutil
import subprocess
import sys
import time

bin_path, sandbox, work_dir, runs_str, out_path = sys.argv[1:]
runs = int(runs_str)

sarif_names = ["zizmor.sarif", "checkov.sarif", "trivy.sarif", "gitleaks.sarif"]
src_artifacts = os.path.join(sandbox, "artifacts")
stage_dir = os.path.join(work_dir, "staged_sarif")
os.makedirs(stage_dir, exist_ok=True)
receipt_path = os.path.join(work_dir, "receipt.json")

def run_once(idx: int):
    t_total_start = time.perf_counter_ns()

    t_up_start = time.perf_counter_ns()
    for name in sarif_names:
        src = os.path.join(src_artifacts, name)
        dst = os.path.join(stage_dir, name)
        shutil.copyfile(src, dst)
        with open(dst, "r", encoding="utf-8") as f:
            json.load(f)
    t_up_end = time.perf_counter_ns()

    cmd = [
        bin_path,
        "check",
        "--local",
        "--target", "main",
        "--input", f"zizmor={os.path.join(stage_dir, 'zizmor.sarif')}",
        "--input", f"checkov={os.path.join(stage_dir, 'checkov.sarif')}",
        "--input", f"trivy={os.path.join(stage_dir, 'trivy.sarif')}",
        "--input", f"gitleaks={os.path.join(stage_dir, 'gitleaks.sarif')}",
        "--receipt-out", receipt_path,
    ]
    t_chk_start = time.perf_counter_ns()
    proc = subprocess.run(cmd, cwd=sandbox, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    t_chk_end = time.perf_counter_ns()
    if proc.returncode != 0:
        raise RuntimeError(f"ratchet check failed on run {idx} (exit {proc.returncode}): {proc.stderr}")

    t_total_end = time.perf_counter_ns()
    return {
        "run": idx,
        "upstream_scanner_ms": round((t_up_end - t_up_start) / 1_000_000.0, 3),
        "ratchet_check_ms": round((t_chk_end - t_chk_start) / 1_000_000.0, 3),
        "total_ms": round((t_total_end - t_total_start) / 1_000_000.0, 3),
    }

# 1 warm-up run excluded from statistics.
run_once(0)

samples = [run_once(i) for i in range(1, runs + 1)]

def stats(values):
    s = sorted(values)
    n = len(s)
    mid = n // 2
    if n % 2 == 1:
        median = s[mid]
    else:
        median = round((s[mid - 1] + s[mid]) / 2.0, 3)
    p95_idx = max(0, min(n - 1, math.ceil(0.95 * n) - 1))
    return {
        "min_ms": s[0],
        "median_ms": median,
        "p95_ms": s[p95_idx],
        "max_ms": s[-1],
    }

up_stats = stats([x["upstream_scanner_ms"] for x in samples])
chk_stats = stats([x["ratchet_check_ms"] for x in samples])
tot_stats = stats([x["total_ms"] for x in samples])

overhead_pct = 0.0
if tot_stats["median_ms"] > 0:
    overhead_pct = round((chk_stats["median_ms"] / tot_stats["median_ms"]) * 100.0, 2)

result = {
    "schema_version": "1",
    "runs": runs,
    "warmup_runs_excluded": 1,
    "ratchet_overhead_median_pct": overhead_pct,
    "summary": {
        "upstream_scanner_ms": up_stats,
        "ratchet_check_ms": chk_stats,
        "total_ms": tot_stats,
    },
    "samples": samples,
}

print(f"### Ratchet Runner Latency Benchmark (N={runs}, 1 warm-up excluded)\n")
print("| Component | Min (ms) | Median (ms) | p95 (ms) | Max (ms) |")
print("| --- | ---: | ---: | ---: | ---: |")
for label, st in [
    ("Upstream Scanner Prep (`upstream_scanner_ms`)", up_stats),
    ("Ratchet Gate (`ratchet_check_ms`)", chk_stats),
    ("Total End-to-End (`total_ms`)", tot_stats),
]:
    print(f"| {label} | {st['min_ms']:.3f} | {st['median_ms']:.3f} | {st['p95_ms']:.3f} | {st['max_ms']:.3f} |")
print(f"\nRatchet median share of total gate runtime: **{overhead_pct:.2f}%**")

if out_path:
    out_dir = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
PY
