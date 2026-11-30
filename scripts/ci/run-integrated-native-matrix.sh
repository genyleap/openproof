#!/usr/bin/env bash
# Isolated historical baseline vs complete integrated native candidate.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ &&
   "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ && "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ ]] || exit 2
ROOT="$(git rev-parse --show-toplevel)"
mode="${1:-historical-native}"
requests=1536
case "$mode" in
  historical-native)
    BASE_SHA=ccb396182936d717960fdca319999baf2f580ff9
    BASE_DIR="${RUNNER_TEMP:?}/openproof-perf-baseline"
    loads=(1 8 32 128)
    ;;
  postgres-cpu|historical-fixture|historical-split-edge|historical-cpu-partition|historical-open-loop)
    BASE_SHA=ccb396182936d717960fdca319999baf2f580ff9
    BASE_DIR="${RUNNER_TEMP:?}/openproof-perf-baseline"
    loads=(1 8 32 128)
    if [[ "$mode" == historical-fixture || "$mode" == historical-split-edge || "$mode" == historical-cpu-partition || "$mode" == historical-open-loop ]]; then loads=(8 32); fi
    if [[ "$mode" == historical-open-loop ]]; then loads=(128); fi
    ;;
  native-native|native-mutation)
    BASE_SHA=9b5045eda94240d5e76e64616888e945ac40cf49
    if [[ "$mode" == native-mutation ]]; then BASE_SHA=ad6a8f0affd91749f6f5336f3079cd98f42924f2; fi
    BASE_DIR="${RUNNER_TEMP:?}/openproof-postgres-inline-native-control"
    loads=(1 8 32 128)
    if [[ "$mode" == native-mutation ]]; then loads=(1 32); fi
    git -C "$ROOT" fetch --no-tags --depth=1 origin "$BASE_SHA"
    git -C "$ROOT" worktree add --detach "$BASE_DIR" "$BASE_SHA"
    (
      cd "$BASE_DIR"
      cmake --preset gcc-release \
        -DCMAKE_PREFIX_PATH="$HOME/.cache/openproof/boost-1.88.0/install" \
        -DOPENPROOF_EXPERIMENTAL_GATEWAY_LIMITED_INLINING=ON \
        -DOPENPROOF_EXPERIMENTAL_POSTGRES_IO_LIMITED_INLINING=ON
      cmake --build --preset gcc-release --target opp --parallel 2
    )
    grep -qx 'OPENPROOF_EXPERIMENTAL_GATEWAY_LIMITED_INLINING:BOOL=ON' "$BASE_DIR/cmake-build-gcc-release/CMakeCache.txt"
    grep -qx 'OPENPROOF_EXPERIMENTAL_POSTGRES_IO_LIMITED_INLINING:BOOL=ON' "$BASE_DIR/cmake-build-gcc-release/CMakeCache.txt"
    ;;
  *) exit 2 ;;
esac
if [[ "$mode" == postgres-cpu || "$mode" == native-native || "$mode" == native-mutation || "$mode" == historical-fixture || "$mode" == historical-split-edge || "$mode" == historical-cpu-partition || "$mode" == historical-open-loop ]]; then
    [[ "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 2
    requests=6144
    # Validate the local PostgreSQL 16 service against the running database
    # on the exact benchmark port, not a parent slice or a PID from another
    # cluster. The hosted runner has no concurrent E2E trial.
    export OPENPROOF_E2E_PG_CPU_DIAGNOSTIC=1
    export OPENPROOF_E2E_PG_CPU_PID="$(systemctl show -p MainPID --value postgresql@16-main.service)"
    export OPENPROOF_E2E_PG_CPU_CGROUP="$(systemctl show -p ControlGroup --value postgresql@16-main.service)"
    export OPENPROOF_E2E_CPU_CLK_TCK="$(getconf CLK_TCK)"
    [[ "$OPENPROOF_E2E_PG_CPU_PID" =~ ^[1-9][0-9]+$ &&
       "$OPENPROOF_E2E_CPU_CLK_TCK" =~ ^[1-9][0-9]*$ &&
       "$OPENPROOF_E2E_PG_CPU_CGROUP" =~ ^/system\.slice/(system-postgresql\.slice/)?postgresql@16-main\.service$ ]] || exit 2
    data_dir="$(sudo -u postgres psql -XAt -v ON_ERROR_STOP=1 -p 5432 -d postgres -c 'show data_directory')"
    [[ "$data_dir" == /var/lib/postgresql/16/main ]] || exit 2
    [[ "$(sudo -u postgres head -n 1 "$data_dir/postmaster.pid")" == "$OPENPROOF_E2E_PG_CPU_PID" ]] || exit 2
    [[ -r "/sys/fs/cgroup$OPENPROOF_E2E_PG_CPU_CGROUP/cpu.stat" ]] || exit 2
fi
[[ "$(git -C "$ROOT" rev-parse HEAD)" == "$GITHUB_SHA" && "$(git -C "$BASE_DIR" rev-parse HEAD)" == "$BASE_SHA" ]] || exit 2
BASE="$BASE_DIR/cmake-build-gcc-release/apps/opp/opp"
CAND="$ROOT/cmake-build-gcc-release/apps/opp/opp"
[[ -x "$BASE" && -x "$CAND" ]] || exit 2
grep -qx 'OPENPROOF_EXPERIMENTAL_GATEWAY_LIMITED_INLINING:BOOL=ON' "$ROOT/cmake-build-gcc-release/CMakeCache.txt"
if [[ "$mode" == native-native || "$mode" == postgres-cpu || "$mode" == native-mutation || "$mode" == historical-fixture || "$mode" == historical-split-edge || "$mode" == historical-cpu-partition || "$mode" == historical-open-loop ]]; then
    grep -qx 'OPENPROOF_EXPERIMENTAL_POSTGRES_IO_LIMITED_INLINING:BOOL=ON' "$ROOT/cmake-build-gcc-release/CMakeCache.txt"
fi
OUT="$ROOT/integrated-native-matrix"
if [[ "$mode" == native-mutation ]]; then OUT="$ROOT/consolidated-mixed-mutation-matrix"; export OPENPROOF_E2E_MIXED_MUTATION=1; else unset OPENPROOF_E2E_MIXED_MUTATION; fi
if [[ "$mode" == native-native ]]; then OUT="$ROOT/restricted-prepared-operations-matrix"; fi
if [[ "$mode" == historical-split-edge ]]; then export OPENPROOF_E2E_SPLIT_TLS_EDGE=1; else unset OPENPROOF_E2E_SPLIT_TLS_EDGE; fi
if [[ "$mode" == historical-fixture ]]; then OUT="$ROOT/historical-fixture-cpu-matrix"; export OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC=1; else unset OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC; fi
if [[ "$mode" == historical-split-edge ]]; then OUT="$ROOT/historical-split-edge-matrix"; export OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC=1; fi
if [[ "$mode" == historical-cpu-partition || "$mode" == historical-open-loop ]]; then
    OUT="$ROOT/historical-cpu-partition-matrix"
    export OPENPROOF_E2E_SPLIT_TLS_EDGE=1 OPENPROOF_E2E_FIXTURE_CPU_DIAGNOSTIC=1
    [[ -n "${OPENPROOF_E2E_CPU_PARTITION:-}" ]] || exit 2
else
    unset OPENPROOF_E2E_CPU_PARTITION
fi
if [[ "$mode" == historical-open-loop ]]; then
    if [[ "${OPENPROOF_E2E_DIRECT_SATURATION:-}" == 1 ]]; then
      [[ "${OPENPROOF_E2E_DIRECT_ENGINE:-}" == 1 && "${OPENPROOF_E2E_ADMISSION_128:-}" == 1 && "${OPENPROOF_E2E_OPEN_LOOP_RATE:-}" =~ ^(1200|1800|2400)$ ]] || exit 2
    else
      [[ "${OPENPROOF_E2E_OPEN_LOOP_RATE:-}" =~ ^(300|600|900)$ ]] || exit 2
    fi
    matrix_dir=historical-open-loop-matrix
    if [[ "${OPENPROOF_E2E_DIRECT_ENGINE:-}" == 1 ]]; then matrix_dir=historical-direct-engine-matrix; fi
    if [[ "${OPENPROOF_E2E_DIRECT_SATURATION:-}" == 1 ]]; then matrix_dir=historical-direct-saturation-matrix; fi
    if [[ "${OPENPROOF_E2E_PERSISTENT_TLS:-}" == 1 ]]; then
      [[ "${OPENPROOF_E2E_DIRECT_ENGINE:-}" != 1 && "${OPENPROOF_E2E_ADMISSION_128:-}" == 1 ]] || exit 2
      matrix_dir=historical-persistent-tls-matrix
    fi
    mkdir -p "$ROOT/$matrix_dir"
    OUT="$ROOT/$matrix_dir/rate-$OPENPROOF_E2E_OPEN_LOOP_RATE"
else
    unset OPENPROOF_E2E_OPEN_LOOP_RATE OPENPROOF_E2E_DIRECT_ENGINE OPENPROOF_E2E_DIRECT_SATURATION OPENPROOF_E2E_PERSISTENT_TLS
fi
if [[ "$mode" == postgres-cpu ]]; then OUT="$ROOT/prepared-single-handler-historical-matrix"; fi
mkdir "$OUT"
printf 'baseline_commit=%s\ncandidate_commit=%s\n' "$BASE_SHA" "$GITHUB_SHA" > "$OUT/provenance.txt"
sha256sum "$BASE" "$CAND" >> "$OUT/provenance.txt"
run_trial() (
    local side="$1" trial="$2" concurrency="$3" warmup="$4" output="$5" binary sha legacy db
    local -a launcher=(node)
    if [[ "$mode" == historical-cpu-partition || "$mode" == historical-open-loop ]]; then
        launcher=(taskset -c "$OPENPROOF_E2E_FIXTURE_CPU_MASK" node)
    fi
    local -a overrides
    case "$side" in
      baseline)
        binary="$BASE"; sha="$BASE_SHA"
        if [[ "$mode" == native-mutation ]]; then
          legacy=0
          overrides=(OPENPROOF_E2E_EXECUTION_PROFILE=single-handler OPENPROOF_EXPERIMENTAL_REACTOR_THREADS=1 OPENPROOF_EXPERIMENTAL_HANDLER_THREADS=1 OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS=1)
        elif [[ "$mode" == native-native ]]; then
          legacy=0
          overrides=(OPENPROOF_E2E_EXECUTION_PROFILE=minimal OPENPROOF_EXPERIMENTAL_REACTOR_THREADS=1 OPENPROOF_EXPERIMENTAL_HANDLER_THREADS=2 OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS=1)
        else
          legacy=1
          overrides=(OPENPROOF_E2E_EXECUTION_PROFILE=auto)
        fi
        ;;
      candidate)
        binary="$CAND"; sha="$GITHUB_SHA"; legacy=0
        if [[ "$mode" == historical-open-loop && "${OPENPROOF_E2E_ADMISSION_128:-}" == 1 ]]; then
          overrides=(OPENPROOF_E2E_EXECUTION_PROFILE=single-handler-admission-128 OPENPROOF_EXPERIMENTAL_REACTOR_THREADS=1 OPENPROOF_EXPERIMENTAL_HANDLER_THREADS=1 OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS=1 OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS=128)
        elif [[ "$mode" == postgres-cpu || "$mode" == native-mutation || "$mode" == historical-fixture || "$mode" == historical-split-edge || "$mode" == historical-cpu-partition || "$mode" == historical-open-loop ]]; then
          overrides=(OPENPROOF_E2E_EXECUTION_PROFILE=single-handler OPENPROOF_EXPERIMENTAL_REACTOR_THREADS=1 OPENPROOF_EXPERIMENTAL_HANDLER_THREADS=1 OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS=1)
        else
          overrides=(OPENPROOF_E2E_EXECUTION_PROFILE=minimal OPENPROOF_EXPERIMENTAL_REACTOR_THREADS=1 OPENPROOF_EXPERIMENTAL_HANDLER_THREADS=2 OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS=1)
        fi
        ;;
      *) exit 2 ;;
    esac
    db="opp_e2e_int_${GITHUB_RUN_ID}_${GITHUB_RUN_ATTEMPT}_${concurrency}_${trial}_${side}"
    [[ ${#db} -le 63 ]] || exit 2
    sudo -u postgres createdb -O openproof_ci "$db"
    trap 'sudo -u postgres dropdb --if-exists "$db"' EXIT
    env -u OPENPROOF_EXPERIMENTAL_HANDLER_THREADS -u OPENPROOF_EXPERIMENTAL_REACTOR_PUBLIC_READS \
      -u OPENPROOF_EXPERIMENTAL_CPU_BUDGET -u OPENPROOF_EXPERIMENTAL_REACTOR_THREADS \
      -u OPENPROOF_E2E_EXECUTION_PROFILE -u OPENPROOF_EXPERIMENTAL_PENDING_HANDLERS "${overrides[@]}" \
      OPENPROOF_E2E_POSTGRES="postgresql://openproof_ci:ci_disposable_only@127.0.0.1:5432/$db" \
      OPENPROOF_E2E_DATABASE_ACK=YES_I_UNDERSTAND_THIS_DATABASE_MUST_BE_DISPOSABLE \
      OPENPROOF_E2E_OPP="$binary" OPENPROOF_E2E_COMMIT="$sha" OPENPROOF_E2E_EXPECT_LEGACY_AUTH="$legacy" \
      OPENPROOF_E2E_LOAD_REQUESTS="$requests" OPENPROOF_E2E_LOAD_WARMUP="$warmup" OPENPROOF_E2E_LOAD_CONCURRENCY="$concurrency" \
      OPENPROOF_E2E_METRICS_FILE="$output/$side-$trial.json" "${launcher[@]}" "$ROOT/scripts/e2e-identity-platform.mjs"
    [[ -s "$output/$side-$trial.json" ]]
)
for concurrency in "${loads[@]}"; do
    warmup=$(( (2*concurrency+5)/6*6 ))
    if (( warmup < 24 )); then warmup=24; fi
    output="$OUT/c$concurrency"
    mkdir "$output"
    for trial in 1 2 3 4; do
        if (( trial % 2 == 1 )); then
            run_trial baseline "$trial" "$concurrency" "$warmup" "$output"
            run_trial candidate "$trial" "$concurrency" "$warmup" "$output"
        else
            run_trial candidate "$trial" "$concurrency" "$warmup" "$output"
            run_trial baseline "$trial" "$concurrency" "$warmup" "$output"
        fi
        node "$ROOT/scripts/compare-e2e-metrics.mjs" "$output/baseline-$trial.json" "$output/candidate-$trial.json"
    done
    if [[ "$mode" == native-mutation ]]; then
        node "$ROOT/scripts/summarize-mixed-read.mjs" "$output" "$BASE_SHA" "$GITHUB_SHA" "$concurrency" single-handler-native-mutation
    elif [[ "$mode" == native-native ]]; then
        node "$ROOT/scripts/summarize-mixed-read.mjs" "$output" "$BASE_SHA" "$GITHUB_SHA" "$concurrency" native-precision
    elif [[ "$mode" == historical-open-loop ]]; then
        node "$ROOT/scripts/summarize-mixed-read.mjs" "$output" "$BASE_SHA" "$GITHUB_SHA" "$concurrency" single-handler-historical-open-loop
    elif [[ "$mode" == postgres-cpu || "$mode" == historical-fixture || "$mode" == historical-split-edge || "$mode" == historical-cpu-partition ]]; then
        node "$ROOT/scripts/summarize-mixed-read.mjs" "$output" "$BASE_SHA" "$GITHUB_SHA" "$concurrency" single-handler-historical-precision
    else
        node "$ROOT/scripts/summarize-mixed-read.mjs" "$output" "$BASE_SHA" "$GITHUB_SHA" "$concurrency"
    fi
done
