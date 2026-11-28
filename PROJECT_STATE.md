# OpenProof execution state — 2026-11-28

## Acceptance and current status

**OPEN — not production acceptance.** Strict historical gate: every one of 16 alternating matched pairs (C1/8/32/128, 4 pairs each, 1,536 validated responses per trial, 49,152 total) must improve Mixed-read throughput by >=10%, decrease OpenProof process CPU per request by >=10%, and regress p99 by no more than 5%. Correctness, isolation, bounded resources, debug/ASan and native E2E must pass. Do not weaken these criteria or merge failed experiments. CPU metrics measure the OpenProof process, not PostgreSQL or total host CPU. Requalify historical gate on any accepted runtime candidate.

Historical baseline: `ccb396182936d717960fdca319999baf2f580ff9`.
Best verified runtime control: `65918aaf71879b5754dc33bdc9b51421173c218e`, PR #154 (draft), stacked on #139 and #134; not merged to dev/main. Latest historical run #156: [46163523135](https://github.com/genyleap/openproof/actions/runs/46163523135), artifact 15273510537. All correctness/hardening jobs passed; strict efficiency gate failed. Paired medians:

| Concurrency | Throughput delta | CPU delta | Worst pair p99 delta |
|---:|---:|---:|---:|
| 1 | +2.69% | -1.85% | +1.58% |
| 8 | +1.43% | -5.14% | +3.45% |
| 32 | +0.56% | -6.70% | +0.82% |
| 128 | +0.47% | -5.17% | +0.46% |

At C32/C128 user CPU +26.11/+29.73%, system CPU -30.69/-31.35% vs historical. C32/C128 throughput pair minima -0.05/-0.72%. Median improvements are not universal per-pair success.

## Verified findings and rejected experiments

- #152 run 46149251219: instrumented access-read SQL planning cost was >30x historical on tested C1/C32 fixtures. #154 fences a unique eligible token lookup using MATERIALIZED CTE; #155 run 46154751490 found access planning -66.58/-66.66% at C1/C32 vs prior native; total planning -60.97/-60.58%. Instrumentation is diagnostic, not acceptance.
- #154 run 46154282685, artifact 15270155784: against prior native control, C1/8/32/128 throughput +13.07/+3.44/+1.79/+2.34%; CPU -0.63/-2.38/-1.19/-1.51%; p99 -12.27/-3.42/-2.42/-1.11%. All six CI jobs passed. Exact candidate/control provenance inside artifact.
- #139 run 46129162741: narrow GCC16 PostgreSQL I/O inlining optimization reduced CPU ~4.4% vs prior native; throughput nearly unchanged; one p99 regression. Keep flags matched in experiments.
- #147 route attribution showed increased historical-relative CPU on readiness, UserInfo, protected proxy and introspection. #150 corrected CPU profiling (run 46148042321) observed more epoll_ctl samples; profiling includes non-measurement work and does not establish causal attribution.
- Rejected: #135 shared pool strand; #144 separated decoder; #145 proxy flattening; #146 grant sorting; #149 readiness extra roundtrip removal; #151 pre-sanitized pool (CPU regression); #153 lease-scoped readiness descriptor; #157 fixed DISCARD ALL simple query (no material improvement); #158 row ownership moves (CPU -0.91/+0.88/-1.72/+1.79%, throughput 0.00/-1.03/+0.07/-1.01%; all six CI jobs passed, run 46171842230, artifact 15276781688). Do not revive without new evidence.
- Preserve mandatory DISCARD ALL, per-query descriptor ownership, single-row bounded libpq results, tenant/lifecycle validation, live authorization and cancellation/deadline semantics. No auth cache or session-reset bypass.

## Active experiment: native worker initiation

Branch `perf/native-worker-initiation-20261128`, isolated worktree, based on best verified control 65918aa.
Source inspection: existing non-reactor route dispatch creates an outer worker coroutine, constructs a per-request strand there, then co_spawns a second coroutine on that strand. Prior direct reactor-held strand caused shutdown lifetime risk (05dac19 fixed it). New approach: non-coroutine async_initiate helper constructs the strand only within synchronous initiation, forwards the actual completion handler directly to a single co_spawn. Reactor coroutine stores no worker strand as a local; retains original associated completion executor and cancellation slot. Keep request isolation, bounded admission, no synchronous fallback for reactor-only routes. Candidate is not proven safe or faster until dynamic tests and matched benchmark pass.
- Update both static dispatch contracts; extend 32-reactor-thread real TCP test to assert exact strand affinity before and after suspension; existing suspended-handler shutdown test and ASan must pass.
- PR #159, commit 1fb7077, run 46180908524: 54/54 local static contracts passed. Hosted Static checks, schema round-trip and LDAPS preflight passed; build, debug and ASan still active at last inspection. Server's system Boost 1.83 is not the qualified 1.88.
- Matched native-native benchmark: 65918aa control, identical limited-inlining flags and minimal executor profile, four pairs at each C1/8/32/128. Artifact name openproof-native-worker-initiation-matrix.
- Next: inspect CI jobs and logs, resolve compile/runtime issues without relaxing safety, download raw artifact and recompute all pairs. Reject if no material gain or any unresolved regression. If viable, rerun strict historical gate. Keep this state updated as evidence arrives.

## Parallel diagnostic: PostgreSQL service CPU accounting

Branch `perf/postgres-cpu-accounting-20261128`, based directly on 65918aa, with no runtime source changes. Compare the same historical Blocking runtime with the verified planner candidate at C1/C32, four alternating pairs each (24,576 validated responses total). The hosted runner verifies the PostgreSQL 16 postmaster PID, service cgroup v2 and actual data directory on port 5432. Capture aggregate CPU usage, user and system microseconds around measured requests, and verify process start and cgroup inode identity across snapshots. Combine separately with OPP process CPU converted using the runner clock tick rate. No SQL query, profiler or subprocess is added to the measured window. Cgroup totals include background PostgreSQL maintenance, not just client work; OPP tick accounting has coarser resolution. The combined total is not total host CPU. Use as diagnostic only; do not weaken acceptance or claim a runtime speedup. Reject missing, decreasing, or inconsistent measurements. Local parser, scope/identity checks, process-usage regression, paired report regressions and static migration gate pass. Dynamic hosted evidence pending. Artifact `openproof-postgres-cpu-accounting-matrix`. Source: Linux kernel cgroup v2 CPU accounting documentation (https://docs.kernel.org/admin-guide/cgroup-v2.html).
