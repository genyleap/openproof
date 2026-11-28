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

## Rejected experiment: native worker initiation

Branch `perf/native-worker-initiation-20261128`, isolated worktree, based on best verified control 65918aa.
Source inspection: existing non-reactor route dispatch creates an outer worker coroutine, constructs a per-request strand there, then co_spawns a second coroutine on that strand. Prior direct reactor-held strand caused shutdown lifetime risk (05dac19 fixed it). New approach: non-coroutine async_initiate helper constructs the strand only within synchronous initiation, forwards the actual completion handler directly to a single co_spawn. Reactor coroutine stores no worker strand as a local; retains original associated completion executor and cancellation slot. Keep request isolation, bounded admission, no synchronous fallback for reactor-only routes. Candidate is not proven safe or faster until dynamic tests and matched benchmark pass.
- Update both static dispatch contracts; extend 32-reactor-thread real TCP test to assert exact strand affinity before and after suspension; existing suspended-handler shutdown test and ASan must pass.
- PR #159, commit 1fb7077, run 46180908524: 54/54 local static contracts and all six hosted CI jobs passed. Raw artifact 15280500384 downloaded and independently recomputed: 49,152/49,152 normalized responses validated. CPU -3.64/-0.91/-1.75/-1.74%; throughput +0.12/-0.28/-0.09/-0.59%; p99 +4.68/+1.94/-0.03/+0.68% across C1/8/32/128. Worst C1 p99 +14.91%. Closed without merge.
- Matched native-native benchmark: 65918aa control, identical limited-inlining flags and minimal executor profile, four pairs at each C1/8/32/128. Artifact name openproof-native-worker-initiation-matrix.
- Next: inspect CI jobs and logs, resolve compile/runtime issues without relaxing safety, download raw artifact and recompute all pairs. Reject if no material gain or any unresolved regression. If viable, rerun strict historical gate. Keep this state updated as evidence arrives.

## Parallel diagnostic: PostgreSQL service CPU accounting

Branch `perf/postgres-cpu-accounting-20261128`, based directly on 65918aa, with no runtime source changes. Compare the same historical Blocking runtime with the verified planner candidate at C1/C32, four alternating pairs each (24,576 validated responses total). The hosted runner verifies the PostgreSQL 16 postmaster PID, service cgroup v2 and actual data directory on port 5432. Capture aggregate CPU usage, user and system microseconds around measured requests, and verify process start and cgroup inode identity across snapshots. Combine separately with OPP process CPU converted using the runner clock tick rate. No SQL query, profiler or subprocess is added to the measured window. Cgroup totals include background PostgreSQL maintenance, not just client work; OPP tick accounting has coarser resolution. The combined total is not total host CPU. Use as diagnostic only; do not weaken acceptance or claim a runtime speedup. Reject missing, decreasing, or inconsistent measurements. Local parser, scope/identity checks, process-usage regression, paired report regressions and static migration gate pass. Dynamic hosted evidence pending. Artifact `openproof-postgres-cpu-accounting-matrix`. Source: Linux kernel cgroup v2 CPU accounting documentation (https://docs.kernel.org/admin-guide/cgroup-v2.html).

## Qualification update — 2026-11-28

- #160 run 46181212615, artifact 15279640544: all six jobs passed. All 16 raw trials independently recomputed, 24,576/24,576 responses validated. C1/C32 median paired throughput -0.29/-2.41%; OPP CPU +4.92/+5.95%; PostgreSQL CPU -6.73/+3.12%; combined CPU -1.91/+4.30%. C32 every pair regressed in throughput and combined CPU. PostgreSQL user CPU +10.06/+19.82%; system CPU -53.63/-51.17%. Diagnostic only, not acceptance.
- Downloaded #156 artifact as well. Its historical baseline and candidate executable SHA256 hashes match #160 exactly: 68e0a5d23bd4fcd790175fff12a90760d0f01b3f1f962f9f07619a163a8ea699 and 403eee82fd73d23f29d234af460a5b6033c3351b8623634c77d365b2d0603eaf. The divergent paired outcomes therefore cannot be attributed to different executable contents. Runner/workload/accounting effects remain to be investigated; do not conclude that the previous historical median CPU improvement is reproducible. No acceptance.
- #159 closed; #160 remains a diagnostic PR. State-only branch perf/openproof-execution-state-20261128 preserves completed CI evidence without restarting qualification.
- Next: post-planner route CPU attribution and CPU profiles, repeat uninstrumented historical gate on independent runners; identify source of increased user-space work in OPP and PostgreSQL before more runtime changes. Keep strict acceptance criteria unchanged.

## Active post-planner route CPU attribution

Branch perf/post-planner-route-attribution-20261128 based directly on 65918aa. Combine the validated #147 single-route workload and #160 cgroup CPU accounting, without changing product sources or replacing the historical acceptance matrix. Two alternating matched pairs per route at C1, 3,072 checked responses per trial, 73,728 total. Six routes: readiness, discovery, JWKS, UserInfo, protected proxy, introspection. Report OPP process user/system ticks, PostgreSQL service user/system/total microseconds, combined CPU and throughput/p99. Refuse missing/inconsistent counters, incorrect route ordinal or wrong database/runner; permit zero PG CPU only for discovery/JWKS, with zero component deltas. Actual PostgreSQL service PID/data directory verified. No profiler inside this measurement. Four local tests passed, mixed-read report regression and JS syntax checks passed. Dynamic evidence pending. Artifact post-planner-route-cpu-matrix. Isolated route results at C1 are diagnostic, not additive to mixed-read performance or proof of acceptance.

## Parallel post-planner CPU sampling

PR #161 (0de6f31) submitted route-level CPU attribution. This independent branch perf/post-planner-cpu-profile-20261128 reuses the verified #150 worker CPU preflight and signal-scoped ITIMER_PROF profiler, but targets current planner runtime 65918aa; no runtime source changes. Four isolated fixtures, matched mixed workload at C1 and C32, 6,144 validated responses each (24,576 total). Only symbol reports are exported; raw profile files remain temporary. New summary validates each workload, provenance, total samples and flat/cumulative bounds, compares absolute flat samples per 1,000 validated responses, never treats a missing symbol as zero, and separates cumulative counts. Profiler preflight, summary regression (3/3), JS syntax and diff checks passed locally; actual hosted profiles pending. This is diagnostic and not an acceptance benchmark. The earlier #150 signal-scoped sampling began after warmup; it did not intentionally sample full startup/teardown, though switching boundaries and background work contribute. Do not compare instrumented timing directly with the uninstrumented gate.
