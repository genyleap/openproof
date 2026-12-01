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

## Completed diagnostics — #161 and #162

All 12 CI jobs passed, 98,304 normalized responses independently validated. Artifacts 15281808515 and 15282453088. Both executable hashes match #156/#160. Isolated C1 combined CPU overhead: readiness +77.51% (+158.21 us/request), proxy +44.79% (+576.77 us), UserInfo +33.38% (+282.45 us), introspection +18.06% (+187.80 us). Discovery/JWKS combined -26.49/-21.63%. Sample counts epoll_ctl per 1,000 responses C1 4.72->22.14, C32 5.37->24.90; epoll_wait 10.74->25.55 and 10.58->25.72; timerfd_settime C32 candidate-only reported 6.18. Samples are not syscall counts or causal proof. Prioritize high absolute cost and preserve fail-closed storage semantics.

## Active query-owned deadline experiment

Branch perf/query-owned-deadline-20261129 based on qualified planner control 65918aa. Existing query readiness owns one duplicate descriptor but arms a cancel_after operation for each wait. Replace repeated wait-specific timer setup with one lazily armed absolute query timer, on the current serialized executor. Its callback holds only a weak reference to that query's descriptor, never the PGconn or lease. Normal descriptor awaitable retains caller cancellation. Timer is destroyed before descriptor on query unwind; old timer cannot target the next query. Connect polling retains original transient descriptor/cancel_after because libpq can change socket. Keep deadline checks, poisoning, single-row protocol, reset and admission unchanged. New real DB regressions for cancellation and stale timer isolation; existing timeout, executor-handoff, streaming, ASan and complete E2E remain required. 54/54 static contracts passed; updated migration gate preserves descriptor construction-before-dup invariant and adds non-owning timer cancellation check; gate passes. This is an experimental optimization, not a proven gain: extra shared allocation may offset savings, especially one-wait queries. Matched native-native benchmark 49,152 checked responses across C1/8/32/128; no merge until full CI and material improvement verified. Artifact query-owned-deadline-matrix.

## Independent long-window scheduler CPU diagnostic

PR #163 / run 46215981454: static, schema, LDAPS, Debug and ASan jobs passed; final native-native matrix running at last inspection. This independent branch perf/post-planner-scheduler-precision-20261129 retains runtime 65918aa unchanged, to investigate historical variance across identical executable hashes. Four alternating pairs at C1 and C32, 6,144 validated requests per trial (98,304 total), same profile policy as historical baseline and current qualified planner. Preserve existing process ticks, PostgreSQL cgroup CPU and connection accounting; additionally sum Linux /proc/<pid>/task/<tid>/schedstat runtime deltas in nanoseconds only when both snapshots contain matching thread IDs and start times with valid nondecreasing counters. Reads are opt-in for the diagnostic and outside the timed request loop; no kernel setting changes. Short-lived threads between snapshots may be missed, so label the combined measure stable-thread CPU plus PostgreSQL CPU, not total host CPU. Reject missing or inconsistent diagnostic data; normal matrix counts and acceptance thresholds unchanged. Synthetic process-usage, paired report and PostgreSQL accounting tests all pass. This longer-window diagnostic is not historical acceptance evidence. Artifact post-planner-scheduler-precision-matrix. No production runtime changes or merge.

## Completed #163 and #164 qualification

Both runs passed all six CI jobs. Downloaded both raw matrices and independently verified 147,456 normalized responses (49,152 + 98,304). #163 run 46215981454 artifact 15294790473: median paired CPU +11.18/+5.95/+7.19/+7.11%, throughput -0.84/+0.96/-0.71/-0.29% at C1/8/32/128. All 16 CPU pairs regressed; closed unmerged. #164 run 46220384329 artifact 15294743047: C1/C32 scheduler CPU +26.33/+18.13%, PostgreSQL CPU +32.35/+14.22%, combined +29.88/+16.00%, throughput -7.30/+0.60%, p99 +11.53/-10.05%. Executable hashes equal #156/#160/#161/#162; accounting resolution does not explain the regression. Reject broad performance claims and preserve strict historical acceptance gate. #164 diagnostic remains unmerged.

## Active identity planning boundary experiment

Branch perf/access-identity-planning-boundary-20261129 from verified planner 65918aa, not rejected #163. Preserve existing eligible_token MATERIALIZED CTE, add eligible_identity MATERIALIZED CTE for the unique identity and organization keys and live lifecycle/tenant predicates before lateral grant/profile expansion. This is one SQL statement and one MVCC snapshot; unchanged grant bounds, projection fields, sender constraints, client/application/token filters, session reset and cancellation. No cache or schema change. The hypothesis is that eliminating identity/organization joins from grant/profile planner enumeration reduces remaining planning CPU; extra materialization can instead cost more, so reject unless measured. Existing domain tests cover revocation, tenant boundaries, scoped profile, sender proof and grant bounds; add live identity/organization disable and restore regressions for delegated context and UserInfo. 54/54 relevant static tests and static migration gate passed. Full native integration, sanitizers and 49,152 matched requests across C1/8/32/128 required. Artifact access-identity-planning-matrix. No final acceptance yet.

## Active protected membership planning experiment

#165 (0551a17), run 46235548835: static checks, schema and LDAPS passed; Debug/ASan building and native Gateway regression running at initial inspection. Independent branch perf/protected-membership-planning-20261129 starts from 65918aa, not #165. Protected delegated proxy currently verifies first-party session first, then reads live delegated access, verifies sender proof when applicable, checks route grants and rate limit, then reads live membership for policy evaluation. Do not skip the first-party check based on scope or change error precedence; a storage outage is not evidence of delegated token type. Optimize the separate membership SQL: materialize at-most-one eligible membership (unique organization_id,identity_id key plus identity and organization primary keys), then lateral role lookup bounded at 257. Preserve one statement snapshot, exact tenant/lifecycle predicates, zero-role row, C collation order, all role validation and 256-role maximum. Test exact 256 success and 257 fail-closed, existing live revocation/tenant checks retained. 55/55 static contracts and migration static gate passed. The extra materialization and sort may outweigh planning savings; require all dynamic tests and matched 49,152 validated responses before accepting. Artifact protected-membership-planning-matrix. Do not infer gain from source structure. No merge or acceptance yet.

## Completed #165 and #166 qualification

Both all-six-job CI runs passed. #165 run 46235548835 artifact 15302220951: median paired throughput +0.51/-0.06/+1.46/+0.79%, CPU -1.82/+1.80/-1.75/0%, p99 +2.39/-4.94/-1.21/-1.07% C1/8/32/128. #166 run 46236238782 artifact 15302346680: throughput -0.64/+0.27/-0.27/+0.28%, CPU +1.89/0/-0.88/+0.89%, p99 +4.37/+0.46/+0.80/+0.74%. Both closed unmerged; no material improvement. Results recorded in PR comments 7253070230 and 7253070907.

## Active shared protected authentication lease experiment

Independent branch perf/protected-shared-auth-lease-20261129 from qualified planner 65918aa. For OIDC-enabled protected gateway, use one exclusive canonical lease for authoritative first-party useToken and OAuth fallback only on AuthenticationFailed. Existing first-party session SQL UPDATE, monotonic activity, domain restoration and verified-session acceptance retained; other errors stop, successful first-party verification wins even when both independently keyed credentials exist. No token format changes, no authorization cache, no sender-proof bypass. Both HMACs computed synchronously before the combined coroutine; no raw bearer added to its suspended frame. Delegated error observed only after first-party miss. Preserve current-time sampling for delegated lookup, common sender proof, scope/audience, rate limit, live membership policy and audit sequence. Session and canonical repositories in this application use the same configured PostgreSQL DSN and native capacity; this path consolidates authentication onto canonical pool, which may increase contention. One shared absolute query budget is stricter than the former sequential budgets. Expected reduction: one recycled lease acquisition and DISCARD ALL for successful delegated fallback (three acquisitions to two including live membership); SQL authorization checks themselves unchanged. Real disposable DB regression includes namespace collision, first-party precedence, revocation fallback, foreign and unknown denial. 68/68 static contracts and static migration gate passed. Require full C++26 compilation, ASan, integration, E2E and 49,152-response native-native matrix; no proven runtime gain yet. Artifact protected-shared-auth-lease-matrix. No production merge.

### #167 first CI attempt repairs

Run 46243024658 failed LDAPS dependency download (Ubuntu mirror connection failure, apt exit 100), so release benchmark skipped. GCC Debug independently failed: test-local Result shadows global alias under -Werror=shadow; openproof_tests static link fails undefined CoroutineSessionAuthenticator::verifyOnLease/fingerprintForGateway because canonical target did not declare the repository dependency. opp executable linked, but complete build did not pass. Rename local alias ProtectedResult and declare openproof_postgres_async_repository in canonical CMake target link interface; add regression asserting dependency. Add bounded APT retry and connection timeouts to LDAPS package acquisition; no fixture, security, build-warning or acceptance checks relaxed. No runtime behavior changed in repair. ASan was still building on first attempt at inspection. New commit must run full CI and matrix. No performance claim.

## #167 qualification complete and historical precision gate

Run 46244551805 completed all six jobs successfully after dependency mirror retry; artifact 15309967071, 32 raw trial JSONs independently checked 49,152 normalized responses. C1/8/32/128 paired median throughput +0.958/-0.575/+0.703/+0.147%, OPP process CPU ticks -3.727/-5.294/-4.706/-4.174%, p99 -6.016/-0.539/-1.454/+0.456%. CPU improved 15/16 pairs, one equal; C8 throughput fell in every pair. Retain #167 as qualified CPU candidate, not merged. PR comment 7257228282. Head 8ac1e9f10d79de80a62a7c7c0a3bb9cd764a6026.

New independent instrumentation-only qualification branch perf/shared-auth-historical-efficiency-20261129 from #167. Exact historic baseline ccb396182936d717960fdca319999baf2f580ff9, identical runtime source to #167 with both experimental limited-inlining flags enabled. Reuse validated #164 stable-thread scheduler and isolated PostgreSQL service cgroup accounting; extend hosted-only database-name guard and precision matrix to all four loads C1/8/32/128. Four alternating pairs of 6144 checked responses at each load, total 196,608. Require complete process tick, scheduler and PG measurements; do not treat missing as zero. Original strict gate unchanged in objectives: every pair at each load throughput >=+10%, OPP process CPU/request <=-10%, p99 <=+5%. Combined CPU reported separately, not a new pass criterion; no total-host CPU claim. Precision mode requires complete diagnostic metrics; original 1536-response evaluator remains supported. Publish raw evidence even on gate failure, retain both GCC hardening jobs and full integration. Local process accounting, PG accounting (3 tests), mixed-read summary and historical/precision gate regression passed; runtime source unchanged. Need new CI and independent raw verification before historical performance claim.

## #168 historical gate complete; compact grant projection candidate

Historical precision run 46272614893, artifact 15316708505: all six jobs executed; 5 passed, Build and test failed only strict historical performance gate. 196,608/196,608 normalized response checks independently verified. C1/8/32/128 paired median throughput -6.671/-3.180/-3.334/-3.078%, process CPU +20.876/+18.820/+18.258/+16.713%, PostgreSQL CPU +30.818/+43.838/+43.916/+45.134%, combined CPU +26.734/+32.736/+32.337/+32.115%, scheduler CPU +20.488/+18.717/+18.147/+17.008%, p99 +7.605/+24.040/-22.432/-0.258%. All 16 pairs lower throughput and higher process and PG CPU. Comment 7258023669. Candidate merge SHA 85cb50dd7ac4e9f3eabd3862404f20a06ddf0738, executable SHA256 87ec1ccfa6d31637b36235559770aa4782b36b0076b968c30a3373872897fab6. No release acceptance. Combined CPU is not whole-host CPU; cgroup includes background work.

Active branch perf/compact-access-grants-20261129 from #167 8ac1e9f, independent runtime experiment. Replace repeated grant rows and correlated lateral UNION/sorts in readDelegatedAccessOnLease with at-most-one-row projection and two bounded scalar aggregates (257 inputs each, shared 256 total decoded-grant cap). SQL replaces embedded ASCII US (31) with RS (30), both prohibited by existing scope/audience validators, so corrupted input cannot mint separate valid grants; NULL means no grants. Decoder rejects malformed/empty/oversized fields and overflow before accepting context. Same token/family/client/app/identity/org predicates, same snapshot, same sender and issued-at checks. UserInfo profile requires live openid and profile/email EXISTS, both sender fields NULL, then independent decoded grant authorization. Domain constructor retains sorting/dedup. Added real DB regression for embedded delimiters in both grant types and exact combined 256/257 sentinel. No migrations, cache, new auth bypass, or changed pool isolation. Static 79/79 + migration gate passed. Risk: two aggregate subplans and extra profile eligibility check may increase planning or execution cost; no improvement proven. Full CI and 49,152-response matched matrix against #167 required. Artifact openproof-compact-access-grants-matrix.

## Restricted prepared operation engine — first architectural candidate

#171 historical comparison completed, strict performance gate failed only. Run 46286359384 artifact 15321919923. C1/8/32/128 paired medians throughput -6.95/+0.50/+1.34/+0.28%, OPP CPU +19.91/+9.22/+9.96/+10.43%, PG CPU +32.16/+14.61/+14.66/+15.35%, combined +26.77/+12.48/+12.79/+13.71%, p99 +5.09/+6.40/-11.42/-1.85%. Raw download timed out twice; published CI results only. #170 all six CI jobs passed, connection compatibility guard retained in new branch.

Branch perf/restricted-prepared-operations-20261129 from #169 9b5045e. Closed enum catalog for access, UserInfo, confidential client, membership, atomic session-use UPDATE and readiness. Exact existing SQL predicates/projections, single-row streaming and result limits preserved; no authorization caching. Per-physical-connection lazy PQsendPrepare then PQsendQueryPrepared; default PostgreSQL custom/generic plan choice, no forced generic mode. Same serialized busy guard, absolute deadline, descriptor lifetime, result drainage and poison-on-error across both prepare and execute. Only fresh connections can enter fixed mode; arbitrary query/migration rejected before submission. Same pool capacity; general SQL lease always reset with DISCARD ALL on reuse; mode transition discards physical connection. Readiness migrated to fixed catalog to avoid churn on mixed-read. Shared credential lease now includes #170 DSN/timeout compatibility guard and regression. Disposable fixture tests fixed-mode reuse/count, raw SQL rejection, migration rejection, bad bigint poison, fresh permit and generic isolation; existing live revocation/tenant/role/sender tests remain. Static and instrumentation 88/88 passed, new closed-capability static guard also passed (20/20 focused rerun), migration gate and git diff checks passed. Full C++ compilation and dynamic tests pending CI. Fixed-mode trust boundary assumes trusted database schema, startup settings and no session-changing server-side triggers/functions; no new DB role or schema migration. Read/write mode transitions may increase connection churn; mixed mutation qualification required. No claim of speedup until measured. Benchmark native-precision vs #169: both minimal profiles, both inlining flags ON, 4 alternating pairs per C1/8/32/128, 6144 requests/trial (196608), PG cgroup + stable-thread CPU accounting, artifact restricted-prepared-operations-matrix. Includes #170 security guard, so effect not purely prepared-only. Next: examine CI, independently recompute raw results, quantify planning/calls with pg_stat_statements, test mixed mutation workload and affinity/binary binding separately; historical gate after qualification. No release acceptance.

## Prepared engine historical qualification

#172 run 46295616467 passed five hardening/static/schema/LDAPS jobs; final release benchmark not yet published at branch creation. #173/#174/#175 siblings still under evaluation; #176 diagnostic run 46298410052 in progress. Branch perf/prepared-historical-efficiency-20261129 compares exact #172 runtime against historical Blocking ccb396182936d717960fdca319999baf2f580ff9. No runtime changes or speculative stacking of siblings. Restore strict historical gate from #171: 4 alternating pairs per C1/8/32/128, 6144 requests each, 196608 normalized responses; same historical auto vs candidate minimal profile, both candidate inlining flags ON, PG cgroup and stable-thread CPU diagnostics. Every pair requires throughput >=+10%, process CPU <=-10%, p99 <=+5%; combined CPU recorded separately. All six CI jobs enabled; artifact preserved on gate failure. Local 6/6 measurement tests passed and staged/unstaged diff checks passed. No claim of gain until published results and raw evidence. Next: check all active runs, retain only qualified runtime experiments, and resolve measured remaining bottlenecks. C1 fast path remains pending evidence.

## Single-handler historical candidate

#180 run 46305181840 artifact 15329778381 independently checked all 196608 responses, same binary and exact profiles. C1/8/32/128 throughput +2.748/+1.130/+1.289/+0.933%, OPP CPU -16.997/-20.494/-16.761/-14.651%, combined -13.161/-15.120/-13.104/-11.012%, p99 -1.519/-3.647/-0.426/+2.408%; voluntary switches down ~40%. Every pair reduced OPP CPU at least 13%; one C128 pair lost 0.491% throughput. Candidate only: compare one reactor/one handler against pinned blocking ccb3961 with four alternating 6144-response pairs at each load, same historical thresholds, exact override provenance, full Debug/ASan and E2E. Include profile lock-clock fix b75810e; no production default change. Do not add independent improvement percentages together.

Single-handler delayed qualification: separate #185 child, preserve ongoing historical run. Fix dev probe coverage for expanded profile catalog; validate identical real TCP binary, exact 1R/2H vs 1R/1H, 50ms loopback upstream, C24/C48, five alternating pairs, 12000 checked responses, metrics authorization unchanged. Each pair must retain >=95% throughput and <=105% p99; report CPU but no release inference. No runtime or default change.

Release consolidation: merge main 656ed02 with native candidate 0e9a8b1, containing dev 08f2fc1. Four conflicts resolved retaining native architecture and fail-closed admin adapter; port seven main admin GET security cases to async Fixture::run. Merge 29c75b0 changes only tests vs previous candidate. Static coverage and 16 source contracts passed. Both historical and delayed TCP qualification run on this draft branch with unchanged thresholds; native linked-only login documented as a legacy compatibility distinction. No production default or release tag change; unresolved mixed mutation and final dynamic gates remain mandatory.

Consolidated candidate ad6a8f0: historical artifact 15333017128 verified 196608 responses; throughput +16.56/+5.68/+7.18/+6.56%, OPP CPU -17.44/-22.22/-21.47/-23.63%, PG -68.64/-75.78/-78.45/-76.67%; C8 worst p99 +7.49%; strict gate fails. Other five jobs pass. Independent delayed TCP artifact 15332200719 passed on same binary hash. Mode-aware pool #178 artifact 15332841378 verified 98304 responses; C1 throughput +134.42%, C32 +2.59% with one -0.13% pair. Session-use #179 rejected and closed. Integrate only mode-aware pool and tested mutation fixture, retain exact historical gate, qualify both profiles against pinned ad6a8f0 single-handler control under C1/C32 native mixed mutations (98304 checks) and historical Blocking C1/8/32/128 (196608 checks); delayed TCP 12000 checks on same candidate. Move historical decision after artifact collection to avoid skipping delayed/mutation experiments. No default change or release approval.

Release qualification independence: #187 run 46319665050 historical failure and delayed guard failure suppressed mixed mutation. Tie independent experiments to verified development bundle, not preceding benchmark success. Evaluate each completed experiment independently; retain hard failure and artifact evidence. No runtime, workload, or threshold change. Current #191 high-rate diagnosis remains pending; gateway admission cap is a hypothesis, not a confirmed root cause.

## Release-candidate freeze (2026-11-30)

The single integration target remains PR #187 against main. Freeze speculative
runtime changes. Integrate only the bounded admission implementation and its
real TCP regression from #192, with exact profile accounting and explicit
environment cleanup for original qualification runs. No default changes;
experimental pending handler budget remains startup-only, 1..256, bounded by
maximumConnections. Do not fold in the diagnostic branch chain or its older
workflow, which would regress independent qualification.

Evidence (raw artifacts independently checked):
- #187 run 46388610061: Debug, ASan, static, LDAPS and schema passed; 98,304
  normalized mixed mutation responses passed; delayed public TCP 12,000 passed.
  Historical 196,608 checks complete, but strict throughput and C8 p99 fail.
- #192 run 46400807738 artifact 15373588952: all 147,456 normalized responses
  complete, no 503 observed; at 900 offered req/s combined CPU -55.54%, actual
  throughput -0.66%, scheduled p99 +11.30%. No universal latency claim.
- #193 run 46405279896 artifact 15374838634: 147,456 direct loopback normalized
  responses; at 900 offered, combined CPU -59.37%, scheduled p99 -25.52%;
  both sides satisfy delivery criterion in every pair.
- #194 run 46418655467 artifact 15384895178: 147,456 direct loopback normalized
  responses; at 2400 offered, throughput 1179.66 vs 2398.35 req/s (+103.32%
  paired), scheduled p99 2621.84 vs 43.08 ms (-98.35% paired), combined CPU
  -62.14%. Candidate meets all-pair delivery criterion at 1200, but not
  1800/2400 due to dispatch lag. All three #192/#193/#194 candidate executable
  hashes match 953acf47fdbb0937fce948a1518c97c91bd1991a9f055bf3f1fe4a88339a1c8f.
  This is finite isolated workload evidence, not a sustainable production SLO.
- #195 persistent TLS diagnostic is separate and still awaiting final CI.

NOT_APPROVED: new integrated commit requires full CI, unchanged historical
gate, delayed and mutation gates. Do not substitute direct evidence for the
original TLS gate. Native linked-only federated login compatibility distinction,
release build/profile parity and stable schema artifact/upgrade qualification
remain explicit release obligations. No main/dev merge, tag or deployment.

### Frozen candidate qualification run 46437637223

All five independent jobs (Debug, ASan, static, schema, LDAPS) passed, as did
delayed I/O (12,000 responses). Historical and mixed-mutation gates failed;
all 294,912 normalized responses verified. Historical C1/C8/C32/C128 paired
median throughput +22.95/+4.64/+3.38/+5.64%, combined CPU
-54.83/-58.41/-55.31/-56.62%, p99 -19.08/+4.94/-22.57/-9.67%.
C8 p99 increased in all four pairs (worst +12.58%).
Mixed mutation C1/C32 throughput +124.76/+7.20%, combined CPU -85.81/-2.22%,
p99 -17.32/+0.38%, worst p99 +175.95/+16.75%. C1 first pair's profile
mutation route p99 113.15 -> 281.60ms; cause not established. Keep all pairs.
Persistent TLS #195 succeeded on rerun, 147,456 responses, 899.51 -> 899.88
req/s at 900 offered, combined CPU -62.91%; C600 p99 +43.15%. Diagnostic only.

Resolve build-profile drift: put both already measured compiler overrides in
the checked-in gcc-release preset shared by ordinary CI and tagged release
packaging; remove branch-dependent CI switches. CMake module defaults and
Debug/ASan presets remain unchanged. No runtime defaults, gate thresholds,
or production services changed. Requires full requalification and architecture
package parity; do not treat this as a performance fix. NOT_APPROVED.


### RC7 isolated migration rehearsal (2026-12-01)

See [operator rehearsal evidence](docs/RC7_COROUTINE_QUALIFICATION.md) for the separately executed production-snapshot rehearsal and remaining release blockers.

Qualification-only branch based on d02373e. No runtime or production changes.
Check actual official RC7 deb/bundle digests and pinned SQL on AMD64/ARM64.
For the RC7 historical fixture, call supported backup and restore scripts on a
private Unix-socket cluster, compare complete logical schema/data and ledger,
upgrade only the restored copy with the existing compiled runtime migration
test, then verify that the original fixture is unchanged. Existing historical
schema, profile, owner membership, session and idempotence assertions remain.
This is synthetic fixture data, not a production snapshot or full live-provider
journey. Production backup, actual installed-binary/configuration parity,
restore on a separately controlled host, consumer service tests and rollback
rehearsal remain mandatory. The production identity service is read-only via
Remote Ops; never bypass that policy. No release approval or cutover.
