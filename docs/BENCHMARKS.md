# Native coroutine benchmark results

Measured on the hosted CI runner, not the production server. Results compare
the tested development bundle with the pinned historical blocking runtime;
the historical reference is **not** the official RC7 release.

## Mixed-read historical comparison

[CI run 46460612714](https://github.com/genyleap/openproof/actions/runs/46460612714)
· [artifact 15405148526](https://github.com/genyleap/openproof/actions/runs/46460612714/artifacts/15405148526)

Candidate merge: 8cb95301cddf64bffc224cce6409f69fd5cb42ed.
Source head: d02373e32292543b12b6bb374ed5ab0c949ada86.
Candidate ELF SHA-256: 953acf47fdbb0937fce948a1518c97c91bd1991a9f055bf3f1fe4a88339a1c8f.
Historical reference: ccb396182936d717960fdca319999baf2f580ff9.
Historical ELF SHA-256: 68e0a5d23bd4fcd790175fff12a90760d0f01b3f1f962f9f07619a163a8ea699.

Four alternating matched pairs at each of C1, C8, C32 and C128;
6,144 normalized response checks per trial, 196,608 across 32 trials.
The benchmark uses its explicit single-reactor, single-handler
configuration with bounded admission; not every deployment profile.

| Concurrency | Historical req/s | Coroutine req/s | Throughput delta | p99 delta | OpenProof CPU/request | PostgreSQL CPU/request | Combined CPU/request | RSS delta |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 350.124 | 407.578 | +16.51% | -8.53% | -19.73% | -69.80% | -47.96% | +12.48% |
| 8 | 441.257 | 465.602 | +5.78% | +6.69% | -24.33% | -73.13% | -53.71% | +12.96% |
| 32 | 434.593 | 459.014 | +5.38% | -14.40% | -22.56% | -72.33% | -52.48% | +12.56% |
| 128 | 434.403 | 458.718 | +5.62% | -6.42% | -24.72% | -72.54% | -53.03% | +12.79% |

Reported medians; paired percentage medians need not equal the ratio of
separately aggregated medians. CPU reductions are normalized per request;
combined CPU includes the OpenProof process and PostgreSQL service, not
total host CPU. RSS increased.

**Historical efficiency gate: FAIL.** Each matched pair must improve
throughput by at least 10%, reduce OpenProof CPU/request by at least 10%
and limit p99 regression to 5%. The C8/C32/C128 throughput results and C8
p99 do not meet the stated targets. The operator deployment does not turn
these measurements into a passing general release gate.

## Delayed gateway workload

Five matched trials, 600 requests per runtime per trial, concurrency 24,
50 ms delayed upstream, 6,000 requests total, zero errors. Historical
76.84 req/s vs candidate 404.61 req/s (+426.46%); p99 -79.19%.
[Gateway artifact 15402270739](https://github.com/genyleap/openproof/actions/runs/46460612714/artifacts/15402270739).
This is a gateway-specific I/O workload, not a protocol-wide speedup.

## Authenticated mixed mutations

The separate matched native control (ad6a8f0 prefix) was used for mixed
reads and profile writes. C1 throughput +143.37%, p99 -69.19%, combined
CPU/request -86.72%; C32 throughput +1.19%, p99 -0.79%, combined CPU/request
-2.31%. Mutation gate passed.
[Artifact 15406307780](https://github.com/genyleap/openproof/actions/runs/46460612714/artifacts/15406307780).

## Reproduction and limits

Use the pinned runner/build profile and baseline from
the corresponding CI scripts. Historical matrix command:
    bash scripts/ci/run-integrated-native-matrix.sh postgres-cpu

Preserve raw workload and paired samples; do not compare directly
with live server timing or instrumented diagnostics. Hosted artifacts
are subject to retention limits. Production continuity evidence is in
[RC7 qualification](RC7_COROUTINE_QUALIFICATION.md).
