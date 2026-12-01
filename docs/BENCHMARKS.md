# Performance: blocking vs coroutine

**Overall: better throughput and substantially lower CPU. Higher memory use.
One tail-latency regression. The strict performance gate was not met.**

[Open the interactive dashboard](https://docs.genyleap.com/openproof/benchmarks.html) ·
[فارسی](https://docs.genyleap.com/openproof/benchmarks.html?lang=fa) ·
[Data](benchmark-data.json)

![Mixed-read comparison at concurrency 32 and delayed gateway throughput](benchmark-overview.svg)

## Mixed reads

| Concurrent requests | Throughput ↑ | Combined CPU ↓ | P99 latency ↓ | Memory ↓ | Strict gate |
| ---: | --- | --- | --- | --- | --- |
| 1 | 16.51% more | 47.96% less | 8.53% less | 12.48% more | Pass |
| 8 | 5.78% more | 53.71% less | 6.69% more | 12.96% more | Not met |
| 32 | 5.38% more | 52.48% less | 14.40% less | 12.56% more | Not met |
| 128 | 5.62% more | 53.03% less | 6.42% less | 12.79% more | Not met |

The arrows indicate the desired direction. Throughput improved at every load.
CPU cost fell by 48–54% per request. P99 worsened at concurrency 8, and RSS
increased at every load. The gate requires every paired trial to meet +10%
throughput, at least 10% lower OpenProof CPU and no more than 5% P99 regression.
Only concurrency 1 passed all three.

## Other workloads

- **Delayed gateway:** 76.84 → 404.61 requests/s (5.27×); P99 79.19% lower.
- **Mixed reads and writes:** against an earlier native runtime, throughput
  143.37% higher at C1 and 1.19% higher at C32; mutation gate passed.

<details>
<summary>Technical details and reproducibility</summary>

Hosted CI run [46460612714](https://github.com/genyleap/openproof/actions/runs/46460612714).
The historical blocking baseline is not the official RC7 binary. There are
four paired runs per mixed-read concurrency (6,144 responses per run;
196,608 responses across 32 runs). Gateway: five paired runs, 6,000 requests,
C24 and a 50 ms upstream delay. All gateway requests completed without errors.
Percent changes are paired medians, not ratios of independent medians.
Combined CPU means OpenProof + PostgreSQL, not total host CPU.
The measured profile used one reactor and one handler with bounded admission.

- [Historical data artifact](https://github.com/genyleap/openproof/actions/runs/46460612714/artifacts/15405148526)
- [Gateway artifact](https://github.com/genyleap/openproof/actions/runs/46460612714/artifacts/15402270739)
- [Mutation artifact](https://github.com/genyleap/openproof/actions/runs/46460612714/artifacts/15406307780)
- [Full original technical report](https://github.com/genyleap/openproof/blob/546b41667d5ddb0e9862e83c4a20795da184c0af/docs/BENCHMARKS.md)
- [Migration qualification and operational limitations](RC7_COROUTINE_QUALIFICATION.md)

These are benchmark results, not live-server performance or general-release
approval. The official published package remains RC7.

</details>
