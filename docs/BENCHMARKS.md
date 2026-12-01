# Performance — Before vs. After

**Blocking → Coroutine:** more requests, substantially less CPU, and lower latency in the representative workloads, with a small increase in memory.

![OpenProof benchmark — Blocking vs Coroutine](benchmark-overview.svg)

| Benchmark | Before · Blocking | After · Coroutine | Change |
| --- | ---: | ---: | --- |
| Gateway throughput | 76.8 req/s | 404.6 req/s | 🟢 **426.46% more** |
| Gateway P99 latency | 317.1 ms | 66.0 ms | 🟢 **79.19% less** |
| Mixed-read throughput | 434.6 req/s | 459.0 req/s | 🟢 **5.38% more** |
| OpenProof CPU / request | 430.5 µs | 330.4 µs | 🟢 **22.56% less** |
| PostgreSQL CPU / request | 630.0 µs | 174.7 µs | 🟢 **72.33% less** |
| Combined CPU / request | 1059.9 µs | 501.0 µs | 🟢 **52.48% less** |
| Mixed-read P99 latency | 110.9 ms | 94.9 ms | 🟢 **14.40% less** |
| Memory (RSS) | 23.5 MiB | 26.5 MiB | 🔴 **12.56% more** |

Gateway: 24 concurrent requests, 50 ms upstream delay. Mixed-read: 32 concurrent requests. These are separate workloads.

Across all tested mixed-read loads, throughput improved 5–17% and combined CPU cost fell 48–54%. Memory increased 12–13%; P99 latency increased 6.69% at concurrency 8. The strict historical performance gate was not met.

<sub>Source: [CI benchmark run 46460612714](https://github.com/genyleap/openproof/actions/runs/46460612714) · [Full measurements](benchmark-data.json) · [Methodology and qualification](RC7_COROUTINE_QUALIFICATION.md). Changes are paired medians. The historical Blocking baseline is not the official RC7 binary. Results are measured in CI, not on the production server; the measured executable predates 1.1.0 release packaging.</sub>
