# OpenProof — mainline state (2026-12-01)

The consolidated native coroutine source is the intended mainline. The exact
development artifact from CI run 46460612714 was deployed by the operator on
2026-12-01 after successful isolated RC7 rehearsals. The published release tag
remains v1.1.0-rc7. Version 1.1.0 is prepared for tagged release packaging. Publication depends on the release workflow building and verifying both native architectures. The historical efficiency gate remains unmet; release packaging is not full performance qualification.

- [Architecture](docs/ARCHITECTURE.md)
- [Configuration](docs/CONFIGURATION.md)
- [Benchmark results and failed historical efficiency gate](docs/BENCHMARKS.md)
- [Operator qualification, cutover evidence and outstanding checks](docs/RC7_COROUTINE_QUALIFICATION.md)
- [Changelog](CHANGELOG.md)

The prior experiment journal remains available in git history at 00f45fd.
Do not treat the operator deployment as blanket release approval. Keep
correctness, security, schema integrity and performance checks intact.
No C++ runtime source or migration change is made by release preparation.
