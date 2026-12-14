# OpenProof mainline state

Updated 14 December 2026. The latest published version is
[1.2.0](https://github.com/genyleap/openproof/releases/tag/v1.2.0), released on
3 December from `e98a98af`. The repository's VERSION still reads 1.2.0.
The release contains the native coroutine runtime introduced with 1.1.0 and
the opt-in post-quantum signing support described in [PQC](docs/PQC.md).

## Changes since the release

[Mainline through 039f665](https://github.com/genyleap/openproof/compare/v1.2.0...039f665)
includes immediate console log flushing, C++ layout changes, stricter
Prometheus series accounting, deferred removal of upstream endpoints on
retry and constant-time removal of queued PostgreSQL waiters. Rebuild
C++ module consumers together when updating to this revision.

Operators using custom histograms should check the configured
[series budget](docs/CONFIGURATION.md). Each distinct label set with B finite
boundaries uses B + 3 exported series. Registration can now fail at a limit
that admitted the same logical histogram on the published release.

## Verification scope

CI, native PostgreSQL integration and Doxygen generation are manually
triggered. The following records pertain to the specified revision only.

- [CI for 039f665](https://github.com/genyleap/openproof/actions/runs/49242709860)
- [Native PostgreSQL and coroutine integration](https://github.com/genyleap/openproof/actions/runs/49242714842)
- [Source reference generation](https://github.com/genyleap/openproof/actions/runs/49242719028)

The [RC7 rehearsal and cutover record](docs/RC7_COROUTINE_QUALIFICATION.md)
describes the December 1 operation. Its historical efficiency requirement
remains a separate qualification. A delayed-upstream gateway benchmark
measures a different workload. Check the [benchmark methodology](docs/BENCHMARKS.md)
before comparing results across revisions or environments.

See [Architecture](docs/ARCHITECTURE.md), [Source documentation](docs/SOURCE_DOCUMENTATION.md)
and the [Changelog](CHANGELOG.md).
