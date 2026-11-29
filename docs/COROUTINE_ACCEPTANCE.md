# OpenProof — end-to-end coroutine acceptance gate

**State: NOT APPROVED.** The protocol is implementation-independent; no feature may couple OpenProof to any business, application, vendor-specific tenant, GenyCaster or Genyleap deployment.

This document is a **hard release gate**, not a schedule or a claim of completed work. Do not merge or deploy the performance branch based on synthetic benchmark gains or the presence of `co_await` alone.

## Architectural contract

- **Incoming HTTP**: accept, read, dispatch and write must be coroutine-based, bounded, independently cancellable, deadline-aware and secure under adversarial slow clients. Preserve header/body limits, forwarded-IP validation, TLS boundaries and HTTP method/target validation.
- **Application handlers**: request processing must remain nonblocking along any ordinary request path. Keep the core/provider protocol-neutral. The current compatibility `asio::thread_pool` is TEMPORARY and must not be misreported as an end-to-end coroutine migration.
- **PostgreSQL**: asynchronously connect, acquire and release leases; use nonblocking libpq protocol (e.g., `PQsendQueryParams`, `PQconsumeInput`, `PQisBusy`, `PQgetResult`, `PQsocket` with reactor readiness). Protect atomic transactions, rollback, logical consistency, serialization retries, revocation/single-use semantics, cancellation and thread affinity of each `PGconn`. Never suspend while holding a blocking mutex, a `PGresult` borrowed buffer or a database operation whose lifetime may end at suspension.
- **External providers**: async DNS, TCP, TLS, HTTP, OAuth exchanges, Web3/Farcaster RPC, and any enterprise directory/service I/O. Keep certificate/hostname verification and SSRF boundaries. Establish total request deadlines and safely cancel network activity.
- **Proxy**: async DNS/connect/TLS/write/read/shutdown, bounded retries with idempotency rules, independent request cancellation, backpressure, and complete security-context propagation.
- **Crypto/CPU-heavy work**: coroutines do not make Argon2id/scrypt, JWT signing, or WebAuthn verification nonblocking; run bounded compute jobs on a separately sized CPU executor with memory/work limits and rate controls. Avoid starving the socket reactor.
- **Lifetime and concurrency**: completion handlers must hold owning state; no captures of ephemeral coroutine closure state; no unbounded queues, unsafe `this` after stop, missed cancellation, held locks across suspension, concurrent use of one libpq connection or double resumption.

## Automatic static pre-gate

```sh
node scripts/verify-coroutine-coverage.mjs
```

Fails nonzero until every critical boundary has a native coroutine site and the known direct synchronous I/O primitives are absent. `--json` outputs machine-readable evidence. This is deliberately conservative. A green scan is **not approval**; manual and dynamic verification remain mandatory.

## Dynamic release checklist

1. GCC16.2 C++26 clean release build, plus Debug and ASan/UBSan builds, pass on supported environments.
2. Entire test suite, independent OAuth/OIDC/PKCE/JAR/PAR/DPoP, passkey/Web3/evidence, token refresh replay, session revoke, SCIM, email/account lifecycle, tenant isolation and negative security tests pass.
3. End-to-end PostgreSQL disposable-database tests cover transaction atomicity, failed rollback, duplicate processing, overlapping requests, connection pool exhaustion, timeout/cancellation and cross-provider adversarial inputs.
4. Gateway request/response behavior (including Set-Cookie multiples, protected route context binding, hop-by-hop stripping and safe errors) stays byte-compatible where protocol contracts require it.
5. Under forced upstream/database delays and client disconnects, reactor latency stays bounded, no callback crashes, no memory leaks, no deadlock, no uncaught exception, no orphaned request execution.
6. Matched baseline versus optimized OpenProof **at identical revision except the intended optimization**, on isolated CPU and PostgreSQL. Capture warm-up, connection counts, mixed route workloads, 1/8/32/128 concurrency, p50/p95/p99, req/s, RSS, CPU, allocations, errors, timeouts and normalized response correctness in multiple runs.
7. Candidate must improve measured performance materially on the chosen I/O-heavy workloads, with no security regression, no unfair resource amplification, no unacceptable p99/error cost on CPU-limited workloads and no inter-tenant starvation.
8. Third-party neutral module graph and protocol-independence audit pass, including clean startup and absence of product-specific behavior.

## Verified partial checkpoint (2026-10-26)

The previous offloading-only patch built `openproof_gateway_http`, and six focused HTTP CTest integration tests passed. That is not end-to-end coroutine execution. Current work is replacing its callback-based socket accept/read/write with native Boost.Asio awaitables. The migration remains blocked by synchronous libpq, synchronous outbound provider HTTP and synchronous Gateway Proxy, plus transport-neutral application SPIs. The branch must remain unapproved until all gates pass.

## PostgreSQL adapter validation checkpoint — still NOT APPROVED

A separate internal `async_detail::AsyncConnection` adapter now uses
`PQconnectStart/PQconnectPoll` for socket connection state and
`PQsendQueryParams/PQflush/PQconsumeInput/PQisBusy/PQgetResult`
for parameterized SQL, suspending on PostgreSQL socket readiness with Asio.
Every wait shares the operation's absolute deadline. A timeout or I/O error
closes the PGconn rather than placing an indeterminate transaction state back
in a connection pool. Raw SQL, credentials and database error strings are not
included in thrown exception messages. Connection ownership is single-owner;
overlapping operations are forbidden.

**Limitations:** this internal adapter has NOT replaced existing synchronous
repository methods, transaction/retry APIs, connection pooling, credential
rotation, migrations or health checks. Native hostname resolution performed
by libpq may still be synchronous on some platforms. Cancellation behavior
and pool lease ownership need fault-injection validation; nonblocking cannot
be inferred merely from the presence of `co_await`.

The standalone C++26 target `openproof_postgres_async_tests` compiled and
linked on GCC 16.2, but its two tests were **skipped locally** because no
isolated test PostgreSQL URI was supplied. CI must run these tests with the
isolated `OPENPROOF_TEST_POSTGRES` database and fail if it is missing.

These are compatibility foundations only. The release gate remains red.

### Native libpq data-integrity checkpoint

The isolated adapter preserves PostgreSQL SQL NULL distinctly from an empty text
value using `std::optional<std::string>` for both bound SQL parameters and
returned cells. It copies cell values with `PQgetlength` instead of relying
on NUL-terminated strings. A dedicated disposable-DB integration test binds a
NULL parameter and an empty-string parameter into `SELECT $1::text, $2::text`,
preventing silent corruption of account/consent semantics during repository migration.
The test and adaptation are **not sufficient** to approve the repository migration.

### Build integration boundary

The native libpq adapter now has a standalone, ordinary-C++ CMake library
target `openproof_postgres_async_io`, and the PostgreSQL module links against
it without exporting Boost.Asio types in OpenProof domain module interfaces.
The focused `openproof_postgres_async_tests` executable links this same
library rather than recompiling a second copy of the transport. This is a
prerequisite for replacing the legacy synchronous repositories but **does not
yet make their runtime SQL calls nonblocking**. Local GCC16.2 library + test
link passed; the extra nullable-bound-parameter integration test still
requires execution against the disposable CI database.

### Transaction return-to-pool invariant

`AsyncConnection::healthy()` means the physical connection is available;
that does **not** prove it is safe for a different request or tenant.
The new `reusable()` check requires `PQTRANS_IDLE` and no in-flight query
before any future async pool is allowed to recycle a lease. The disposable
PostgreSQL integration suite tests `BEGIN`, rejection of reuse during an
open transaction, and `ROLLBACK` restoring the idle state.
This is an invariant check only; connection leasing and cleanup remain
unmigrated, and this branch is still NOT APPROVED.

### Enterprise LDAP static-gate correction

The coroutine release verifier explicitly flags OpenLDAP's synchronous
`ldap_sasl_bind_s`, `ldap_search_ext_s` and `ldap_unbind_ext_s` call sites
in the Enterprise provider. These were previously omitted from the static
pattern list even though the manual audit identified them. They remain
**blocking** and must be replaced by reactor-driven LDAP operations with
correct TLS validation, cancellation and connection lifetime tests before
release. The verifier continues to fail until the actual adapter and call
paths are converted; **adding a coroutine keyword without eliminating blocking
LDAP does not satisfy this gate**.

### Source coverage: no hidden blocking implementation files

The automated gate scans every `.cpp`, `.cppm`, `.cc` and `.cxx`
implementation under `src/` in addition to the explicitly named eleven
critical execution boundaries. Any unlisted file containing a known
synchronous PostgreSQL, HTTP, LDAP, cURL or OpenSSL transport call causes a
hard failure and appears under `uncoveredBlockingSources` in the JSON output.
This is a *source-level completeness check*, not a runtime proof: function
pointer dispatches, third-party internals, synchronous DNS inside libpq and
CPU-heavy password hashing must also be profiled and manually reviewed.

At this checkpoint the release gate reports **40 known outstanding static
findings across eleven named areas**, including the three explicit synchronous
Enterprise LDAP operations. This number is a count of source-level findings,
not a count of runtime paths, requests or performance regressions.

### Libpq parameter NUL-boundary regression

The native async libpq adapter now refuses embedded NUL bytes in text
parameters before invoking `PQsendQueryParams`, whose text inputs are
NUL-terminated by libpq. Without this validation an attacker-controlled
value could be truncated silently (a correctness and identity-isolation risk).
The isolated database test verifies the value is rejected while the clean
connection remains available for future safe queries. This does not replace
negative application-level authorization and tenant-isolation tests.

### Coroutine-aware inbound HTTP handler dispatch (experimental)

The Beast listener now recognizes `openproof::gateway::http::CoroutineHttpHandler`
at runtime,
launches `handleAsync(HttpRequest)` with `asio::co_spawn` on its bounded
handler executor, and marshals the completed HTTP response back to the
socket reactor. A native coroutine suspends without occupying a handler
thread; legacy `HttpHandler::handle` remains isolated on the executor until
all synchronous repository and provider implementations are removed.

The focused HTTP wire tests exercise **more than eight outstanding
asynchronous handler calls with only eight handler workers** (a genuine
`steady_timer` suspension rather than a blocking sleep), plus a provider
exception thrown after suspension, which must produce a sanitized HTTP 500.
Both legacy blocking-handler and parser/connection-limit regression tests
are retained.

This boundary is **NOT the full migration**: application OAuth/account
handlers and the production PostgreSQL repository SPI still call
synchronous methods. The coroutine-aware listener must not be advertised
as an async identity platform until their real I/O dependencies are
converted and the release gate passes. A successfully built but unused
coroutine adapter is insufficient evidence.

The wire suite also includes a real TCP loopback proxy integration: a
`CoroutineHttpHandler` delegates to `BeastProxyTransport::sendAsync` and
returns the upstream response without ever calling its synchronous
`handle()` fallback. It proves the listener and existing asynchronous
Beast proxy transport can compose through an Asio executor.

Passing this adapter test is **not equivalent** to converting the
OpenProof Gateway's authorization, OAuth, account and storage call chains.
Those interfaces remain subject to the NOT_APPROVED release gate.

### Transport-neutral Gateway forwarding state machine (experimental)

The independent `openproof.gateway` module now prepares an **owned**
`GatewayForwardPlan` after **all existing** routing, rate limiting, delegated
sender proof verification, policy authorization, privileged header stripping,
Trusted Context sealing and service discovery have finished. This plan cannot
be constructed by transport clients. The same Gateway domain methods own
circuit-breaker selection, retry policy and response security headers for both
the legacy synchronous `handle()` and the asynchronous transport path, so
the security and tenant logic is not copied into Beast.

`CoroutineGatewayAdapter` resides **only** in the
`openproof.gateway.http` transport adapter. It drives the shared plan via
`co_await BeastProxyTransport::sendAsync`. The no-authentication gateway
composition in `apps/opp/main.cpp` now uses this real async forwarding path
when its listener is not wrapped by synchronous HTTP middleware. The
Gateway+Beast integration test uses this adapter for an actual TCP roundtrip,
retaining Trusted Context response and cookie assertions.

**Unfinished:** the production HTTP middleware chain
(OAuth/account/administration/metrics, and protected repository/provider
authentication) still exposes synchronous handlers. The async plan's
authorization phase remains synchronous until the PostgreSQL repository,
provider and session SPIs are converted. This is a step toward the end-to-end
implementation, not an approval.

### Async Gateway with authenticated Prometheus middleware

The `openproof.gateway.http` transport adapter now contains
`CoroutineMetricsAdapter`, an optional wrapper for a
`CoroutineHttpHandler` behind the existing `MetricsHttpApi` facade.

- **Exact `/metrics` requests remain in the original MetricsHttpApi**
  (its constant-time bearer-token verification, supported-method checks,
  fixed no-store response headers and bounded/low-cardinality counters
  remain authoritative).
- All other requests are passed to the coroutine fallback via
  `co_await handleAsync`. The facade's observer receives the same method,
  response status and elapsed time as the legacy HTTP instrumentation.
- In the `opp` composition root this bridge activates automatically only
  when metrics is enabled **and the underlying handler supports async**.
  Authentication-enabled stacks that have not been migrated continue to
  use their existing synchronous middleware until migrated, so no auth
  decision or protected route is bypassed.
- A focused Beast/TCP integration regression verifies that an unauthenticated
  metrics scrape remains HTTP 401, a valid scrape stays HTTP 200, and a
  non-metrics request reaches an actually suspended Coroutine handler,
  with exactly one response observation.

This is a partial transport/middleware migration. Production repository,
OAuth account and enterprise provider blocking operations still fail the
independent release acceptance gate.

### Native PostgreSQL coroutine bounded-polling and SQL integrity

The isolated asynchronous libpq transport now checks an **absolute
connection deadline during every PQconnectPoll iteration**, including
the `PGRES_POLLING_ACTIVE` state, and yields to its Asio executor when
libpq requests immediate repolling, rather than monopolizing a worker.
The connection is discarded if polling fails. This addresses a potential
runaway active-poll CPU loop; it does **not** eliminate possible blocking
name resolution inside libpq, and the normal repository SPI remains
synchronous.

Before sending `PQsendQueryParams`, the adapter also rejects SQL text
containing embedded NUL and parameter counts beyond libpq's signed-int
bound. An isolated disposable-PostgreSQL regression checks SQL NUL
rejection and that a validated connection remains reusable afterward.

The updated `openproof_postgres_async_tests` executable compiles and
links with GCC 16.2 locally; the **new** disposable-database assertion
has not passed CI until a subsequent workflow executes it. The
whole-project Coroutine gate remains NOT APPROVED.

### Async metrics failure accounting and isolation regression

The instrumented `CoroutineMetricsAdapter` records the same bounded
HTTP status-class and duration aggregates as the legacy Metrics HTTP
middleware. When an asynchronous downstream handler throws **after a
suspension**, the adapter records the eventual sanitized HTTP 500 outcome
and rethrows so the Beast listener preserves the existing error boundary.
Failures inside the observer itself are ignored: instrumentation must
never change a legitimate downstream HTTP 200 into a 500. The old
synchronous middleware now likewise counts downstream exceptions as HTTP
500 instead of silently omitting them. Focused TCP tests exercise both
conditions, keeping raw paths/tokens out of metric labels.

This does **not** convert the synchronous identity or storage repositories.
No release approval is implied by metrics middleware compatibility.

The security regression now also composes all three actual layers —
`BeastHttpServer` -> `CoroutineMetricsAdapter` ->
`CoroutineGatewayAdapter` — with a protected Gateway route. Without an
authenticated session, the request must be rejected with HTTP 401 before
contacting any upstream, despite the metrics middleware taking the native
coroutine path. A separately authenticated `/metrics` request continues
to use the original metrics authorization guard, and must not increment the
protected API observation count. Neither wrapper may synthesize or bypass
authorization in the independent OpenProof Gateway core.

### Aborted transaction disposal (native coroutine libpq)

The disposable PostgreSQL integration suite now intentionally opens
`BEGIN`, runs a SQL statement that fails, and verifies that the connection
is **physically invalidated** before any future lease can see PostgreSQL's
`PQTRANS_INERROR` state. This is a critical invariant for the eventual
nonblocking connection pool: stale transaction state from one user or
organization must never become another tenant's session. The test does not
assert that the legacy synchronous repository is already migrated.

### Total Gateway upstream retry deadline (coroutine and compatibility)

Gateway retry attempts now share **one monotonic upstream time budget**,
starting after trusted-context sealing and endpoint discovery. The core owns
this deadline inside `GatewayForwardPlan` (which cannot be constructed by a
transport caller), and calculates the remaining time independently for each
attempt. Both the legacy `ProxyTransport::send` loop and the native
`CoroutineGatewayAdapter::handleAsync` loop pass this remaining budget to
the actual transport instead of resetting it between retries. If a legacy
upstream ignores its timeout and completes after the deadline, the Gateway
rejects even a successful response with a sanitized 504 and does not contact
a second upstream. The core regression suite tests late successes, exhausted
retry budgets, and shrinking budgets on fast failures. A separate actual
Gateway/Beast/TCP regression proves that a slow first upstream cannot trigger
a fresh full-budget retry to an otherwise healthy second upstream.
The network transport already uses one deadline for
DNS/connect/TLS/write/read within each attempt.

**Scope:** this change bounds the Gateway's *upstream forwarding sequence*;
it does not establish a whole-request deadline for slow PostgreSQL, OAuth,
session authorization, or unrelated provider calls. Cross-layer cancellation,
end-to-end deadlines, and the remaining 40 static findings still block
release approval.

### Async PostgreSQL result-copy limits (experimental)

The internal `AsyncConnection::query()` now limits the application-owned
copy of SQL results to 8 MiB of non-NULL cell payloads and 250,000 cells,
checks the absolute deadline during row materialization, and closes the
physical connection if a result violates either bound. A disposable DB
regression intentionally returns an oversized string and asserts both a
sanitized exception and rejection of the connection for future pool leases.
The limits are conservative transport defaults, not protocol fields.

`PQsetSingleRowMode` is now enabled immediately after the parameterized
send, and `PQconsumeInput`/`PQisBusy`/`PQgetResult` advance each individual
`PGRES_SINGLE_TUPLE` without buffering all rows in one `PGresult`.
Rows are retained only until the terminal `PGRES_TUPLES_OK` arrives; an
error *after* some rows discards all accumulated data and invalidates the
connection. Tests cover multiple rows, late streaming SQL errors, and an
oversized single field that exceeds the copy limit.

**Remaining memory-safety gap:** a single enormous row or field can still
be buffered internally by libpq before its length is checked; the 8 MiB
application-owned result limit does not provide a strict wire-level buffer
ceiling. Reactor-driven cancellation, a bounded in-flight network buffer,
backpressure, resource accounting, and actual async repository integration
are still required before end-to-end acceptance.


### Coroutine-native PostgreSQL pool permit and lease adapter

An experimental internal `AsyncConnectionPool` now uses an Asio
`experimental::concurrent_channel` of exactly N move-only connection
permits instead of a condition-variable wait. `acquire()` suspends with an
acquisition deadline and returns an exclusive move-only lease. A null permit
creates its physical libpq connection asynchronously; a healthy idle lease
returns the same connection, while a failed query or in-flight transaction
returns only a null permit so the next owner must establish a fresh physical
connection. A failed connection attempt also returns its permit automatically.
The channel supports multiple executor workers without unsynchronized queue
access. The pool lifetime is retained by outstanding leases.

The tests now check capacity/deadline validation and restoration of pool
permits after a failed libpq connection **without requiring a database**.
The disposable database suite checks bounded nonblocking acquisition,
lease return after a timed-out waiter, and fail-closed physical reconnection
both after a still-open transaction and after a SQL error inside an explicit
transaction. Every recycled connection is now subject to an asynchronous,
deadline-bounded PostgreSQL `DISCARD ALL` before the next lease is handed out;
this is required because `PQTRANS_IDLE` alone does **not** reset session
variables, role state, prepared objects, temporary relations or advisory
locks. An isolated-database test sets a session marker on one lease and
asserts it does not survive into the next lease. Failed session reset closes
the physical connection and fails the acquisition rather than passing an
untrusted session to another tenant. Invalid pool capacities and nonpositive
deadlines are rejected before any network activity.

**Not release approved:** this internal pool is deliberately not wired to the
legacy synchronous repository SPIs or the active production service. It
retains a live connection string in process memory for reconnection. Connection
string handling, per-tenant fairness, coordinated shutdown, and transaction
cancellation across the public repository and HTTP boundaries need further
design and tests. The existing synchronous pool and repository operations
remain forbidden by the full migration gate.


### CI run preservation while migration is incomplete

GitHub Actions now keeps a running complete CI/benchmark run for the named
performance branch instead of cancelling it on every follow-up commit.
Pending runs can still be coalesced by GitHub's concurrency scheduler. Mainline
and ordinary PR workflows retain cancellation of superseded runs. A
successful isolated PostgreSQL/Gateway/E2E build job does not override the
deliberately failing static completeness gate or authorize deployment.


### Native session token SQL critical section (in integration)

An internal `AsyncSessionSql` now executes the existing PostgreSQL session
`UPDATE ... RETURNING` use/last-seen transition and compare-and-swap digest
rotation as **real** asynchronous `AsyncConnection::query` calls. Its fixed
production table is `openproof.sessions`; the separate test-only selector
targets only `pg_temp.sessions` so isolated integration tests cannot mutate
production schema objects. Digest inputs are verified as exactly 64
hexadecimal characters before query submission, and all user-controlled
values remain SQL parameters. A successful use can return the 16-column
session data contract only when the updated state remains active. Expired,
revoked or unknown tokens return no authenticated row; rotation requires the
expected old digest and checks both inclusive expiry boundaries atomically.
A single lookup never renews idle time.

The test fixture uses a session-local temporary table with the real schema's
sixteen session columns; it checks a successful touch, token rotation,
old-digest replay denial, inclusive idle deadline, bad-digest rejection,
persistent expired state, and no late identity disclosure. The test still
requires an isolated PostgreSQL database and its result must be verified in
CI. This is genuine nonblocking SQL for the **session command layer**, not
yet an implementation of the public `session::SessionRepository` interface.
The required type restoration into `session::Session`, application-service
async SPI, complete session CRUD/revocation and production HTTP wiring remain
unfinished. Do not merge or deploy based on this checkpoint.


The same coroutine SQL command layer also implements idempotent
single-session revocation and identity-scoped bulk revocation. Single-session
revoke distinguishes an original successful transition, an already-revoked
row, an unknown identifier and an expired row, matching the legacy API's
authorization consequences. The bulk operation is one atomic
`UPDATE ... RETURNING` on the identity ID; it never crosses tenant identity
boundaries. A disposable-PG temporary-table regression verifies that a revoked
token cannot be used, repeated revocation is idempotent, a missing row is not
confused with success, and revoking one identity's sessions does not revoke an
unrelated identity's session. These are internal SQL primitives only; real
request handlers and public SessionService still require coroutine wiring.

The two-query idempotent revoke path now shares one monotonic time budget:
its follow-up state lookup cannot silently reset the caller's deadline after
the initial update. This is a scope-limited SQL deadline, not yet request
cancellation propagated from the HTTP socket.

The first GCC 16.2 CI build of the native session SQL test identified a
third-party Boost.Asio coroutine-frame allocation diagnostic:
`-Wmismatched-new-delete` in a large inlined test coroutine, with the
allocator originating inside Asio's `aligned_alloc` implementation. The
warning is now demoted from error to warning **for that one test source only**
so it stays in build logs. Production compilation and all other source files
retain the original `-Werror` policy. This is a compiler/allocator warning
mitigation, not evidence that the new SQL tests have passed yet.


### Bounded bulk-session revocation count

The native async bulk-revocation statement now uses one data-modifying CTE,
`WITH changed AS (UPDATE ... RETURNING 1) SELECT count(*) FROM changed`,
instead of returning one identity/session identifier per affected row.
Previously, a sufficiently large `RETURNING id` result could exceed the
adapter's 8 MiB / 250,000-cell copy budget **after** the database had already
committed the modification. The scalar count remains part of the same atomic
statement, is strictly parsed as an unsigned integer, and requires only one
client-visible row regardless of the number of sessions revoked. An isolated
PostgreSQL regression exercises 2,048 sessions, an idempotent second call,
and a different identity left untouched.


### Native async session SQL command coverage

The internal `AsyncSessionSql` SQL command layer now also implements active
session insertion (`add`), 16-column identity-scoped and last-seen-sorted
listing, session count and expiry purging. The insertion uses bound parameters,
validates session IDs, digest, assurance/factor ranges, timestamps and positive
idle timeout, and preserves SQL NULL in optional user-agent/remote-address
fields. Bulk expiry deletion uses a data-modifying CTE with a scalar count,
matching the safe bounded response shape of the bulk-revoke fix. The isolated
temporary-table test verifies insert/list ordering, NULL fields, inclusive
expiry purging, and rejection of an invalid digest without modifying the table.
These methods complete the **internal SQL command coverage**, not the
public coroutine session SPI, domain object materialization, or production
integration. A session list that exceeds the transport's result cap still
fails closed; a paginated client-facing API is needed before deployment.


### Storage-to-domain session row boundary

A synchronous, deterministic `AsyncSessionSql::decodeRow` now converts the
native libpq adapter's fully owned sixteen-column result into a typed
`SessionSnapshot` with numeric assurance, factor, state and timestamps,
SQL NULL-safe optional fields, and an owned hexadecimal token digest. It
rejects invalid PostgreSQL boolean text, invalid digest encodings, missing
required columns, invalid enum ranges, impossible timestamp order, invalid
idle timeout and inconsistent revoked-state timestamps. A DB-independent
negative test exercises valid and intentionally malformed rows. Domain
`session::Session::restore` still must run after this storage validation
when the actual repository interface is migrated.

### Coroutine SQL-to-domain session restoration (module boundary)

The storage module now exports a `PostgresSessionDomainAdapter::restore()`
function taking an **owned** sixteen-column SQL result. Its implementation
calls the native `AsyncSessionSql::decodeRow` validator and the actual
`session::Session::restore` aggregate constructor. A malformed digest,
revocation state, timestamp, row shape or client metadata fails closed with
a sanitized `Internal` error and **never** yields a usable authenticated
session. Unlike a new duplicate session type, the restored result is the
same C++ module-defined `session::Session` used by the synchronous
repositories, OAuth and HTTP layers.

A separate `openproof_postgres_domain_tests` binary imports the actual
`openproof.storage.postgres` and `openproof.session` C++ modules to
verify valid active/revoked restoration and malformed-row rejection without
needing a database. This is a real cross-module seam, but public
`SessionRepository` and `SessionService` remain synchronous and still
must be migrated; the new adapter must not be counted as production
end-to-end coroutine acceptance.

### First domain-typed native coroutine PostgreSQL repository path

An experimental `CoroutinePostgresSessionRepository` now lives in the
real `openproof.storage.postgres` C++ module, next to (but separate from)
the legacy synchronous `PostgresSessionRepository`. Its native
`use()`, `find()`, `add()`, `rotate()`, `revoke()`, `revokeAll()`, `list()`,
`purgeExpired()`, and `size()` suspend on a bounded
`AsyncConnectionPool::acquire()` and execute `AsyncSessionSql` calls with a
deadline. Lookup and list results restore **real domain
`session::Session`** objects through `PostgresSessionDomainAdapter`.
A missing/revoked/expired digest is denied as `AuthenticationFailed`;
an unavailable database results in a sanitized `Unavailable`, with no
exception leaked to a route handler. The coroutine owns all identity/digest
argument values across suspension. A module-importing regression verifies
two successive failed connection attempts without touching a live database.

This is **not a production request-path migration** yet. Additional
methods and a coroutine-native `SessionService`, OAuth consent and
authentication handler integration, shared cancellation budgets, lifecycle
shutdown and extensive DB integration tests are required before this
repository replaces the synchronous interface. The live deployment remains
untouched.

### Isolated real-schema coroutine session repository regression

A dedicated test now exercises the **real domain-typed repository** end to
end against a new, disposable, CI-owned `openproof_coroutine_ci` database,
including applying the project SQL migrations, creating two test identities,
issuing a session, reading and touching it, rotating its digest, rejecting
old-token replay, revoking twice, rejecting the revoked digest, revoking all
sessions for one identity while preserving another, and purging expired rows.

The database setup is intentionally impossible to run against an arbitrary
configured connection string: the test enforces the exact local CI-only URI
and a second explicit acknowledgement. CI creates that disposable database
in its own isolated PostgreSQL instance immediately before the dedicated
test step; the generic CTest pass skips this destructive fixture when those
environment variables are absent. A passing SQL fixture alone is not enough;
these assertions verify the real exported C++ domain types and the actual
Asio/libpq pool through the full call chain. The test has **not** passed yet
until the new branch CI completes.

This is still not an authenticated HTTP request-path migration. Neither
synchronous `SessionService` nor other domain repositories/providers may be
counted as complete.

### GCC 16 coroutine allocation warning: scoped test-only mitigation

The isolated CI build at `cca2290` compiled the **production**
`coroutine_session_repository.cpp` with `-Werror` after eliminating
shadowed names and separating synchronous record preparation from the
awaitable insert. Its remaining failure was the already observed GCC 16
false-positive `-Wmismatched-new-delete` in an inlined Boost.Asio
coroutine in a GoogleTest translation unit. Exactly the two new coroutine
**test sources** have `-Wno-error=mismatched-new-delete` to preserve
the warning in logs; **production and all other diagnostics retain
`-Werror`**. The new isolated real PostgreSQL full-lifecycle test remains
unapproved until it actually passes.

The same isolated fixture now also checks **live-format repository
interoperability**: it inserts an active session through the original
synchronous `PostgresSessionRepository`, reads and touches the bearer from
the new coroutine repository, revokes that row using the coroutine path,
and verifies that the legacy synchronous repository immediately refuses
reuse of the revoked token. The test is intentionally sequential across
the reactor/synchronous boundary and never calls a blocking repository
method from within an Asio worker coroutine. This verifies durable session
format compatibility, not thread-level throughput or full service migration.

For the reverse direction, the fixture inserts a session through the
**coroutine** repository and checks the existing synchronous repository
can authenticate it, then revokes it through the synchronous path and
checks that the coroutine repository denies its bearer. Thus creation,
validation and revocation are checked in both cross-implementation directions
against the same isolated real PostgreSQL schema.

### Isolated C++ module test link boundary

The CI build of `b3a1180` compiled the actual coroutine PostgreSQL
repository and the module-importing domain tests, then failed only at
linking the independent test executable. Storage's transitive Evidence
static library uses Boost.JSON, whose out-of-line implementation is linked
by HTTP binaries but was not present in this standalone test target.
The focused test target now compiles the existing
`src/authentication/http/boost_json.cpp` implementation translation unit
directly, without linking unrelated HTTP services or changing the
production executable. No Boost.JSON package version is silently mixed,
and there is exactly one implementation TU per test executable.

### Boost.Asio co_spawn result compatibility in the test harness

The `4b9db21` isolated CI run linked the domain binary dependencies and
reached the interoperability test source. Boost 1.88 `co_spawn(use_future)`
requires a default-constructible result type for its exception path, while
`foundation::Result<session::Session>` is intentionally not
default-constructible. The test now awaits that Result inside a `void`
coroutine and reports only the denial assertion back to GoogleTest. The
domain Result type was not weakened or given a synthetic default Session.


### VPS-only validation without noisy GitHub Actions (2026-10-27)

The experimental branch's ordinary GitHub CI now remains restricted to
`main` pushes, pull requests and manual dispatch; the extra
`native-coroutine.yml` workflow is manual-dispatch only. Work-in-progress
changes are committed **locally** and not pushed per edit. One final
consolidated push can follow an actual passing local verification, without
automatically starting the branch's workflows.

The Asio-based coroutine session repository has been moved out of the
exported `openproof.storage.postgres` C++ module and into the conventional
`openproof_postgres_async_repository` library. The core storage module
contains no Asio declarations, preventing the GCC 16 duplicate Asio TLS
symbol encountered when module-importing GoogleTests included Asio headers.

For real local DB tests, `python3 scripts/ci/test-local-coroutine-postgres.py`
uses Debian `pg_virtualenv -t` on the dedicated localhost **55432** port,
not the system-managed PostgreSQL instance. It verifies the port is unused,
creates the temporary PostgreSQL cluster with disposable credentials,
checks the real `data_directory` lives in `/tmp/pg_virtualenv.*`,
creates a disposable role/database, runs the real domain repository CTest
and destroys the temporary cluster on exit. The C++ test enforces the same
directory check before applying any migration. Neither the script nor the
local test may be used with a production database.

Acceptance remains **NOT_APPROVED** until a complete local build, real DB
regressions, full request-path coroutine migration, security checks and
full-workload performance comparisons pass.

### Native coroutine session bearer authentication (local-only)

The experimental async storage integration now provides a
`CoroutineSessionAuthenticator` that accepts an **owned**
`foundation::SecretString` bearer, validates the same minimum 32-byte
server-side HMAC key used by the synchronous SessionService, computes the
HMAC-SHA-256 token digest *before its first suspension*, and awaits the
nonblocking `CoroutinePostgresSessionRepository::use` call. The raw bearer
is never passed to SQL, put into a coroutine I/O frame or included in a
database error. An empty token fails as `AuthenticationFailed` without
opening a DB connection; a cryptographic provider failure maps to
`Internal`, rather than being misreported as an invalid credential.
The fake-connection local test also requires a sanitized `Unavailable`
result for a syntactically valid bearer.

This is a first application-level authentication bridge, not proof the
existing HTTP/SessionService path is migrated. It is not deployed, and
its new test remains pending compilation on the resource-limited shared
server.

### Verified local disposable PostgreSQL 16 integration checkpoint — 2026-10-27

Using `scripts/ci/test-local-coroutine-docker.py` on the shared server,
a freshly initialized and temporary PostgreSQL 16 container was bound only
to `127.0.0.1:55432`, with a tmpfs-backed data directory, a distinct
`cluster_name` checked by the C++ test, CPU/memory limits, and guaranteed
container removal. The local `pg_virtualenv` method could not switch UID
on this host, so the Docker fixture supplies real SQL isolation without
touching the managed service or database.

**Actual passing results** (not skipped, not mocks):
- **24/24** native libpq, pool and async session SQL tests, covering
  cancellations/timeouts, tenant-state isolation, poisoned and aborted
  transactions, bounded results, non-blocking slow SQL, and atomic session
  rotation/revocation (including 2,048 sessions).
- **5/5** standalone domain security tests, including strict typed row
  restoration and the new HMAC bearer authentication bridge.
- **1/1** isolated real-schema integration test, including bidirectional
  synchronous/coroutine repository interoperability, identity scoping,
  replay protection, and actual HMAC bearer authentication with wrong-bearer,
  wrong-signing-key and revoked-session rejection.
- The real-schema test ran in **469 ms**, and the native set in **1,760 ms**
  on this server. These are **test elapsed times**, not comparative production
  throughput or valid old-versus-new latency benchmarks.

The Docker runner rejects occupied ports, existing containers and unexpected
server identities. It checks published TCP readiness, runs both test binaries
with strict pass/no-skip assertions, and removes the disposable database in a
finally block. The ordinary CI workflow was not triggered and changes remain
local-only.

**Release status: NOT_APPROVED.** This verifies native storage/session
components only. Production HTTP handlers, full coroutine SessionService,
other synchronous SQL repositories, external OAuth/OIDC/wallet/LDAP transports,
cancellation budgets, security acceptance and paired end-to-end workload
benchmarks still require migration and testing.

### Coroutine first-party SessionService adapter — local checkpoint

A dedicated `CoroutinePostgresSessionService` now provides **native
Asio-awaitable** first-party session issuance, current-cookie replacement,
authentication, token rotation, revocation, bulk revocation, active-session
listing and identity-scoped revocation. It owns a minimum-32-byte server
HMAC key, accepts only the original trusted
`authentication::VerifiedAuthentication` as an issuance authority, uses
the project's CSPRNG for 32-byte session IDs and bearer secrets, and
persists native `session::Session` objects through the nonblocking
`CoroutinePostgresSessionRepository` instead of blocking pool calls.

The independent `CoroutineSessionGrant` holds a move-only
`foundation::SecretString`. This adapter intentionally remains outside
the portable OpenProof C++ modules until the public async repository SPI
and gateway integration are designed. It is not the original
`session::SessionGrant` and **is not yet wired to HTTP**.

**Security parity checks:** an old browser cookie is revoked only *after*
the replacement is persisted; on failure to revoke the previous browser
session, the replacement bearer is never returned and a compensating
revocation of the replacement is attempted. Database unavailability
during old-cookie lookup is not treated as an invalid/stale cookie, so it
must not issue a new token. A missing, stale or revoked cookie does not
authorize revocation of an unrelated browser session. Identity-scoped
revoke-first checks map missing or foreign sessions to the same NotFound.
Listing hides inactive and expired sessions. Token rotation compares
the expected digest atomically, so replay cannot recover a valid bearer.

**Local verification:** GCC 16.2 `RelWithDebInfo` compiled the new
service with `-Werror` retained. A restricted `-fno-inline` GCC
source option on the *service translation unit only* prevents a verified
false-positive in Boost.Asio's aligned coroutine-frame allocation without
disabling allocator warnings or changing the rest of the optimization
profile. A real, ephemeral Docker PostgreSQL 16 test included a genuine
`VerifiedAuthentication` minted by the domain's
`AuthenticationService`, browser metadata, two independently active
cookies, successful replacement of only the presented cookie, stale-cookie
handling, and owner isolation. Real PostgreSQL native transport tests
remained 24/24 green and the domain integration 1/1 green.

**Final local regression in this checkpoint:** the additional domain
failure-injection test confirmed that an unavailable PostgreSQL connection
prevents both ordinary issuance and old-cookie replacement, without exposing
a freshly minted bearer. Six out of six standalone domain tests passed.
A repeat isolated Docker PostgreSQL run passed all twenty-four native tests
and the expanded trusted-login/session-replacement integration test
(449 ms in this run); the container was removed afterward. The new service
compiled under GCC 16.2 with `-Werror`, with only its single source file
configured to avoid the compiler's Boost.Asio allocation inlining false
positive.

Pending: cancellation after partial commit; complete domain-to-HTTP
coroutine propagation; external providers; and whole-application paired
performance tests. The release gate remains NOT_APPROVED until all original
blockers are eliminated and CI is green.

### Experimental coroutine HTTP session mutation adapter

A separate, **opt-in** `CoroutineSessionHttpHandler` now targets the three
existing POST endpoints `/auth/session/rotate`, `/auth/logout`, and
`/auth/logout-all`. Unlike a synchronous forwarding shim, its
`handleAsync()` genuinely suspends on
`CoroutinePostgresSessionService` and the native PostgreSQL repository.
The original `takeSessionCredential()` parser is reused so ambiguous
cookie/Bearer combinations and malformed tokens do not bypass protocol
rules. The existing per-IP auth rate limit, session-cookie attributes
(Secure, HttpOnly, SameSite=Strict, Path=/), cache headers, error mapping,
missing-token logout behavior, token rotation and post-revocation logout
semantics are preserved. An unavailable DB cannot produce a fresh cookie
or clear a session cookie misleadingly. Other paths are passed unchanged
to an asynchronous fallback callback.

The adapter exposes only `handleAsync()`, not a synchronous
`handle()` method. It cannot silently dispatch session mutations to
the old blocking repository. This class is not wired into the canonical
server; activation requires an explicit network transport bridge, audited
shutdown/executor lifetime handling, full HTTP policy parity and integration
with the nested auth/OAuth handler chain.

A new suite `PostgresCoroutineHttpTest` exercises genuine
`HttpRequest`/`HttpResponse` objects through the coroutine session
application handler (without constructing the heavyweight Beast listener)
to check unauthenticated rotation, anonymous logout cookies, database
outage, ambiguous simultaneous Bearer and Cookie credentials, forbidden
HTTP methods, and async fallback continuity. The isolated real-PostgreSQL integration fixture additionally
issues a trusted login, rotates the bearer through the coroutine HTTP
adapter, verifies cookie delivery, rejects old-token replay and revokes
the new token by HTTP Logout. These two suites must pass locally before
this HTTP application bridge is considered verified. The listener integration
is expressly **not verified** until a true Beast loopback wire test passes.
The full Gateway HTTP compiler rebuild was stopped locally after it spent
over half an hour compiling the existing `gateway/http.cpp` with GCC 16
on the shared single-vCPU server. To avoid modifying production optimization
or disrupting other services, the new handler instead depends only on the
transport-neutral `openproof.gateway` module and an asynchronous callback.
The listener wiring remains a tracked blocker. No production redeployment
or GitHub Actions push is authorized.

### Verified coroutine HTTP application handler checkpoint (local-only)

The initial Beast-coupled adapter was decomposed into a small
`CoroutineSessionHttpHandler` depending on the transport-neutral
`openproof.gateway` module and an awaitable fallback callback. This
preserves the true `HttpRequest`/`HttpResponse` contract, including
credential extraction, no-store error responses and session cookie headers,
without rebuilding the heavyweight `openproof.gateway.http` transport for
every experimental revision. In particular, the HTTP handler does **not**
inherit the live listener's transport interface and has **not** been
registered in `apps/opp`.

The new application handler compiled with GCC 16.2 and `-Werror`.
Eight `PostgresCoroutineHttpTest` cases passed on the server and all
six standalone domain tests remained green: uncredentialed rotation,
anonymous Logout, fail-closed 503 on unavailable DB, ambiguous
Bearer+Cookie rejection, rejecting wrong HTTP methods, throttling on
IP rate-limit exhaustion, rejecting repeated session cookies and coroutine
fallback to other routes. These are real application message objects,
**not socket-level HTTP/1.1 wire tests**.

The disposable PostgreSQL 16 container also passed 24/24 native SQL,
connection and pool tests, and 1/1 real-schema domain integration test.
That expanded end-to-end *application handler* fixture covers successful
Rotate response, accepting the replacement session cookie, rejecting
old-token replay, individual Logout, and Logout-All with two sessions
belonging to the requesting identity while a third session belonging to
a different identity remains authenticated. The last expanded database
integration ran in 424 ms; this is wall time for the test, not a
comparative throughput benchmark. The runner removed the container.

The pending transport tasks are: an audited Beast
`CoroutineHttpHandler` bridge; insertion in the live auth/OAuth handler
chain without sync fallback; use of a shared executor/lifetime budget;
request cancellation; and real loopback/synthetic production workload
comparisons. HTTP transport migration remains **NOT_APPROVED**.

### Experimental listener-bound coroutine session bridge (not yet verified)

A separate opt-in `CoroutineSessionListenerAdapter` now implements the
original `openproof.gateway.http::CoroutineHttpHandler` virtual contract,
forwarding real `handleAsync()` dispatch to the audited session HTTP
application adapter. Its synchronous `handle()` entry always returns
a sanitized 503 and no session cookie, instead of falling back to the
blocking legacy session repository. Both the application handler and
fallback must outlive in-flight requests. This target is not referenced
by `apps/opp`, does not change the active network listener or routes,
and does not create a production cutover.

A dedicated independent `openproof_postgres_network_tests` executable
provides socket-level Beast HTTP/1.1 tests against `127.0.0.1` and
port zero (assigned by the OS). Planned assertions include native
asynchronous fallback dispatch, missing-credential rotation, anonymous
logout cookie attributes, database outage preserving cookies, ambiguous
Bearer+Cookie rejection, and the fail-closed synchronous entry point.
The adapter explicitly uses the existing standalone Asio thread-context
extern-template declaration to avoid GCC 16 module TLS duplication.

**Verification status:** this network test and the listener bridge have
not yet passed a complete build and must not be described as tested.
The GCC 16 full optimized `gateway/http.cpp` rebuild took a disproportionate
share of a shared single-vCPU production host, and a separate unrelated
project began compiling concurrently. The OpenProof test Build was
interrupted deliberately to protect shared host responsiveness. Never
work around this by weakening application `-Werror`, deploying changes
or firing GitHub Actions for each experimental fix. The previously
verified 39 application/domain/real-PostgreSQL tests remain distinct;
only a **successful socket test** closes this specific transport gap.

#### Compile-only proof, pending listener test

The original listener bridge object and the new socket-test translation
unit both compiled independently with GCC 16.2 and `-Werror`, using existing
module BMI artifacts and without rebuilding the large Gateway transport.
This verifies translation-unit correctness only; no new linked executable
or loopback socket test is claimed. All 14 existing domain/application
handler tests and all 6 existing focused Beast transport tests were
re-run and passed independently, while the neutrality audit remains green.

A follow-up `CoroutineSessionListenerStack` now constructs and owns the
application adapter and native listener adapter in a defined order, while
accepting an already-native fallback handler. Its fallback lambda explicitly
awaits `CoroutineHttpHandler::handleAsync()`; it never invokes legacy
`handle()`. The socket fixture now uses that composition to exercise
true caller lifetime. The updated composition still needs its own
compile/link and socket checks. Two unrelated builds occupied the shared
server's limited CPU capacity, so a full optimized Gateway rebuild was
not accepted as a production-safe shortcut. Production is untouched.

#### 2026-10-28 verification and network security regression checkpoint

The standalone `postgres_coroutine_network_test.cpp` translation unit,
including the composition stack and three additional negative socket tests,
compiled successfully with GCC 16.2/C++26. The new tests cover rejected
HTTP GET session mutation, duplicate session cookies, and a fully exhausted
per-IP rate limiter before database access. The existing manual-only
`native-coroutine.yml` workflow now explicitly builds and invokes the
socket-level test target; this does not trigger any automatic CI run.

On the isolated worktree, the 14 previously linked coroutine domain/HTTP
tests and 6 focused Beast tests passed (20/20), as did protocol neutrality,
migration checksum preservation, the gateway benchmark summary regression
when run without competing heavy compiler load, and `git diff --check`.
These are historical linked binaries, not proof of the newly compiled
socket fixture executing. A heavyweight full Gateway rebuild was stopped
after prolonged single-vCPU contention; until the listener object is linked
with a matching Gateway library and the network test executable actually
runs, the new transport regressions remain **NOT VERIFIED**.

The full protocol coroutine coverage scan still reports 40 findings across
11 critical areas. End-to-end migration and deployment approval remain
**NOT APPROVED**.

#### Atomic first-party coroutine session replacement (2026-10-28)

The coroutine service previously performed `add(new)` followed by
`revoke(old)` with two independent database operations and a compensating
revocation on failure. A cancellation or failed compensation could leave the
old and new sessions simultaneously active. Native replacement now uses a
single parameterized PostgreSQL writable-CTE statement, contingent on the
prior ID/digest still being active, unrotated and unexpired. PostgreSQL
commits the revocation and insertion together or neither. Stale/unknown
prior cookies retain the existing fresh-login behavior, but a verified
prior that becomes invalid during replacement refuses to issue a bearer.

The new low-level disposable PostgreSQL tests cover stale digest, successful
replacement and replay. A real-schema disposable-database integration
regression deliberately collides with another session's primary key
*after attempting revocation*, then verifies via a fresh pool lease that
the previous session survived, the unrelated session was unchanged and
a subsequent legitimate replacement still works. A query error causes the
native libpq connection to be discarded, never reused across tenants.

**Focused verification:** the changed async SQL, repository, session
service, and both PostgreSQL test translation units have compiled with
GCC 16.2/C++26 without a full application release build. The GCC/Asio
aligned-allocation false positive required the existing narrowly scoped
`-fno-inline` workaround for the two affected storage files; `-Werror`
remains enabled for production code. These object compilations **do not**
execute the newly written disposable-database tests, link an application
binary, or prove cancellation/rollback semantics at runtime.

No production migration, release build, GitHub Actions run or deployment
is authorized by this checkpoint.

#### Additional post-suspension network error containment regression

The native socket fixture now includes an opt-in fallback that deliberately
suspends on an Asio timer and then throws a test-only diagnostic. Its wire
assertions require a sanitized HTTP 500 with `Cache-Control: no-store`, no
diagnostic reflected in the response body, and a successful independent
HTTP request afterward (so a handler exception cannot poison future
dispatch). This regression is distinct from synchronous exception handling.

On the single-vCPU host, the first full Release build of the new network test
spent approximately ten minutes rebuilding the unrelated optimized Gateway
transport without reaching the link stage; it was terminated rather than
impact shared production services. A focused compilation of the changed test
translation unit is the bounded local gate. Successful object compilation is
**not** a substitute for a linked socket test, nor a reason to merge the
experimental branch.


#### Shared coroutine provider HTTPS transport (2026-10-29)

An ordinary C++26 adapter library `openproof_provider_async_https` now
provides a common native-Boost.Asio/Beast HTTPS transport for future GitHub,
OIDC, X and Web3 provider migrations. Unlike the blocking provider-specific
`httpsRequest()` helpers, its DNS resolution, TCP connection, verified TLS
handshake, HTTP write/read and shutdown are awaitable, with a shared monotonic
operation deadline. Its TLS context is configured once and held by the client;
no request can disable certificate/hostname verification. Caller-controlled
Host, framing and hop-by-hop headers, duplicate header names, CRLF insertion,
absolute-form HTTP targets and oversized requests are rejected;
upstream response headers/bodies are bounded, and redirects are returned to
provider policy without being followed. No OAuth credential
or upstream response body is logged on failure.

The opt-in target has a dedicated local-only test executable. Seven focused
tests cover malformed hosts and injected/duplicate headers, configuration
bounds, an ephemeral loopback TLS server trusted through a disposable CA,
untrusted certificate rejection, upstream body limit, an undereferenced
cross-origin 302 redirect and a deliberately delayed upstream response
failing within the total deadline. Test certificates and their private keys
are generated afresh in process: no private key or external provider calls
are required.

**Boundary still open:** This is a reusable I/O transport, not yet a
replacement for the synchronous `AuthenticationProvider` SPI or any active
provider calls. Provider-level endpoint policy, DNS rebinding / private IP
restrictions, SSRF decisions, OAuth/JWKS validation and complete coroutine
application-handler wiring remain required. It is NOT proof of end-to-end
provider migration and does not authorize a release, main merge, GitHub
Actions run or deployment. Full coroutine acceptance remains NOT APPROVED.


#### GitHub provider native OAuth completion (2026-10-29)

The GitHub provider has a dedicated `completeAuthenticationAsync` coroutine.
It owns the move-only OAuth callback across suspensions and performs the
authorization-code token exchange, authenticated user lookup and optional
verified primary email lookup through the shared nonblocking HTTPS adapter.
The code preserves the provider's PKCE/state constant-time verification,
access-token grammar, scope/type validation, account identifier checks,
verified-email selection, evidence and claim-boundary rules. Public GitHub
hostname, API version and token/user/email endpoints remain fixed.
The legacy synchronous provider SPI remains separately implemented for
compatibility; its full orchestrator migration, concurrent transaction
single-use handling and dispatch wiring are not yet complete.

A separate local-only coroutine provider test target verifies that missing
code/state or an incorrect state are rejected before any outbound I/O.
These tests do not use real OAuth credentials or contact GitHub and do not
replace end-to-end tests with a disposable fake OAuth provider. The acceptance
gate stays NOT APPROVED until compiled and runtime-tested on the full
nonblocking authentication pipeline.


#### Outbound provider DNS-rebinding / SSRF guard (2026-10-29)

The shared nonblocking HTTPS transport now rejects nonpublic DNS answers
**before creating a TCP connection**, including any mixed public/private
answer set. The default policy denies loopback, RFC1918, CGNAT, link-local
metadata, documentation/benchmarking, multicast, reserved IPv4 ranges,
non-global IPv6, mapped/tunnelled/private and known documentation prefixes.
This protects the new GitHub coroutine path even if a public DNS hostname is
unexpectedly resolved to an internal destination. Trusting a TLS certificate
by itself is not a replacement for the network destination boundary.

The override `PermitPrivate` is explicit at the request site and is reserved
for a separately trusted endpoint such as the local disposable TLS tests;
provider configuration or caller-provided URLs must never select it.
An isolated network test requires PublicInternet to fail closed when DNS
resolves `localhost`; the existing pinned-CA localhost tests opt into the
disposable-only override.

This gate supplements, but does not replace, provider-level hostname
allowlisting, proxy egress rules and end-to-end authenticated request flow
tests. Release approval remains NOT APPROVED.


#### OIDC coroutine federation pathway (2026-10-29)

The OIDC provider now has opt-in `beginAuthenticationAsync` and
`completeAuthenticationAsync` methods. Native discovery is async and
uses the same trusted issuer, RS256 / authorization-code, subject type,
client-auth, PKCE S256, response-mode and metadata validation as the legacy
synchronous code. Token exchange, signing-key JWKS retrieval and optional
subject-bound UserInfo use the shared nonblocking HTTPS transport with the
default public-destination DNS policy. Callback inputs are owned across every
suspension. The code retains ID Token RS256 verification, issuer, audience,
authorized-party, nonce, at_hash, iat/exp and claim/evidence validation;
there is no skip-signature or fallback-to-unsigned path.

The coroutine entry points are opt-in. The existing synchronous
`AuthenticationProvider` interface and `AuthenticationService`
orchestrator still require migration before production dispatch can use them.
The current isolated negative tests verify invalid provider and malformed
or unbound callbacks fail prior to network operations; real disposable
issuer/JWKS/TLS interoperability and concurrent transaction cancellation
remain required acceptance checks. Build/test status is independently
recorded; source presence is not release approval.


#### Multi-hop OAuth total deadline propagation (2026-10-29)

The native HTTPS request type can now carry an optional **absolute monotonic**
deadline in addition to its per-request relative timeout. DNS, TCP, verified
TLS, write, read and shutdown take the earlier of the two deadlines. An
already-expired flow is refused before DNS/network allocation. Both native
GitHub and native OIDC entry points now establish one 15-second total budget
and pass that same deadline to every outbound token/user/email or
discovery/token/JWKS/UserInfo exchange; a successful first call can no longer
reset the clock for subsequent calls. Individual exchanges retain a smaller
10-second cap. The interactive browser redirect interval is separate and
remains governed by its authentication transaction expiry.

Dedicated HTTPS tests verify immediate fail-closed on a previously expired
absolute deadline, and a deliberately slow TLS peer is cancelled within a
short shared budget despite an individually longer request timeout. This
does not yet replace request-scoped cancellation propagation from the HTTP
socket or bounded CPU executor accounting, which remain release blockers.


#### X OAuth 1.0a native coroutine pathway (2026-10-29)

The X provider now exposes nonblocking `beginAuthenticationAsync` and
`completeAuthenticationAsync` entry points. The request-token and access-token
POSTs use the shared HTTPS client's public-internet address policy, fixed
`api.x.com` hostname, peer verification, no-follow redirects and a 10-second
total per-operation deadline. OAuth 1.0a signing (including signed callback,
nonce/timestamp, verifier and request-token secret), AEAD-sealed challenge
ownership and constant-time callback-token comparison are unchanged.
Provider state and the move-only completion response stay alive across
`co_await` suspension. The coroutine does not log untrusted upstream
message bodies or OAuth credentials on transport failures.

Independent negative coroutine tests check wrong-provider starts, incomplete
callbacks and forged challenge envelopes fail before outbound network I/O.
The synchronous compatibility provider remains for the existing SPI; the
trusted authentication service and HTTP dispatch have not yet been migrated.
This does not authorize a main merge, production rollout or release.


#### Provider-neutral native coroutine SPI capability (2026-10-29)

The identity provider SPI declares `CoroutineAuthenticationProvider` as a
strictly provider-neutral, opt-in polymorphic capability alongside the
legacy `AuthenticationProvider`. Its begin/complete operations own request and
move-only response values across suspension and return the same normalized
`foundation::Result` types as the synchronous SPI. GitHub, OIDC and X implement
both interfaces; GitHub's challenge generation is local CPU work while its
three outbound OAuth exchanges use native TLS. This module adds no
provider-specific imports or vendor-specific protocol assumptions.

The existing `AuthenticationService` still uses its synchronous interface.
No HTTP handler may bypass its transaction consumption, assurance trust policy
or canonical identity checks by calling the new capability directly. Next
integration must dispatch the async capability **inside** that trusted
coordinator with fail-closed handling of non-coroutine providers and
preserve purpose-bound login/connection ceremonies. This milestone alone does
not reduce the outstanding synchronous API and database blockers.


#### Trusted authentication coroutine coordination (2026-10-29, pending validation)

An opt-in `AuthenticationService::beginAsync`, `beginConnectionAsync`
and `completeAsync` pathway is under test. The coordinator selects
`CoroutineAuthenticationProvider` by provider-neutral polymorphism *only
after* finding the registered provider and checking independently configured
trust and effective assurance caps. It refuses providers without native
coroutine capability instead of synchronously dispatching them on an I/O
reactor. Transaction start continues recording server-owned purpose,
challenge, binding and random continuation metadata.

During completion the coordinator atomically consumes the one-time
transaction before suspending on the provider, validates the challenge id
and policy, and then checks the returned provider identity, assurance,
verification time, requested assurance and connection-versus-login purpose.
The canonical identity resolution and persistence logic is shared with
the original synchronous flow, not bypassed.

**Important acceptance boundary:** the transaction repository and canonical
identity/profile repositories used by this new route are still synchronous;
thus the new path is NOT yet an all-coroutine HTTP-to-storage flow, and
production HTTP dispatch is not connected. These remain blocking release
findings. The full source must pass GCC16 C++26 build plus isolated tests
before this milestone is classified as verified. No merge or release
approval is implied.

#### Async connection completion and purpose separation

The trusted authentication service now includes
`completeConnectionAsync` alongside its async login completion. Both
consume the same single-use authentication transactions before awaiting
provider proof verification, and both rely on the same provider-neutral,
independently trust-capped SPI. Native connection completion reuses the
canonical ownership, conflict prevention, active identity and profile update
code from synchronous compatibility. No coroutine provider is permitted to
return a login session for a connection ceremony, or attach an account from a
login transaction. The test suite explicitly covers accepted connections,
replay, purpose mismatch in both directions and burn-on-wrong-challenge.
Canonical repository methods remain synchronous and are an outstanding
performance/acceptance blocker. No production switch or release authorization.

#### Ethereum wallet native SIWE coroutine path (2026-10-30)

The wallet provider has a provider-neutral coroutine SPI implementation for
challenge creation and response verification. EOA signatures are checked
locally. Smart-wallet ERC-6492/1271 fallback now uses nonblocking, verified
HTTPS JSON-RPC (including chain-ID validation and all code/simulation/eth_call
probes) with a single monotonic 10-second budget for the complete verification,
rather than a new timeout per RPC call. Configured RPC URLs are parsed with the
existing strict HTTPS authority/port validation; the shared transport prevents
private DNS SSRF, header injection, redirects and overlarge responses.

The synchronous compatibility implementation is kept for existing call sites.
This wallet-path change does **not** migrate Farcaster on-chain lookup, the
HTTP handler or the canonical storage adapters, and does not approve rollout.
Isolated negative tests cover wrong-provider requests, incomplete callbacks
and forged smart-wallet signatures without configured RPCs.

#### Farcaster native FIP-11 coroutine on-chain verification (2026-10-30)

The Farcaster provider now implements the provider-neutral coroutine SPI.
Both direct signer challenge issuance and SIWF proof completion use a separate
`CoroutineFarcasterChainVerifier` capability. Production RPC verification
implements that capability using the shared nonblocking HTTPS adapter for
Optimism chain identity, ERC-6492/1271 signature verification, custody FID
lookup and auth-address checks. Every operation in the same challenge or
verification uses one monotonic deadline. Injected sync-only verifiers are
explicitly refused on the coroutine reactor, never invoked as a fallback.
The existing sync verifier API is retained for compatibility.

The independent local fake-verifier tests require real awaitable suspension
during chain verification and signer checks; they also assert zero calls to
the legacy blocking verifier methods. These are unit tests, not external
Optimism-network integration tests. HTTP dispatch, canonical storage and
other remaining legacy blocking paths still block release acceptance.

#### Provider-neutral coroutine transaction redemption capability

The trusted authentication coordinator now requires a native coroutine
transaction-store capability when executing its asynchronous start or complete
flow. It rejects stores with only blocking interfaces **before** contacting
an upstream provider, and never performs synchronous PostgreSQL persistence
or credential redemption on the reactor as a hidden fallback.

The single-process in-memory store implements this capability with atomic
mutex-protected transactions, preserving nonce/binding mismatch burn behavior,
single-use state transitions and replay resistance. This is **not** a
PostgreSQL completion claim: a nonblocking PostgreSQL transaction-store
implementation and fully async canonical identity/profile persistence are
still outstanding. The test suite verifies fail-closed dispatch for a
legacy-only transaction store.

#### Native PostgreSQL authentication-transaction storage (2026-10-30)

`CoroutinePostgresAuthenticationTransactionStore` now implements the
provider-neutral transaction coroutine capability with a socket-driven libpq
pool. The async SQL adapter records server-issued metadata, consumes
pending transactions using one atomic UPDATE, commits invalid nonce/binding
and expired-state burns, and returns restored domain records only after
reading bounded immutable metadata under an exclusive database lease. A
single monotonic budget spans transaction, metadata and commit operations.
Poisoned or aborted libpq transactions are not returned to the pool.
The sync compatibility entry points reject use without opening connections.

The C++26/GCC16 PostgreSQL async library and repository compile and link.
An offline fail-closed test passes. Two SQL integration cases are compiled
but **SKIPPED on this development host**, because
`OPENPROOF_TEST_POSTGRES` is not set to a disposable database. The isolated
Unix-socket fixture helper
`scripts/run-disposable-postgres-auth-tests.sh` is available for an authorized
shell to run those cases against its own ephemeral cluster. The Remote Ops
restricted command policy did not allow executing that shell fixture here.
**Neither SQL test is claimed as passed.** Production PostgreSQL, the live
HTTP handler, canonical identity/profile repositories and remaining blocking
calls have not been switched. The acceptance gate remains NOT APPROVED.

#### Explicit-port HTTPS authority hardening (2026-10-30)

The shared coroutine HTTPS transport now writes the HTTP/1.1 `Host`
header from its validated TLS endpoint, including `:port` when the
configured port differs from 443. TLS SNI and certificate hostname
verification continue using only the DNS hostname. Callers still cannot
override Host through arbitrary outbound headers. The disposable local TLS
server records the authority and asserts the nonstandard listener port is
present. All ten isolated HTTPS security/deadline tests passed on GCC16;
the private-address DNS policy, redirect policy and request bounds remain
unchanged. This does not authorize production deployment.

#### Opt-in Web3/Farcaster HTTP coroutine dispatch (2026-10-30)

The same-origin Web3 authentication handler now implements the gateway's
provider-neutral `CoroutineHttpHandler` alongside its unchanged synchronous
compatibility entry point. Native `/auth/web3/start` and
`/auth/web3/complete` dispatch through the trusted authentication
coordinator's `beginAsync` and `completeAsync` APIs. Native account
connection and browser handoff routes are **fail-closed (HTTP 503)** until
their native session, canonical identity and handoff-storage capabilities
are implemented; the synchronous compatibility API retains existing routes.
Challenge IDs, binding cookies, one-time continuation tokens, purpose
separation, IP rate limiting, outbound provider trust and session-cookie
security policy are retained. A synchronous-only fallback HTTP handler
is never called from `handleAsync`.

This is an **opt-in bridge**, not production adoption or complete end-to-end
nonblocking storage: the trusted coordinator's canonical identity and profile
repositories still use synchronous methods. The new HTTP completion path now
requires an injected native coroutine session issuer, and rejects native
profile/handoff writes before burning a proof. The live HTTP composition
remains synchronous and unchanged. This is not release approval.
Native coroutine HTTP regression tests are added for malformed input
rejection, blocking fallback refusal, a registered provider that only supports
blocking calls, an asynchronous provider whose blocking API must never run,
and an in-memory wallet login to session issuance. JSON parsing now rejects
lookalike MIME types (such as `application/jsonp`), and a malformed but
present optional `handoff_ticket` is rejected instead of being silently
treated as absent. These checks cover both the legacy and coroutine handler
entry points.

**Validation status:** source-only review and static checks; the new native
Web3 HTTP target and its tests have **not** been compiled or executed in this
checkpoint. They must not be reported as passing until an explicitly
time-bounded build and test execution succeeds. Real PostgreSQL integration,
nonblocking session/identity repositories, and production listener wiring
remain outstanding.

#### Static coverage of native Web3 dispatch (2026-10-31)

The source pre-gate now treats `src/authentication/http/web3.cpp` as a named
HTTP coroutine boundary, requires the supported trusted coordinator's
`beginAsync` and `completeAsync`, requires asynchronous session issuance,
and flags synchronous HTTP/session/handoff persistence inside the native
handler section. Unsupported connection/handoff operations fail closed.
The check passed on the
current branch, while the complete gate remains **NOT_APPROVED with 36
blocking findings** in other areas. Static inspection is not a substitute
for compiling the new target and exercising its negative tests.

#### Provider-neutral coroutine session issuance (2026-10-31)

The exported `openproof.session:coroutine` capability now defines
`CoroutineSessionIssuer::issueAsync` and an owned, token-bearing
`CoroutineIssuedSession`. The existing `CoroutinePostgresSessionService`
implements that contract by awaiting its native libpq-backed session
repository. A synchronous `SessionService` does not implement this
capability and cannot be used as the native HTTP persistence fallback.

The opt-in Web3 HTTP coroutine handler requires this capability **before
issuing the authentication challenge** and uses it to persist the login
session after trusted verification. Without the capability, the request
fails with HTTP 503; an unavailable database must never result in a valid
browser session cookie. Issuer-supplied IDs and bearer tokens are validated
as bounded base64url before interpolation into `Set-Cookie` or HTTP output;
a malformed grant fails closed with HTTP 500. A test-only in-memory
adapter is explicitly scoped to an in-memory repository and does not
justify synchronous production storage on an I/O executor.

Native account-connection ceremonies, mobile/browser handoffs, and
request-supplied presentation updates remain fail-closed until their
asynchronous storage and authorization boundaries are implemented. The
trusted coordinator still resolves canonical identities and profiles using
its legacy synchronous repositories; therefore **end-to-end migration
remains NOT APPROVED**. None of the changes in this checkpoint have been
compiled, linked or dynamically tested. Static protocol-neutrality and
coroutine-source checks are only pre-gates, not release evidence.

#### Preserve production HTTP dispatch when native session storage is absent

The Beast listener no longer selects coroutine dispatch solely because a
handler implements `CoroutineHttpHandler`. The transport interface exposes
`nativeEnabled()` (now false by default; explicitly ready native handlers opt in); Web3
overrides it to return true **only when an asynchronous session issuer is
explicitly injected**. Without that issuer, the listener invokes Web3's
unchanged synchronous `handle()` compatibility path on the bounded handler
executor. Direct calls to `handleAsync()` still fail closed without an
issuer, rather than using synchronous storage accidentally.

A new loopback Beast HTTP test checks that a coroutine-capable handler
with `nativeEnabled() == false` returns the legacy response and never
invokes its coroutine method. Source pre-gates require both dispatch
guards. These tests have **not** been built or run in this checkpoint; this
compatibility design still requires a time-bounded GCC16 build, wire
regression, and a production-like dry run before any merge or deployment.

The compatibility gate also propagates through `CoroutineMetricsAdapter`:
a disabled native fallback disables the wrapper's own coroutine selection.
Otherwise the listener would have entered async dispatch via the metrics
middleware despite Web3 being unconfigured. A second loopback regression
tests this nested legacy path and confirms no asynchronous fallback call.
The existing metrics authorization/observation implementation is unchanged.


#### Native Web3 middleware capability + issuer API regression (2026-10-31)

Native Web3 completion now accesses the token field of CoroutineIssuedSession,
rather than invoking the token() accessor provided by legacy session grants.
This corrects a C++ API mismatch in the newly introduced native handler.

When passing through non-Web3 routes, the Web3 middleware now checks the
downstream CoroutineHttpHandler::nativeEnabled() capability before forwarding
to handleAsync(). An inactive downstream native path fails closed without
invoking either the disabled coroutine handler or the synchronous handler
on the reactor. Focused regression tests cover both disabled and enabled
native fallbacks. Static gates now require the field access and guard.

**Validation caveat:** this source checkpoint is not yet dynamically approved.
An initial targeted GCC16 build was interrupted after module fingerprint
invalidation forced a dependency rebuild. Newly added C++ tests must be built
and executed successfully before this integration phase can be marked closed.
The full coroutine release gate remains NOT APPROVED.


#### Provider-neutral canonical login finalization capability (2026-10-31)

The trusted authentication coordinator's login coroutine no longer calls
the synchronous finishVerified() after redeeming a single-use authentication
transaction. It now requires a separately injected
CoroutineCanonicalIdentityFinalizer that resolves and validates an explicitly
linked canonical identity using native asynchronous persistence. This
application-owned capability must enforce lifecycle status, tenant separation,
owner uniqueness, presentation updates and all permitted provisioning
invariants; it must never bypass the operator's effective provider trust
and verification checks already performed by the coordinator.

Without the native capability, beginAsync rejects the request before issuing
a challenge, and completeAsync rejects before redeeming a one-time proof.
The optional Web3 HTTP native dispatch capability now requires both the
native session issuer and canonical finalizer; legacy production HTTP
compatibility dispatch remains available. Focused tests use a deliberately
test-only memory-backed finalizer, and negative tests assert that a missing
native finalizer cannot trigger providers, consume proofs, or issue sessions.
The static gate prevents reintroduction of synchronous finishVerified from
the trusted login coroutine.

**Still open:** a genuinely nonblocking PostgreSQL canonical finalizer
(including transactionally correct identity/profile self-provisioning and
lifecycle checks) must be implemented, integrated and tested; the in-memory
test finalizer is not production capable. Native account connection/handoff
and other HTTP operations also retain synchronous persistence. This checkpoint
does not approve a release or any production migration, and its new native
C++ regression tests require a controlled successful build before closure.


#### Native canonical account-connection finalization gate (2026-10-31)

The trusted coordinator no longer calls requireActiveIdentity() from
beginConnectionAsync(), or finishConnection() from completeConnectionAsync().
A finalizer that explicitly advertises nativeConnectionsEnabled() must
authorize the target identity before a link challenge is issued and must
atomically attach/confirm the verified external subject at completion.
A login-only finalizer remains insufficient. Missing native capability is
rejected before redeeming the one-time link transaction; a valid proof stays
redeemable by a correctly configured coordinator. The coordinator also
checks that the returned provider/subject matches the authenticated proof,
rejecting a substituted storage result.

Only the isolated in-memory test finalizer currently implements both
capabilities; the real PostgreSQL finalizer remains unfinished. Dedicated
source gates prevent synchronous lifecycle and linking regressions in native
entry points, and a new negative coroutine test checks pre-consumption
refusal. No production connection or browser-handoff coroutine path has
been enabled, and successful C++ compilation/integration is still pending.


#### Native PostgreSQL canonical finalizer — linked-account subset (2026-11-01)

A new opt-in CoroutinePostgresCanonicalFinalizer now implements the
application-owned canonical identity completion SPI with the shared
nonblocking libpq pool, bounded lease acquisition and one operation-wide
monotonic SQL deadline. Login resolves an existing explicit provider/subject
link only when its canonical owner is active and belongs to the configured
organization. No unknown provider subject is auto-provisioned, nor may
authentication follow a linked subject across tenant boundaries.

The finalizer holds a PostgreSQL lifecycle row lock while refreshing external
presentation and the canonical identity profile within the same transaction.
The existing IdentityProfile domain model validates saved/updated claims and
preserves previously chosen display name, username and other profile fields.
Link completion first locks the target canonical lifecycle row, then uses
PostgreSQL's unique (provider, external_subject) constraint plus an owner-
matching ON CONFLICT predicate; conflict must not reassign an existing link.
A denial issues ROLLBACK and cannot commit partial presentation changes.
Unknown or poisoned database state does not produce a verified identity.

The isolated target openproof_postgres_async_canonical_tests includes an
offline connection failure test and a real SQL scenario for tenant isolation,
locked identities, unlinked users, presentation precedence and cross-owner
link conflict. Real SQL execution is gated by an explicitly acknowledged
allow-listed disposable database URL. The source pre-gate checks the native
SQL boundary for its key tenant/lifecycle/owner invariants.

**Validation caveat:** source and static controls do not establish working
C++ linkage or actual SQL semantics. The new target has not been proven built
and its SQL scenario has not been run in this checkpoint. Self-provisioning,
canonical profile convergence across email identities, async transaction
retries, production composition and complete storage/HTTP migration remain
open. This is NOT release or deployment approval.


#### Canonical PostgreSQL GCC16 compile + offline test evidence (2026-11-01)

The opt-in canonical finalizer target and its focused GoogleTest executable
**compiled and linked** under the verified GCC 16.2 C++26 configuration with
strict -Werror. The compiler caught an awaitable-lifetime warning caused by
unnamed SQL argument temporaries. These are now fully owned parameter vectors
which are moved into each query coroutine before the first suspension.

The isolated CTest run confirmed the unavailable-DSN fail-closed scenario
**PASSED**; the SQL integration scenario **SKIPPED**, because its disposable
database opt-in was not configured. The extended native target was rebuilt and linked after fixing the argument
lifetime warning. CTest now reports **two passed, one skipped**: the invalid
SQL connection test covers all three native entry points, invalid tenant
configuration is rejected, and the disposable real-SQL scenario remains
SKIPPED because the required isolated database opt-in is absent.

Until the disposable SQL scenarios execute against a real migrated test
schema, the canonical storage phase remains unapproved and must not be
merged, wired into the live listener or released.


#### Disposable canonical PostgreSQL concurrency harness (2026-11-01)

A dedicated `scripts/run-disposable-postgres-canonical-tests.sh`
creates an ephemeral PostgreSQL 16 data directory via `mktemp`, listens
**only on a private Unix socket**, creates a fresh `openproof_coroutine_ci`
database, applies the checked-in canonical/profile migrations and destroys
the cluster on exit. The canonical integration test accepts only the runner's
exact socket pathname shape and database role/name, with explicit opt-in.
Neither a TCP URL nor a production connection string can select this suite's
mutating fixture. The runner fails when any integration test is skipped.

The SQL test matrix now also includes simultaneous proof completions
attempting to attach the same external provider/subject to different canonical
identities; precisely one must become owner. An earlier rollback test mistakenly
used an oversized email claim, although presentation-only refresh correctly
ignores email on an existing profile. It now supplies an oversized locale
claim, which crosses the actual profile-validation path and must roll back
the preceding link insertion.

The finalizer uses a transactional canonical identity row lock for
profile/link writes, even before an identity has its first profile row;
read-only connection preflight does not take a write lock. The async
external-picture update no longer contains provider-name-specific SQL.

**Execution restriction:** the current remote operations command policy
rejects `bash` and invocation of this new runner. Therefore its isolated
real-SQL test is **not yet executed**. Only the focused C++ build and offline
CTest cases can be confirmed from this environment. Do not mark SQL
integration green or approve production composition on that basis.


#### Canonical SQL isolation and race hardening — follow-up (2026-11-01)

The opt-in isolated-runner script provisions PostgreSQL using a temporary
socket directory with `listen_addresses=` (no TCP), a new disposable database
and only the checked-in migrations required for canonical profiles. The test
binary explicitly rejects all TCP URLs and arbitrary Unix sockets. An
explicitly requested but invalid disposable DSN causes a failed test, not a
skip, and the runner also rejects skipped CTest results.

New integration assertions cover both sides of a simultaneous connection
attempt: two active canonical identities race for one as-yet-unlinked
provider/subject; exactly one must win, with the winner matching the
persisted owner. The invalid-profile atomicity assertion uses an oversized
locale claim on an existing profile, verifying the preceding link insertion
is rolled back. The native finalizer now locks the canonical identity row
for mutation, preventing two concurrent first logins from independently
initializing the same empty profile while still allowing read-only preflight.

The canonical storage SQL no longer has a hard-coded per-provider avatar
exception. The release pre-gate now rejects provider- or deployment-specific
branching in this native adapter. Existing legacy storage remains untouched.

**Actual execution status:** the focused C++ target builds under GCC16.
As last observed, three standalone offline canonical tests passed and the
real disposable-SQL test was skipped. The server's Remote Operations
restricted command policy refuses executing the new shell runner, so **real
SQL integration and concurrency remain unverified**. A green source scan
must not be interpreted as SQL test acceptance.


#### Canonical claim-purpose and tenant lifecycle hardening (2026-11-01)

Review against the existing synchronous AuthenticationService found a
security-significant parity error: when connecting a second provider to a
canonical identity without an existing profile, the new PostgreSQL adapter
called `applyVerifiedClaims` and incorrectly persisted contact/email
verification claims. The legacy *connection* flow deliberately seeds only
presentation attributes. The native adapter now distinguishes two purposes:
a first *login* on an already linked identity may initialize verified
contacts, while a *connection* may initialize only non-security presentation
data. Subsequent logins preserve preexisting contact claims rather than
silently replacing them with provider assertions.

An offline domain-model regression test checks verified email/phone are
never established by the connection presentation path, whereas an actual
first-login `applyVerifiedClaims` can establish both. The disposable SQL
scenario additionally verifies first login and re-login email precedence,
and connecting a provider to an empty profile without transferring its
email. Two different linked providers concurrently creating the same
canonical profile are now covered by an atomic single-row assertion.

The native SQL paths also join `openproof.organizations` and require
`state=0` in addition to an active canonical identity and matching
organization key; mutation transactions hold a SHARE lock on the active
organization row until COMMIT, preventing a concurrent suspension from
slipping through finalization. The existing canonical-identity row lock
continues to serialize first-profile initialization. SQL integration
includes an active identity under a suspended tenant and requires all
three native login/link entry points to fail closed.

**Still blocked:** the remote execution policy prevents launching the
ephemeral SQL runner. SQL transaction, concurrent access and organization
status behavior remain *unverified dynamically* until they are executed
against the isolated temporary PostgreSQL cluster. No production binding
or release approval is granted by compilation and offline tests alone.


#### Canonical no-op profile persistence optimization (2026-11-01)

The new native PostgreSQL profile upsert now includes a null-safe
`IS DISTINCT FROM` predicate over every field actually updated. Repeated
logins whose trusted presentation and contact attributes have not changed
therefore do not perform a physical profile UPDATE or generate another row
version/WAL record. This preserves existing profile claim precedence,
timestamp behavior and transactional lifecycle locks; it does not skip
the ownership or active-tenant checks.

The isolated real-SQL acceptance case records the profile's PostgreSQL
`ctid` and `xmin`, repeats an unchanged login, and requires both markers
to remain unchanged. This checks absence of a heap rewrite; it is **not**
a throughput or latency benchmark. The new C++ implementation has no
production wiring. The SQL assertion remains unexecuted while the remote
command policy blocks the private-cluster runner.


#### Native canonical PostgreSQL operation-wide deadline (2026-11-01)

The original native canonical finalizer computed an absolute SQL deadline, but
the bounded PostgreSQL connection pool independently waited for a free slot,
opened a connection and reset an existing session using full, fresh pool
timeouts. A saturated pool or slow connect could consequently exceed the
caller's total operation budget before the first SQL statement ran.

The internal pool now offers an opt-in `acquire(deadline)` overload. It caps
**queue acquisition, new nonblocking libpq connection establishment and
`DISCARD ALL` session reset** against the caller's same monotonic deadline,
checking expiry both before attempting acquisition and before releasing the
lease to its caller. Expiration returns the slot safely through the normal
lease destructor, without lending a potentially poisoned transaction.
Existing `acquire()` callers retain their compatibility semantics.

All three native canonical endpoints now use that overload with the already
computed transaction deadline; subsequent SQL statements continue to use
the same absolute deadline. An offline coroutine test repeatedly requests
an already-expired lease against a pool with one slot and a long configured
timeout, asserting immediate rejection and intact configured capacity.
The static acceptance gate inventories this pool and requires each bounded
acquisition step.

This is **not** proof of end-to-end cancellation under slow DNS/TCP, full
pool saturation or PostgreSQL lock contention. The temporary real-SQL
fault-injection tests are still required, and libpq DNS resolution may be
blocking on some supported systems. The production route remains unchanged.


#### Build evidence status for deadline-aware pool (2026-11-01)

The targeted GCC 16.2 C++26 build for
`openproof_postgres_async_canonical_tests` was **not completed** at
this checkpoint. Recompiling the shared `async_pool` dependency forced
additional module work; after several minutes without new Ninja output
and degraded server command responsiveness, its managed build process
was explicitly stopped with SIGTERM. Do not interpret the previously
built test executable or static source checks as validation of these
newly edited C++ files.

The source acceptance gate and independent tenant-neutrality audit pass
for the added pool adapter; 36 unrelated blocking findings still remain.
The new C++ target must compile, link and pass its offline cases before
the deadline-aware pool phase is approved. A disposable PostgreSQL
fault-injection run must additionally prove queue saturation, connect/
reset deadlines, cancellation and pooled-slot recovery.


#### Verified targeted GCC16 deadline build and pool-permit recovery (2026-11-01)

The previously interrupted `openproof_postgres_async_canonical_tests`
target was rebuilt from the current `bd3e58a` source under GCC 16.2.
Both edited native C++ implementation units, `async_pool.cpp` and
`coroutine_canonical_finalizer.cpp`, compiled and linked successfully.
The test executable compiled and linked, and **five offline CTest cases
passed; one opt-in disposable PostgreSQL integration case was skipped**.
The independent protocol-neutrality checker also passed.

The expired-deadline pool test was strengthened after reviewing its
original capacity assertion. `capacity()` only reports the configured
limit; it cannot prove a permit was returned. The test now makes three
acquisitions with already-expired deadlines and then performs **two
sequential acquisitions** with deliberately malformed libpq connection
parameters. Both must reach the physical libpq connection attempt and
fail there, rather than timing out waiting on the pool's single channel
slot. This validates real permit recycling in the local failure path.
It does not replace the still-pending real-PostgreSQL concurrency and
disposable-cluster fault-injection suite.

The existing `TrustedAsyncAuth` (11 cases) and `NativeWeb3` (6 cases)
CTest suites passed (17/17). An independent attempt to build the
previously unbuilt native Web3 HTTP test target revealed a 116-step
module-dependency rebuild; this command was cancelled promptly at step
15 rather than allowing an expensive build. Its HTTP test target therefore
remains **unbuilt and unverified**. Production deployment and release
approval remain blocked.


#### PostgreSQL lease fault-injection and fractional deadline (2026-11-01)

Native PostgreSQL pool admission now **refuses an operation with less than
one whole millisecond left** instead of rounding it *up* to a fresh 1 ms
connect or query timeout. This is intentionally conservative: millisecond
libpq adapter interfaces cannot preserve a shorter remaining budget. The
offline pool test checks three 100-microsecond deadlines, then verifies
that two deliberate libpq connection failures still acquire and return
the sole pool permit. The coroutine source gate now requires this refusal.

Two new **explicitly disposable PostgreSQL-only** cases were added:

- `RealDatabaseTimeoutDropsPoisonedConnection`: obtain the backend PID,
  run a read-only `pg_sleep(0.4)` with a 25 ms query deadline, require a
  non-reusable lease, and check that the next checkout returns a *different*
  healthy backend connection without leaking the single pool permit.
- `RealDatabaseRecycledLeaseResetsSession`: set a custom
  `application_name` outside any transaction, return the reusable lease,
  and require the next checkout to have cleared it using `DISCARD ALL`.

Neither test has been permitted to connect to the production PostgreSQL
service. Like the earlier canonical SQL cases, they only run with the
private-socket `OPENPROOF_TEST_POSTGRES_DOMAIN` and explicit ephemeral
database acknowledgement; absent that opt-in they correctly **skip**.
These scenarios extend test coverage, not dynamic acceptance evidence.

#### Gateway upstream compatibility transport deduplication (2026-11-02)

Previously the gateway used two independent upstream network clients:
`BeastProxyTransport::sendAsync` used coroutine DNS, TCP, TLS and HTTP,
but the legacy `ProxyTransport::send` duplicated these operations using
synchronous socket calls. The duplicate implementation has now been
removed from `src/gateway/http.cpp`. Legacy `send` uses the same
`sendAsync` coroutine through a private Asio `io_context` driven on
the existing synchronous caller's thread; this preserves the legacy
transport-neutral API while eliminating the duplicate blocking network
operations. The native gateway route still directly `co_await`s
`sendAsync` without a compatibility fallback.

**Important limitation:** the legacy facade still waits on its
synchronous calling thread and is not a nonblocking handler; it must
continue running on a bounded handler worker until fully replaced.
Focused gateway tests cover the facade's HTTP loopback round trip
and its upstream deadline against a delayed response. The source
acceptance gate checks that the compatibility facade actually invokes
the coroutine client. Removing the five direct synchronous network
primitives reduces the *source* migration gate from 36 to 31 findings,
but compile/tests, real SQL integration, protocol acceptance and
benchmarks remain separate release blockers.

**Build evidence for this checkpoint:** Two attempts to compile
`openproof_gateway_http_tests` were deliberately interrupted after
the cache revealed a broad C++ Modules dependency rebuild (the second
reported 51 Ninja steps). The server was also contending with an
independent CPU-intensive process. The new Gateway C++ change and its
two new loopback tests are therefore **NOT YET BUILD- OR RUNTIME-VERIFIED**.
The source gate and provider-neutrality checker pass, but this is not
sufficient for merge, release, deployment or coroutine migration
acceptance. Rebuild and execute `FocusedGateway.*` in an isolated,
appropriately provisioned runner before accepting this area.

#### Provider legacy-network deduplication (2026-11-02)

GitHub OAuth, OIDC federation, X OAuth 1.0a and Web3 wallet/Farcaster
RPC previously duplicated synchronous resolver, TCP, TLS handshake and HTTP
read/write inside their compatibility APIs. Each now invokes its already
existing `httpsRequestAsync` or `rpcAsync` helper using `asio::co_spawn`
and a caller-local `io_context`, rather than its own blocking socket client.
The native authentication path continues to await the same shared
`AsyncHttpsClient` directly. Legacy methods preserve their synchronous
return contract and are **not safe to dispatch on the network reactor**;
the native provider methods remain the nonblocking entry points.

The compatibility bridges retain provider-configured CA bundles and
response bounds. The shared HTTPS client provides a common absolute
deadline, host verification, no redirect following and public-address
DNS policy. This intentionally makes the legacy outbound path more
restrictive against private/special-use DNS answers; integrations that
previously depended on private endpoints must be reviewed, not silently
granted SSRF policy exceptions. The X bridge admits only the POST method
used by both OAuth 1.0a exchanges.

The source gate now requires `co_spawn` bridging for these four providers,
and `scripts/test-coroutine-provider-transports.mjs` asserts that each
legacy bridge invokes the bounded native client and contains no direct
blocking DNS, TLS or Beast I/O. Four source-level test cases pass.
This changes the static migration count from 31 to 15 blocking findings.

**Acceptance limit:** these C++ provider changes have not yet been compiled
or executed against real external OAuth/RPC endpoints. Source-level tests
and the migration gate alone do not establish ABI compatibility, provider
response correctness, OAuth signature equivalence, TLS/security behavior,
or performance gains. All focused provider tests and a comparative
throughput/latency benchmark must pass before merging or release.

#### Follow-up GCC 16.2 provider build evidence (2026-11-02)

The previously source-only provider transport refactor in commit
`cfe42e1` has now compiled and linked successfully, including the
updated provider module implementation and independent test executable
for **each** of: X OAuth 1.0a, GitHub OAuth, OIDC federation and Web3
wallet/Farcaster. Each target was compiled at `-j 1` on the isolated
development checkout, never against the running production process.

`ctest -R '^(NativeGitHub|NativeOIDC|NativeX|NativeWeb3)\\.'`
reported **16/16 passed, 0 failed, 0 skipped**. The four provider
source invariants passed, and the protocol-neutrality script reported
the runtime and schema as provider- and tenant-neutral.

These tests exercise invalid/forged native authentication paths and
coroutine dispatch. They do **not** perform real external OAuth exchanges
or comparative latency/throughput benchmarks. Legacy facade behavior
with real TLS endpoints still requires staging/E2E verification. The
repository migration gate remains NOT_APPROVED due to unrelated blocking
storage, LDAP and HTTP API paths.

#### Gateway Boost.Asio co_spawn result-type compatibility (2026-11-02)

A targeted GCC16.2 build of `openproof_gateway_http` compiled its
core dependencies and module interfaces, then revealed an actual
compile-time failure in the new synchronous-to-coroutine bridge:
Boost.Asio 1.88's `co_spawn(..., use_future)` internally
default-constructs the awaitable's completion value on an exception
path; `foundation::Result<HttpResponse>` is a `std::expected` whose
`HttpResponse` is not default-constructible.

The bridge now uses a dedicated `sendResultAsync` coroutine returning
`std::optional<foundation::Result<HttpResponse>>`, whose outer
`optional` can be default-constructed without fabricating an HTTP
response. This method owns its request arguments across suspension,
then awaits the original `sendAsync`. The compatibility facade
unwraps the optional only after `co_spawn` completion; an empty
completion throws and is redacted as an Unavailable upstream failure.

A second targeted build completed module scanning and reached the
single GCC16 `http.cpp` implementation TU, but remained CPU-bound
after five minutes; the managed build was explicitly stopped. The
**corrected gateway C++ source and new HTTP loopback tests are still
uncompiled/unexecuted**. Keep the Gateway phase release-blocked until
they compile/link and the full `FocusedGateway` regression suite runs.
The source gate's five fewer findings are a static result, not proof
of runtime acceptance.

#### Enterprise LDAP unbind cleanup (2026-11-02)

The LDAP connection RAII deleter now uses `ldap_unbind_ext` in place
of `ldap_unbind_ext_s`. LDAP Unbind does not have an application-level
response, so the non-`_s` OpenLDAP operation avoids the synchronous
unbind API during connection destruction. The installed OpenLDAP
headers explicitly declare both forms. The modified
`openproof_provider_enterprise` target compiled and linked under
GCC 16.2.

This removes one synchronous-shutdown source finding, reducing the
static migration count from 15 to 14. It **does not** make Enterprise
LDAP coroutine-native: `ldap_sasl_bind_s` and `ldap_search_ext_s`
still block, and there is no end-to-end coroutine completion method in
the Enterprise LDAP provider. These remain mandatory native-library
I/O migration and integration-test work, including asynchronous
LDAPS connection establishment, TLS peer verification, polling,
cancellation, credentials lifetime and result parsing.

#### Strict coroutine acceptance: synchronous bridge accounting (2026-11-02)

A follow-up audit found the source migration scanner was still too
permissive: removing direct blocking DNS, TLS and HTTP functions made
the Gateway and four provider files appear PASS, although each of their
legacy compatibility facades still calls `io_context::run()` and
therefore **blocks the caller's thread**. The shared native transport
eliminates duplicated synchronous network implementations and strengthens
DNS/TLS policy, but cannot make the enclosing legacy interface a
coroutine without changing its caller and return contract.

The acceptance gate now explicitly flags the private `context.run()`
in Gateway's legacy `send` and `io.run()` in GitHub, OIDC, X and Web3
legacy OAuth/RPC adapters. It still separately verifies that the
native transport and `co_spawn` delegation are present, so it cannot be
made green by reintroducing blocking socket calls. This **reclassifies
five previously hidden legacy-interface blockers**: the current strict
gate reports **19 findings**, rather than the earlier 14. The count
change reflects a more complete audit, not a regression of the
four successful provider builds or the asynchronous network clients.

Full approval requires retiring or replacing synchronous calling paths,
not merely wrapping them in an isolated Asio event loop. The normal
native entry points and their 16 targeted passing C++ tests remain valid;
production wiring, real-service E2E, SQL integration, and comparative
benchmarks are still required.

#### Fail-closed native session listener composition (2026-11-03)

The PostgreSQL coroutine-session listener previously assumed its fallback
handler's native capability remained enabled, and directly awaited that
handler even if the downstream `nativeEnabled()` capability was disabled.
The listener stack now refuses construction with a disabled fallback.
For live requests it rechecks the capability before dispatch, returns a
sanitized HTTP 503 (with `no-store`/nosniff), and never invokes the
downstream synchronous `handle()` implementation or its disabled coroutine.

Two loopback C++ regressions have been added: rejecting disabled fallback
at composition, and rejecting a fallback disabled after listener startup,
with counters verifying neither synchronous nor async fallback ran.
The strict migration inventory now names the listener implementation and
requires both guards and explicit awaitable forwarding. A two-case
source-only regression script passes.

**C++ acceptance remains open:** a targeted build of
`openproof_postgres_async_listener` revealed **208** dependent GCC16 C++
module steps, and the managed build was cancelled immediately rather than
saturating the production host. No modified listener or new C++ test binary
has been compiled or executed in this checkpoint. The separately attempted
Gateway target likewise stalled on the heavyweight `http.cpp` translation
unit and was cancelled without a passing build. No CI, release, or deployment
was triggered.

#### Explicit native HTTP dispatch opt-in (2026-11-03)

The `CoroutineHttpHandler` capability previously returned `true`
by default, even for newly constructed handlers whose native storage,
provider and session dependencies had never been declared ready. This
contradicted the interface's explicit opt-in contract and risked
dispatching a merely coroutine-shaped handler when its downstream
capabilities were missing.

The default is now **`nativeEnabled() == false`**. The intended
`CoroutineGatewayAdapter` and already-validated, fail-closed
`CoroutineSessionListenerAdapter` explicitly opt in. Web3 retains its
existing conditional opt-in requiring both native session issuance and
trusted canonical completion; the Metrics adapter still propagates its
downstream capability. Three existing intentionally native Gateway test
handlers and the enabled Web3 test fallback now declare their capability
explicitly. A new real-HTTP loopback regression confirms an unconfigured
CoroutineHttpHandler is dispatched through its synchronous compatibility
handler and its `handleAsync` method is not invoked.

Three new source-contract checks pass and the coroutine acceptance
inventory checks the default-off contract plus explicit production
capabilities. **Native C++ runtime evidence is still outstanding.**
A minimal attempt to compile just the Gateway interface object
triggered CMake module fingerprint invalidation and an **89-step**
dependency rebuild; it was cancelled before consuming more server
resources. Previously built test binaries cannot validate changed
module interfaces. This checkpoint is **NOT APPROVED** for deployment.

#### Lexically grounded static coroutine inventory (2026-11-03)

The source pre-gate now removes C++ comments, character literals,
ordinary strings and raw string literals from its blocking-I/O scan and
`co_await` occurrence count, while retaining source offsets and line
numbers. It no longer accepts a claimed coroutine implementation merely
because `co_await` appears in a comment, SQL literal or diagnostic
string. The broad inventory also ignores strings containing innocent
names like `PQexec`. C++ digit separators and escaped literals have
dedicated regression coverage. Four lexical-scanner tests passed.

The scanner is **not** a C++ parser: macro expansion, preprocessor
branches, dynamically dispatched synchronous calls, external library
implementation details, full type semantics and runtime behavior require
the C++ compiler and dynamic regression suites. Existing SQL security
invariants are checked against their SQL string literals separately.
The strict source migration status remains `NOT_APPROVED`, with 19
known findings after lexical filtering. This is measurement hardening,
not a reduction in unfinished migration work.

#### Native libpq hostname resolution and deadline propagation (2026-11-03)

The native `AsyncConnection::connect` previously called
`PQconnectStart` directly; although subsequent libpq connect polling
is socket-driven, the initial libpq hostname resolution can block the
calling Asio executor before the first suspension. For a single explicit
DNS host without an explicit `hostaddr`, the adapter now parses
libpq keyword/URI connection options, resolves the DNS name via
`asio::ip::tcp::resolver::async_resolve` under the original absolute
connection deadline, and passes the pinned IPv4/IPv6 addresses to
`PQconnectStartParams`. It preserves the original TLS hostname in
`host` for authentication/verify-full and repeats it for each address
to maintain libpq multi-address failover semantics. The remaining
`PQconnectPoll` and socket readiness waits share that deadline.

Parsed password options and the original DSN are wiped on every exit
path and disposed of before libpq socket polling; C library internal
copies are explicitly not claimed to be erased. Explicit `hostaddr`,
Unix sockets, numeric hosts and fully pinned hostaddr lists use
libpq's original path. Partial hostaddr lists and inherited PGHOST
hostname defaults are now resolved via Asio (see following test records);
PGSERVICE/service-file overrides require separate integration coverage.

GCC 16.2 compiled and linked the modified `openproof_postgres_async_io`
library with `-Werror` unchanged. A narrowly scoped `-fno-inline`
option for its `async_connection.cpp` translation unit avoids a
confirmed GCC16/Boost.Asio aligned coroutine-frame allocator false
positive, consistent with existing source-local workarounds. The new
standalone loopback-only `openproof_postgres_async_dns_tests` executable
compiled/linked; **4/4 tests passed**, exercising hostname keyword
conninfo, `postgresql://` URI, explicit numeric hostaddr and malformed
conninfo without accessing any production database. The strict source
gate now includes the native DNS boundary.

This does not verify a successful TLS PostgreSQL session, external DNS
failure modes, all multi-host cases, Unix socket disposable canonical
SQL tests, or an end-to-end C++26 coroutine migration. Production
wiring and comparative benchmarks remain separate release blockers.

#### Multi-host and HA-aware PostgreSQL DNS completion (2026-11-03)

The Asio-based native libpq connector now handles **explicit comma-separated
PostgreSQL host lists**, including URI authority lists and both common and
per-host ports. Each hostname resolves under the same absolute deadline.
The expanded `host`, `hostaddr` and `port` options maintain the original
host-to-address TLS verification association and port pairing. A single
hostname's multiple A/AAAA addresses are all retained for libpq failover.
An unresolvable HA hostname is skipped without reintroducing synchronous
DNS; no usable addresses or mismatched port-list sizes fail closed.
The expanded address list is capped at 64 candidates to prevent unbounded
memory and connection attempts.

The modified native libpq library and standalone DNS test binary both
compiled and linked under GCC 16.2 with `-Werror` intact. The targeted
`NativePgDns` suite now reports **8/8 passed, 0 failed**, testing
keyword/value and URI multi-host parsing, single and per-host ports,
malformed port count, explicit hostaddr, and negative loopback connectivity.
These tests do not establish successful TLS authentication against a
real PostgreSQL server, nor do they test every mixed Unix-socket and
environment-configured hostaddr option. The strict source gate tracks
native DNS enumeration, port pairing and no-host failure.

The legacy production PostgreSQL pool remains synchronous, and the
complete protocol still has separate PostgreSQL/LDAP/HTTP migration
blockers. **No acceptance or deployment approval follows.**

#### Mixed hostaddr / Unix-socket failover (2026-11-03)

The native resolver also handles partially pinned `hostaddr` host lists.
It trusts non-empty pinned IP entries, resolves only the corresponding
missing hostname entries on Asio, and preserves Unix-socket directory
slots in mixed HA lists. The original host-to-port and TLS-hostname
associations remain intact. This closes the explicit partial-hostaddr
DNS fallback left in the previous checkpoint.

Three additional **loopback-only** C++ tests were added for mixed
pinned/unpinned hosts, a pinned first hostname that is deliberately
unresolvable through DNS, and mixed Unix-socket/hostname failover.
GCC 16.2 compiled and linked the changed native libpq library and
test executable successfully. The targeted DNS suite now reports
**11/11 passed**. The existing native connection/pool/session suite
was separately rebuilt and ran 34 registered tests, of which 11 ran
and passed while 23 SQL cases skipped due to absence of an acknowledged
disposable PostgreSQL instance. No test accessed the live database.

The release gate still counts 19 known blocking findings. Native
environment-dependent hostname defaults, legacy synchronous storage,
enterprise LDAP and HTTP API paths, successful live TLS/database HA,
and comparative benchmarks remain outstanding.

#### libpq inherited DNS host and port defaults (2026-11-03)

The native libpq coroutine connector now explicitly reads the
`PGHOST`, `PGHOSTADDR` and `PGPORT` environment defaults when a DSN
does not specify those options. Environment values are copied before
any coroutine suspension. Unpinned inherited hostnames resolve via
Asio under the original connection deadline; inherited multi-host
and multi-port lists preserve their HA pairing, while inherited pinned
hostaddr values bypass DNS. The expanded libpq parameters explicitly
override environment-based host/port selection after resolution, so
libpq does not silently restart a synchronous hostname lookup.

Three loopback-only regression cases temporarily set and restore these
environment variables within the test process. The modified
`openproof_postgres_async_io` library and independent DNS test binary
compiled and linked successfully under GCC 16.2. **14/14 NativePgDns
tests passed, 0 failed**, with no real database connections or
production environment changes.

This does not prove the behavior of PostgreSQL PGSERVICE files,
kerberos/GSS negotiation, live TLS HA failover or the full legacy
repository migration. Full coroutine acceptance is still NOT_APPROVED.

#### DNS cancellation is not a high-availability failover event (2026-11-03)

After each native Asio PostgreSQL hostname lookup, an expired absolute
deadline or Asio `operation_aborted`/`timed_out` result now throws
immediately. Only ordinary DNS resolution failures skip to the next
configured host. A cancelled request must not trigger further outbound
connections, even when the DSN lists multiple hosts; no synchronous
libpq hostname-resolution fallback is permitted. The strict coroutine
source gate checks that cancelled DNS is handled explicitly.

The changed native libpq library and the standalone DNS executable both
recompiled and linked with GCC 16.2. The `NativePgDns` and
`NativePostgres` suites reported no failures; tests requiring a real
acknowledged disposable database skipped, so this is not successful
HA/TLS SQL integration evidence. A live cancellation-fault-injection
test remains a separate acceptance requirement.

#### Opt-in native first-party authentication HTTP and atomic session replacement (2026-11-03)

The first-party `AuthenticationHttpApi` now implements the coroutine
HTTP handler ABI while retaining its existing synchronous compatibility
entry point for the active production composition. Native dispatch is
explicitly disabled until an asynchronous session issuer is injected
**and** `AuthenticationService::nativeProviderAuthenticationEnabled()`
confirms all of the following at runtime: the named registered
provider implements the provider-neutral coroutine authentication SPI,
the transaction store implements the native coroutine transaction SPI,
a canonical identity finalizer exists, and an operator trust policy
allows that provider. This check is exception-safe and fails closed.
The currently synchronous local provider cannot accidentally become a
native reactor handler. Furthermore, Gateway's native capability is
handler-wide, not route-specific: `kAllAuthRoutesNative` is deliberately
hard-disabled until session rotation, logout and recovery-code routes
are fully asynchronous. Even injecting a replacing session issuer
cannot silently turn the entire first-party authentication API on.

The staged native POST `/auth/login` route validates the original
subject/rate-limit/binding requirements and awaits `beginAsync` to
persist the one-time challenge. It must not be enabled until every
exposed /auth endpoint has native persistence and passes end-to-end
runtime tests. The native `/auth/mfa/verify` route validates its existing
cookie-bound proof, awaits `completeAsync`, then awaits a new
optional provider-neutral `CoroutineReplacingSessionIssuer::issueReplacingAsync` port.
The native PostgreSQL session service implements that port using its
existing SQL-atomic session issuance/replacement operation. This
preserves the browser re-login invariant that the old bearer cannot be
replaced by a second active grant through a non-atomic revoke/insert.
The issuer's bearer is checked before being written to a Set-Cookie
response. Unsupported synchronous rotate/logout/recovery-code routes
fail closed on the native executor and do not call the legacy session
repository or fallback. Requests outside `/auth` only pass through a
fallback explicitly advertising a native HTTP capability.

The subject-binding preauth cookie reader also now accepts a
**512-byte base64url encoding** rather than incorrectly limiting that
cookie to 128 bytes, which could make the previously allowed 320-byte
username unverifiable. Other credential cookie bounds remain 128 bytes.
An end-to-end legacy HTTP test using a 180-byte valid subject (which
produces a subject cookie longer than 128 bytes) was added and awaits
compilation and execution alongside the native HTTP changes.

Six source-contract tests pass for capability gating, native forwarding,
async login, atomic async verification, independent session SPI
implementation, and the extended subject cookie bound. The atomic
replacement capability is a distinct derived interface, **not a new
pure virtual on the existing CoroutineSessionIssuer ABI**; pre-existing
wallet/Web3 issuer implementations remain unchanged.

**C++ validation is explicitly NOT DONE:** the targeted
`openproof_authentication_http` build required a 228-step GCC16 module
rebuild because both public authentication and session interface
fingerprints changed. It was stopped after 21 early dependency steps,
before the new HTTP C++ units compiled. These additions must not be
deployed, merged, or treated as a completed Native Auth HTTP migration
until an isolated build and real transport/session regression pass.
The strict gate intentionally continues reporting this area as blocking:
legacy synchronous login, verification, session rotation/logout, and
recovery-code issuance still exist, and the Native local-account
provider and session-only endpoints are not fully migrated.

#### Native libpq service-file indirection is rejected until safe resolution (2026-11-03)

A targeted regression exposed a correctness hole in the previous DNS
work: `PQconninfoParse` does **not** expand `service=...` / `PGSERVICE`
service-file host and port options. The previous `PQconnectStart` path
could therefore resolve a service-sourced hostname synchronously on
the native Asio reactor despite our explicit DSN/PGHOST resolver. The
native connector now checks both explicit service options and inherited
`PGSERVICE` and **fails closed before starting libpq networking** with
a sanitized exception. The active synchronous application/production
configuration is not modified. Native service-file support is blocked
until all effective connection options can be expanded and validated
without synchronous DNS, and successful TLS/HA behavior is tested.

Two loopback-only tests create an isolated temporary service file and
use scoped test-process environment variables, verify that libpq's
`PQconninfoParse` leaves service-sourced host/port unavailable, and
assert that both explicit and inherited service selection are rejected
with the expected error rather than attempting a connection. The
modified GCC16.2 native libpq library and executable compiled and
linked; **16/16 NativePgDns tests passed** after this correction.
The strict migration source gate now checks these fail-closed guards.
No database server, Production settings, or CI pipeline was touched.

#### Request-scoped native HTTP dispatch (2026-11-03)

The Beast HTTP listener now asks each opt-in `CoroutineHttpHandler`
`nativeEnabledFor(const HttpRequest&)` when dispatching a request, rather
than making a single native-versus-legacy decision for the whole handler.
The backward-compatible default defers to the existing `nativeEnabled()`
flag. Handlers with all routes ready therefore keep their previous behavior,
while handlers with mixed readiness may declare exactly which requests have
fully asynchronous dependency chains.

The first-party auth handler selects native `POST /auth/login` and
`POST /auth/mfa/verify` only if the provider-neutral coroutine transaction
store, registered native provider, canonical finalizer and atomic replacing
session issuer are all available. Existing rotate/logout/recovery-code
routes remain on the bounded compatibility workers. Web3 selects native
`POST /auth/web3/start` and `POST /auth/web3/complete` only when native
authentication and session capabilities are injected; its connection and
browser-handoff routes retain their original compatibility behavior.
Non-auth requests may chain to a downstream native handler only when
the downstream handler independently accepts that same request.

The metrics middleware keeps `/metrics` on the original authentication
facade while forwarding non-metrics request-specific native readiness
through the middleware. The whole-handler Web3 capability remains false
to avoid pretending the entire HTTP API has migrated.

A new Beast loopback C++ integration test exercises a single handler
serving one coroutine route and one synchronous compatibility route.
Additional Web3 test assertions cover route-specific availability.
Nineteen source-only invariant tests passed; the migration gate remains
NOT_APPROVED with existing synchronous storage, LDAP, OAuth, account,
administration, HTTP compatibility and provider facades. **This C++ module
change has not yet been compiled or run through the new Beast test**:
a previous attempt to rebuild the authentication module involved 228
module steps and was deliberately stopped. No release or production
deployment is authorized on this source-level evidence.

#### Native listener respects request-scoped downstream capability (2026-11-03)

After adding `nativeEnabledFor(request)` to the Gateway, a composing
listener still checked only the downstream handler's global
`nativeEnabled()` flag. That was insufficient: a partially migrated
fallback could advertise overall native support while declaring an
individual route unsuitable for its awaitable entry point. The
PostgreSQL session listener now **fails closed** unless *both* the
global and request-specific downstream capabilities are enabled before
calling `fallback.handleAsync`. Session routes continue using the
native PostgreSQL coroutine service; non-session routes never invoke
a blocked downstream coroutine or the synchronous fallback.

A new loopback C++ regression disables only `/disabled/native`
while keeping `/other/api` enabled. It checks that the disabled
route yields a sanitized, uncached 503 without calling either fallback,
while the enabled route still receives the normal native response.
The static coverage gate and its source-boundary test now require this
guard; 19 source-only tests pass. The newly added socket test remains
**uncompiled and unexecuted** until an isolated, bounded C++ module
build can run. Migration approval and Production deployment remain
blocked.

#### Hybrid session-listener composition with explicitly bounded compatibility (2026-11-03)

The PostgreSQL session listener previously required its entire downstream
handler to report `nativeEnabled()==true`. That prevented composition
with the new request-selective Authentication/Web3 HTTP handlers: their
whole-handler capability is deliberately disabled while some routes are
still synchronous. The listener stack now exposes an **explicit optional**
`allowCompatibilityFallback` constructor flag, defaulting to `false`.

With the default flag, the original fail-closed behavior is unchanged:
a globally disabled fallback cannot be composed; any subsequently
disabled request-specific fallback is rejected by the native callback
with an uncached 503. With the explicit hybrid opt-in, the listener's
`nativeEnabledFor(request)` delegates to the downstream handler for
non-session paths, and its synchronous `handle()` forwards those
non-native requests to the downstream compatibility handler on the
**bounded Beast handler pool**, not on the socket reactor. The shared
`CoroutineSessionHttpHandler::isSessionRoute` predicate prevents
`/auth/session/rotate`, `/auth/logout`, and `/auth/logout-all`
from reaching any synchronous fallback: these routes always take the
native session path, even in hybrid mode.

Two additional loopback C++ regressions verify that an explicitly
hybrid listener selects a synchronous non-session fallback, continues
native delivery for an enabled non-session route, and keeps session
mutation routes native; one case also composes a downstream handler
without whole-handler native readiness. Source tests require both the
default rejection guard and the explicitly authorized hybrid route,
including the identical route predicate for transport and session
application. **19/19 source tests passed** and the strict migration
inventory continues to flag the unresolved synchronous provider, LDAP,
legacy storage, and API boundaries. The changed listener C++ unit and
new loopback tests have **not** been compiled; C++/SQL/HTTP acceptance
is still outstanding. The operator's Production wiring has not changed.

#### Strict acceptance clarification: optional hybrid routes are still blocking (2026-11-03)

The request-selective PostgreSQL session listener is safe to compose
in explicitly authorized compatibility mode, but its delegated
`m_fallback->handle()` still consumes a bounded worker thread. This is
not equivalent to end-to-end coroutine-native service completion.
The static migration gate now counts that explicit synchronous call
as an unresolved finding even though the listener's session routes
remain fully native. The overall strict inventory rises from **19 to
20 findings** by exposing this previously uncounted compatibility
operation; no completed native capability was regressed.

Approval requires either retiring the legacy adapter on every route
or replacing it with a genuinely nonblocking native implementation and
passing the isolation, replay, cancellation and performance suites.
Keeping the compatibility path opt-in protects existing deployments
without falsely certifying complete migration.

#### Hybrid session-route parity is now an audited invariant (2026-11-03)

An additional hybrid socket regression covers anonymous `POST /auth/logout`
and `POST /auth/logout-all` alongside the existing rotation test.
Both logout routes must return HTTP 204 with the clearing session cookie
without incrementing the synchronous fallback's invocation counter.
This prevents an otherwise subtle compatibility-dispatch regression
where the native session HTTP application knows a route but the outer
transport incorrectly sends it to a legacy repository.

The source acceptance gate now reads the single shared
`CoroutineSessionHttpHandler::isSessionRoute` predicate and requires
**all three** sensitive mutation routes; the dedicated boundary test
requires their coverage in the hybrid socket test. Source tests:
**19/19 passed**. The new C++ socket assertions have not yet been built,
so runtime acceptance remains open. No deployment or release occurred.

#### Direct coroutine middleware capability enforcement (2026-11-04)

A focused audit found that `CoroutineMetricsAdapter::handleAsync`
still directly invoked the synchronous authenticated metrics facade
on `/metrics`, despite the Beast request dispatcher normally routing
that path to the bounded synchronous handler through
`nativeEnabledFor(request)==false`. A direct async entry (for example
through another adapter) could therefore block the coroutine execution
context or bypass the intended per-request readiness check.

The async middleware now **fails closed** with sanitized HTTP 503,
`cache-control: no-store` and `x-content-type-options: nosniff`
for either `/metrics` or any request whose downstream handler does
not advertise request-specific native readiness. It never calls
`m_metricsFacade->handle` or the blocked downstream `handleAsync`
on these paths. The regular Beast `/metrics` route is unchanged:
its authenticated metrics facade still runs on the bounded
compatibility worker, preserving existing access controls and response.

A new direct-`handleAsync` C++ regression covers both denied routes,
requires no synchronous/asynchronous fallback invocation, and checks
that no telemetry payload is returned. Existing socket tests still
cover authorized and unauthorized metrics on the normal HTTP path.
The strict source gate now checks this direct-call boundary, and a
new source-level test covers the same invariant.

Two further (uncompiled) PostgreSQL hybrid loopback regressions check:
(1) per-request native success even when the fallback's *global*
native capability is disabled, and (2) revocation between outer
dispatch and inner native callback causing a sanitized 503, without
executing either fallback. **20/20 source-contract tests pass**.
The changed heavy Gateway translation unit and new C++ tests are
not yet compiled/executed; this checkpoint is NOT an integration,
performance, release or deployment approval. The strict repository
migration inventory continues to report 20 blocking findings.

#### Exception-safe ownership transfer of native libpq readiness descriptors (2026-11-04)

The native `AsyncConnection::waitForSocket` formerly duplicated the
libpq-owned socket with `dup` before constructing an Asio
`posix::stream_descriptor`. If Asio descriptor construction threw
while allocating its service/executor state, the duplicated descriptor
had no RAII owner and could leak. The wrapper is now constructed
**before** `dup`. The duplicate is subsequently transferred using
Asio's `assign(fd, error_code)` overload. A failed adoption explicitly
closes only the duplicate and throws a sanitized error; successful
adoption leaves ownership with the Asio descriptor, whose destructor
closes it on normal completion, timeout, cancellation, or exception.
The original libpq fd remains owned solely by libpq.

The change preserves the existing absolute deadline and scoped
`cancel_after` readiness waits. Three new source-level regression
checks cover construction order, failed-adoption cleanup, and deadline
invariants. The source acceptance gate also requires explicit ownership
transfer and cleanup. **23/23 source-contract tests passed** together
with protocol-neutrality verification; the strict coroutine migration
gate remains NOT_APPROVED.

The target-local GCC16 compilation and native `NativePgDns` runtime
regression for this change were **not run**: the Remote Operations
managed process-session capacity was occupied by other unrelated
workloads, and interrupting those workloads or launching an
uncontrolled build was not authorized. Do not treat this as compiled
or runtime-accepted evidence, and do not deploy it to Production.

#### Native libpq socket ownership and stalled TCP deadline — compiled verification (2026-11-04)

The previously uncompiled socket-descriptor ownership fix (`a12b289`)
is now **compiled and linked under GCC 16.2** in the isolated
`openproof_postgres_async_io` target and the dedicated
`openproof_postgres_async_dns_tests` binary, with the project's
warnings-as-errors policy intact. The targeted 14-step incremental
build completed successfully. All 16 pre-existing NativePgDns tests
passed after this change.

Two new Linux-loopback C++ regressions extend the runtime evidence:

* `FailedNativeConnectionsDoNotLeakSocketDescriptors` repeats twelve
  explicitly pinned loopback connection failures, then compares the
  process's `/proc/self/fd` descriptor count (skipping on operating
  systems without this interface). The test passed.
* `StalledLoopbackDatabaseHonorsConnectDeadline` creates a short-lived
  in-process TCP acceptor on `127.0.0.1` with an ephemeral port. It
  intentionally accepts a client but never responds to the PostgreSQL
  startup negotiation, and verifies that the real libpq/Asio readiness
  wait ends with a timeout under its 250-millisecond deadline, without
  touching any external database. The test passed.

The extended test binary was rebuilt and linked after each source
change; **18/18 NativePgDns tests passed, 0 failed**, in approximately
0.5 seconds of test execution. This closes the earlier compilation
and loopback-runtime evidence gap **for the native libpq connector
and descriptor handling only**. The successful PostgreSQL TLS/SQL
integration suite remains separate, and the 20 overall coroutine
migration blockers are not reduced. No production service, CI
action or release was touched.

#### Legacy enterprise LDAP bind credential hygiene (2026-11-04)

A security-focused pass found that the existing synchronous OpenLDAP
`simpleBind` built an ordinary heap-allocated
`std::string passwordStorage` as the backing storage for the
`berval` sent to `ldap_sasl_bind_s`, then freed that string without
explicitly clearing its plaintext bytes. The method now constructs a
scoped, nonthrowing `PasswordScrub` RAII guard immediately after
making this copy. The destructor overwrites the buffer through a
volatile pointer on success, LDAP rejection, and stack unwinding,
before the allocation is released. The original provider credentials
remain owned by their existing secret-value class.

Two source-level tests verify guard placement, volatile wiping,
and retention of the strict migration blockers for synchronous LDAP
bind/search. This is a credential-memory hygiene fix **only**:
`ldap_sasl_bind_s` and `ldap_search_ext_s` continue to block
caller threads, and the enterprise provider still lacks a true native
coroutine implementation. Do not claim migration completion.

The enterprise C++ translation unit has not been rebuilt after this
edit; the public-module dependency graph currently requires a large
rebuild. Runtime LDAP/TLS/password-memory analysis is still required
before acceptance or deployment. No production LDAP server was used.

#### Stalled PostgreSQL SSLRequest deadline regression (2026-11-04)

The standalone loopback C++ fixture now has a second variant using
`sslmode=require`. It accepts a real TCP connection on an ephemeral
`127.0.0.1` port but intentionally never replies to libpq's initial
PostgreSQL SSLRequest. Its purpose is to verify that the *same*
250-millisecond native connection deadline bounds TLS negotiation,
rather than testing only the plain-text startup variant. The common
fixture retains the earlier plaintext stall test and checks that no
server beyond the in-process loopback acceptor is contacted.

The source-only ownership/transport tests now require this TLS variant.
**Its C++ build and execution are still outstanding**: the managed
remote build-session quota was occupied by unrelated active workloads.
The existing 18/18 successfully executed NativePgDns suite refers
to the prior binary, *without* this newly added TLS case. Do not count
the new case among passing C++ tests until an isolated rebuild and
CTest run succeed. No Production service or external database was
changed.

#### Isolated native PostgreSQL coroutine concurrency benchmark (2026-11-04)

The existing native libpq loopback suite has now compiled and passed
**19/19 tests**, including real stalled non-TLS and TLS pre-negotiation
deadlines. To avoid compiling Boost.Asio-heavy test suites for every
performance experiment, a separate
`openproof_postgres_async_benchmark_tests` target has been added,
configured and given its own lightweight C++ translation unit. The
existing production connector remains optimized with GCC16 `-O2`,
`-Werror`, and the verified native toolchain; the two test-only
translation units compile with `-O0 -g0 -fno-inline` for practical
iteration without suppressing compiler warnings as errors.

The bench sets up an in-process loopback TCP acceptor that holds
connections but never replies to PostgreSQL protocol negotiation. It
measures six **sequential** native coroutine connection deadlines
versus six **concurrent** awaitables on one Asio `io_context`,
with identical 180 ms deadlines and the same production
`AsyncConnection::connect` implementation. It requires all twelve
connections to be accepted and time out, and verifies that overlapping
waits are meaningfully faster than serial waits. Measurements are
printed as `NativePgLoopbackBench` fields for an auditable result.

**Benchmark executable and runtime numbers remain unverified.**
CMake configuration succeeded and the source invariants passed, but
the isolated benchmark translation unit could not be compiled within
the remote direct-command time budget, while managed process-session
capacity was occupied by unrelated workloads. In particular, no
claimed speedup is inferred from code or scheduling theory.
This is only an I/O scheduling microbenchmark, not comparative
production end-to-end throughput or latency for OpenProof.

The strict migration inventory remains NOT_APPROVED with 20 blockers,
including the legacy PostgreSQL storage path and LDAP. Production,
releases and GitHub Actions remain unchanged.

#### Administration HTTP owner authorization and audited implementation path (2026-11-04)

The strict coroutine gate previously labelled
`src/administration/administration.cpp` as the `HTTP administration API`
and treated its absence of `co_await` as the blocker. That file is
pure in-memory administration command validation and has no transport
or persistence operations; requiring a suspension in that pure domain
model would be incorrect. The actual synchronous HTTP entry point is
`src/authentication/http/admin.cpp`. The gate now audits that real
implementation, retains its native-migration finding, and additionally
guards a newly identified access-control vulnerability.

Previously `GET /admin/local-members` required a valid IAL2 session,
but did **not** check that the caller actively held the tenant-scoped
`owner` role, unlike the mutation endpoints backed by owner-authorized
repository transactions. An authenticated non-owner could enumerate
membership and identity metadata. The handler now loads the calling
identity's membership in the configured organization, requires
`Membership::hasRole(Role{"owner"})`, and returns a sanitized 403
before `membersOf()` or `findById()` can reveal any member data.
That predicate also rejects suspended and foreign-organization owners.
Repository errors fail closed.

Two C++ tests were added for missing membership, viewer membership,
suspended owner, foreign-tenant owner and valid active owner; three
source-contract tests passed. **These C++ cases remain uncompiled and
unexecuted**, and production is unchanged. The existing synchronous
membership authorization and enumeration queries are not transactionally
unified; a fully native, single-snapshot, authorization-aware read
repository remains necessary for the final administration migration.
Do not treat this security patch as full coroutine acceptance.
The strict blocker count remains 20, with the administration blocker
now attached to the correct source file.

#### Verified native libpq loopback concurrency benchmark (2026-11-04)

The independent `openproof_postgres_async_benchmark_tests` executable
built and linked successfully with GCC 16.2. Its real TCP loopback
test passed on three consecutive CTest runs:

| Run | Sequential six 180-ms stalled connections | Concurrent six on one io_context |
| --- | --- | --- |
| 1 | 1082 ms | 181 ms |
| 2 | 1083 ms | 181 ms |
| 3 | 1083 ms | 181 ms |

The measured sequential/concurrent wall-clock ratios were approximately
5.98x for this deadline-wait workload. This does **not** benchmark legacy
SQL performance, successful database operations, or entire OpenProof
request latency. The same native libpq `AsyncConnection::connect` code
was used in both conditions, only the scheduling differed.
The 19 existing NativePgDns C++ tests also passed again. These
results are repeatable microbenchmark evidence, not an overall
migration acceptance signal.

#### First native account session HTTP routes (2026-11-04)

A new provider-neutral, optional `CoroutineAccountSessionAdapter` in
`src/account/http/coroutine_session_http.*` implements native
`GET /account/sessions` and `POST /account/sessions/revoke` using
three separately injected awaitable capabilities: authenticate a
session bearer, enumerate sessions for the authenticated identity, and
revoke another session *owned by that same identity*. These callbacks
can be bound to the existing native PostgreSQL session service or
another truly nonblocking repository without importing PostgreSQL
into the Account API.

The adapter retains the existing JSON response structure, session
ID/current-session fields, rate keys, bearer extraction semantics,
strict JSON input bounds, no-store security headers and self-revoke
protection. It exposes `nativeEnabledFor` only for those exact
method/path pairs, reports whole-handler `nativeEnabled()==false`
because other Account routes remain synchronous, and fails closed
when directly invoked asynchronously on a disabled route. Other
non-Account native requests may delegate only to a downstream
`CoroutineHttpHandler` that explicitly advertises their native
capability. A native execution path cannot call the synchronous
`AccountHttpApi`.

Four dedicated C++ test cases cover request-specific dispatch,
session enumeration response parity, bearer validation, malformed
revocation requests, self-revoke refusal and identity-bound revocation.
Three source-contract tests guard the same invariants, and the strict
coroutine gate recognizes the new native component while retaining
the original HTTP Account API blocker. The adapter is opt-in, is
**not** wired to the live listener, and the callback owner must
outlive outstanding coroutine executions.

The module-heavy `openproof_account_async_http` compilation currently
requires **165 incremental GCC16 C++ module steps** in this isolated
worktree. The build was interrupted immediately after that count
was confirmed, respecting the prohibition on expensive broad builds.
Thus the newly added Account C++ tests have **not** compiled or run.
This is partial migration only: Account signup, profile, email, MFA,
connection and other routes still use synchronous services.
The strict release gate remains NOT_APPROVED and no Production
deployment or release occurred.

#### Concrete native PostgreSQL binding for account session HTTP (2026-11-04)

The provider-neutral Account session adapter is now backed by an
**explicit, storage-specific composition factory** named
`makeCoroutinePostgresAccountSessionAdapter`. It binds the adapter's
three awaitable callbacks to the real
`CoroutinePostgresSessionService::authenticate`,
`::list`, and `::revokeOwned` methods. No `io_context::run`,
`PQexec`, synchronous `SessionService`, or thread-offloaded SQL
is involved in this native callback chain. The opt-in bridge is
compiled as a distinct `openproof_postgres_async_account_bridge`
target that links the already independent Account and PostgreSQL
native libraries. The Account HTTP code remains provider-neutral;
no PostgreSQL symbol or configuration is introduced into it.

This is a composition capability, **not** a live deployment: the
production HTTP listener remains wired to its existing synchronous
routes, while the new adapter requires explicit application
construction and lifecycle management. All referenced objects must
outlive their in-flight coroutine operations. Source contract tests
now verify that the binding uses each native method and that CMake
does not couple Account directly to the storage provider.

The CMake configuration succeeds, but the new target still depends
on the broad C++26 module rebuild previously observed for Account
(165 incremental steps); it has not been compiled or executed.
The legacy Account and unrelated HTTP/provider migration blockers
remain open. The strict migration gate remains NOT_APPROVED.

#### Native PostgreSQL owned-session revocation: atomic authorization (2026-11-05)

The native account session service previously implemented
`CoroutinePostgresSessionService::revokeOwned` with two distinct awaited
database operations: `repo.find(id)` to check `identity_id`, followed
by `repo.revoke(id, now)`. This is a check/use gap: the mutation itself
did not enforce ownership, and concurrent identity changes could
invalidate the earlier authorization decision.

The new `AsyncSessionSql::revokeOwned` enforces **both**
`id=$1` and `identity_id=$2` directly in the same parameterized
`UPDATE ... SET state=1, revoked_at_ms=$3 WHERE ... AND state=0
RETURNING id`. A failed update cannot revoke a foreign-identity row.
Its follow-up `SELECT state` is also scoped by both identifiers and
uses only the remaining portion of the original monotonic SQL deadline.
It retains `Revoked`, `AlreadyRevoked`, `NotFound` (including wrong
owner), and `Expired` outcomes without disclosing another identity's
session. The native repository now owns this operation and the service
directly delegates to it; the insecure `find`/unscoped-`revoke`
sequence was removed.

A disposable `pg_temp.sessions` C++ regression exercises wrong-owner
denial, a deliberate owner change before revocation, successful
authorized revocation, idempotent retry, non-disclosure of unknown and
foreign session IDs, and expired-session denial. Three additional
source-level checks enforce atomic SQL ownership and verify the service
and repository no longer reintroduce a preliminary owner lookup.
The strict acceptance gate now explicitly audits this native SQL
boundary, retaining the separate legacy PostgreSQL blocker.

**Evidence:** `openproof_postgres_async_io` built and linked with
the Release GCC 16.2 toolchain. The native PostgreSQL test executable
also built and linked successfully, including the new C++ case. CTest
reported **27 tests without failures: 3 actually passed and 24 skipped**
because `OPENPROOF_TEST_POSTGRES` is not configured on this audit
host. In particular, **the new SQL owner-revocation regression was
SKIPPED**, not passed. Do not count this as PostgreSQL integration
acceptance or an end-to-end migration. The change is not installed
in Production, and the strict global coroutine gate stays
`NOT_APPROVED` with 20 remaining blockers.

The follow-up target-local attempt to compile the C++26 native
`openproof_postgres_async_repository` facade requested **349**
transitive module compilation steps; the run was deliberately stopped
immediately, before heavy rebuilding, to respect the isolated worktree
build-cost policy. The changed C++ repository and session-service
translation units remain *uncompiled*, distinct from the successfully
compiled `openproof_postgres_async_io` SQL implementation and the
native PostgreSQL test executable. The complete C++ ownership
regression remains skipped until a disposable test instance is
configured; do not deploy or mark this boundary approved on the
strength of source tests alone.

#### Fail-closed native account session listing boundary (2026-11-06)

The optional, provider-neutral `CoroutineAccountSessionAdapter` previously
serialized every row returned by its injected async `List(identity)` callback.
If a storage adapter accidentally returned a session belonging to another
identity, this could disclose that session's identifier, provider, timestamps,
and user-agent metadata. The native HTTP adapter now validates **the entire
result set's identity ownership before serializing any row**, and returns a
sanitized unavailable response without partial disclosure if any row fails.
This is a defense-in-depth boundary independent of the storage provider;
the PostgreSQL repository must still enforce its own identity predicate.

Added a native C++ regression that injects an unrelated identity's session
alongside the caller's session and verifies HTTP 503, no session identifiers
or foreign identity in the response, and no synchronous fallback. Added a
source-contract regression for validation-before-serialization. The local
source-contract suite passed **5/5** and relevant native capability,
listener, administration, provider, LDAP, ownership and authentication source
checks passed. The new Account C++ regression was **not built or run** because
this isolated host's C++26 module dependency graph requires a broad rebuild.
An attempt to start a separate, disposable PostgreSQL cluster using
`pg_virtualenv -t` failed at `initdb` with `Could not change user id` under
the remote command sandbox, so no PostgreSQL SQL integration result is
claimed for this checkpoint. The host's `/opt` filesystem was 96% utilized.

The strict coroutine acceptance gate still reports **20 blocking findings**;
this change is **NOT_APPROVED** for release or deployment. The production
service and live database were not modified.

#### Monotonic session activity under reordered coroutine completion (2026-11-07)

Both native AsyncSessionSql and legacy PostgresSessionRepository previously
assigned request-captured timestamps directly to last_seen_at_ms. A request
captured earlier but completed later could decrease durable activity time and
prematurely expire a session. Both token-use and rotation SQL now use
GREATEST(last_seen_at_ms, request_timestamp), retaining atomic digest,
state and expiry predicates. A disposable-PostgreSQL C++ regression exercises
out-of-order use (1800, then 1300), stale rotation (1200) and idle expiry.
The strict migration gate checks both implementations, and the additional
source-contract test suite passed 5/5. The C++ regression remains contingent
on a disposable PostgreSQL execution. No production cutover is authorized.

#### Local disk pressure mitigation (2026-11-07)

The isolated development host improved from 95% (4.5 GiB free) to 89%
(9.2 GiB free). Removed only the verified ignored, idle 4.1 GiB
GenyCaster block-QA CMake build directory and the 680 MiB temporary npm
cache content directory. Source worktrees, all OpenProof build artifacts,
production binaries, live databases and running services were preserved.

#### Target-local compiler and test evidence (2026-11-07)

With disk pressure reduced, a single-worker GCC 16.2 / C++26 build of
openproof_postgres_async_tests completed successfully. It compiled the native
async_session.cpp library implementation and the new C++ stale-clock test,
then linked the test executable (exit 0). GCC emitted its pre-existing
Boost.Asio mismatched-new-delete warning from the test translation unit;
that one test file already has a targeted non-fatal warning exception.

The focused CTest run discovered 10 PostgresAsyncSessionSqlTest cases:
**1 passed; 9 skipped**, including the new stale-clock SQL regression.
An isolated PostgreSQL cluster could not start under the restricted remote
command environment (pg_virtualenv failed to change user ID). No test was
performed against the live PostgreSQL cluster or production credentials.
The synchronous legacy module source was not rebuilt. No C++ E2E acceptance
or release approval follows from this target-local checkpoint.

#### Bounded identity-scoped native session listing (2026-11-07)

The native PostgreSQL session list previously queried every historical session
for a supplied identity with no SQL-side row ceiling. This allowed one account
to induce unbounded result materialization and large JSON responses. The
native AsyncSessionSql list now orders by last_seen_at_ms DESC, id ASC and
requests at most 257 rows (256 + one overflow sentinel) directly from the
database. At 257 rows it throws a controlled length_error before restoring
or serializing a partial list. The coroutine repository maps that exception to
the existing sanitized Unavailable response. Identity filtering remains a
parameterized WHERE identity_id=$1, and the SQL session list does not export
raw session tokens. The legacy synchronous repository was not changed.

A dedicated disposable-PostgreSQL GTest covers the exact 256-row boundary,
stable ordering, isolation from a different identity, 257-row fail-closed
overflow and connection reuse. The source-contract suite
scripts/test-native-bounded-session-list.mjs passed 5/5 checks, and the strict
coroutine coverage gate now requires a bounded native query. The GTest requires
OPENPROOF_TEST_POSTGRES and must not be interpreted as executed when skipped.
Production pagination and a matching index for large historical session tables
remain necessary before complete coroutine release acceptance. No deployment
or schema migration was performed as part of this change.

The provider-neutral CoroutineAccountSessionAdapter now applies the same
256-row upper bound before it materializes the HTTP JSON array, even when the
injected asynchronous storage callback is not PostgreSQL. It fails closed with
the standard sanitized Unavailable response rather than leaking or truncating
session metadata. Its independent C++ regression checks a malicious/buggy
257-row callback; source-level contract checks require both the guard and
regression. The 256-row ceiling is intentionally duplicated at the independent
transport and SQL boundaries and is verified by the strict migration gate.
A configurable paginated domain contract would be preferable for a subsequent
full migration, but must not silently alter the existing endpoint response.

#### Fully native coroutine session-listener routing (2026-11-07)

The previously operator-opted hybrid session listener could dispatch a
non-session route to the synchronous handler pool through
m_fallback->handle(). This is incompatible with an end-to-end coroutine
listener, even though native session mutation routes never used that path.

The isolated CoroutineSessionListenerAdapter now ALWAYS selects the native
Beast coroutine entry and its synchronous handle() always fails closed with
a sanitized no-store 503. The listener no longer stores or invokes a
synchronous fallback. CoroutineSessionListenerStack retains an explicit
partial-native composition option, now named allowPartialNativeFallback,
which only relaxes the global nativeEnabled() constructor prerequisite;
it never opts into blocking dispatch. For each non-session request the
application coroutine rechecks fallback.nativeEnabledFor(request) and
returns sanitized 503 when unavailable. The downstream coroutine remains
responsible for rechecking its own capability at entry, as exercised by
the test double when capability changes between checks. Native session
rotation and anonymous logout continue through the dedicated coroutine
handler regardless of non-session fallback readiness.

Updated socket-level GTests describe full-native and partial-native
routing, deny disabled non-session routes without touching the blocking
mock, verify that only request-ready routes dispatch, and check direct
synchronous entry rejection for both native mutation and unknown paths.
The source-level contract and strict migration gate explicitly forbid
blocking compatibility dispatch. The static gate reports 19 blockers
instead of 20, reflecting this one real eliminated synchronous path.

The network C++ test executable was NOT validated in this checkpoint:
its isolated build target requires a 364-step dependency rebuild in the
current worktree; that resource-heavy build was deliberately stopped
after 63 steps to avoid replicating a known host build outage. The
nonblocking implementation is not an authorization to merge or deploy.
The earlier November 3 hybrid-listener notes are historical and
superseded by this design in this development branch.

#### Native session repository single-budget deadline (2026-11-07)

Before this checkpoint the coroutine Session Repository acquired its bounded
PostgreSQL pool lease using only the pool's own queue/connect/reset timeouts,
then restarted the entire configured query timeout when executing SQL. Under
pool saturation or slow connection creation, one logical request could exceed
its intended time budget. The canonical finalizer already used an absolute
deadline; session issuance/authentication, rotation, listing and revocation
did not consistently follow that model.

All ten coroutine Session Repository SQL operations (use, find, replace,
rotate, revoke, revokeOwned, revokeAll, list, purgeExpired, size), plus
the session insertion helper, now establish a single steady-clock deadline
before pool admission. They call pool.acquire(deadline), and pass only the
positive remaining time to AsyncSessionSql, accounting for the asynchronous
connection attempt and DISCARD ALL reset. Sub-millisecond leftovers fail
closed before initiating another SQL query. The existing sanitized
Unavailable error handling remains unchanged; no borrowed request body,
token, identity, or password is copied to a diagnostic. The legacy
synchronous repository continues unchanged until the full-storage migration
gate is closed.

Source-contract regression script
scripts/test-coroutine-session-deadline.mjs covers every repository method,
the add helper, and the canonical path's independent existing deadline
pattern (13 checks). The strict migration verifier now rejects a future
native session repository regression that restarts its SQL timer after pool
admission. C++ module build verification and any disposable PostgreSQL
integration results must be reported separately; source checks alone are
never sufficient to authorize rollout.

#### Native authentication-transaction end-to-end deadline (2026-11-07)

The coroutine authentication transaction store had the same timeout-reset
defect as the session repository. beginAsync and consumeAsync could wait for
pool admission or connection/session reset, then pass the *entire* configured
queryTimeout to the SQL adapter. Because that SQL adapter itself executes a
transaction with BEGIN, INSERT/UPDATE, metadata operations, and COMMIT, the
outer wait could extend a sensitive authentication path significantly.

Both entry points now carry one monotonic deadline through pool.acquire(deadline)
and pass remaining(deadline) to the already multi-statement-bounded
AsyncAuthenticationTransactionSql adapter. Positive sub-millisecond remainders
fail closed before another network operation. Existing invalid/replayed proof
burn semantics, metadata limits, token hashing, and generic client errors
are unchanged. Synchronous SPI entry points still refuse native-store use.

scripts/test-coroutine-auth-transaction-deadline.mjs adds five source-contract
checks. The strict migration checker also verifies this bound for both native
authentication transaction methods; it does not remove a legacy PostgreSQL
blocker until the synchronous production SPI has actually been replaced.
C++ modules and disposable PostgreSQL integration remain independent gates.

#### Remaining release blockers after the deadline hardening (2026-11-07)

The strict gate remains NOT_APPROVED. Exactly 19 legacy blocking findings
remain, grouped by *actual execution boundary* (do not hide legacy sources
or rewrite the checker simply to lower this number):

- Legacy synchronous PostgreSQL repositories/pool/migration procedures: 7
  findings. The native session, authentication-transaction, and canonical
  components do not yet replace every persistent domain SPI.
- Legacy HTTPS provider facades (GitHub, OIDC, X, Web3): 4 findings. Their
  native request coroutines exist, but the public synchronous providers still
  run a private Asio event loop for compatibility.
- Legacy HTTP surfaces (authentication, OAuth/OIDC, account, administration):
  4 findings. Full replacement must preserve session revocation, authorization,
  account recovery, CSRF, sender constraints, and tenant-isolation rules.
- Enterprise LDAP synchronous bind/search and missing native flow: 3 findings.
  A genuine asynchronous LDAP transport must preserve pinned TLS CA/hostname
  verification, unique-subject resolution and password-memory scrubbing.
- Legacy synchronous gateway proxy facade: 1 finding. Only the
  CoroutineGatewayAdapter currently awaits nonblocking upstream networking.

Dependency order for finishing this branch: complete native persistence SPIs
and transactional integrity first, then every HTTP route and native provider
composition, then LDAP, then remove compatibility-only proxy/provider entry
points. Re-run actual C++ builds, isolated PostgreSQL tests, request-level
security tests, and matched E2E benchmarks before permitting any cutover.
Do not infer approval from reduced static findings alone.

#### Bounded native authentication metadata batch (2026-11-07)

The native authentication transaction's begin() validated up to 64 metadata
entries before opening BEGIN, but issued a separate INSERT for every pair.
At high network latency, those serial awaitable round trips could consume the
entire authentication budget. It now constructs one SQL INSERT with generated
numeric placeholders for all key/value triples and passes every metadata
key, value and transaction identifier exclusively as libpq bound parameters.
The existing bound of 64 entries, at most 200 bytes per key and 8192 per
value, still applies *before* opening the transaction. Only approved fixed
table identifiers are appended to SQL. The single INSERT and the challenge's
original INSERT still share the same PostgreSQL transaction and
remaining(deadline) budget; COMMIT remains atomic. Empty metadata avoids
issuing a redundant INSERT.

A disposable-PostgreSQL GTest was added for 64 maximum-size values, complete
readback and reusable connection after COMMIT. Without an explicit
OPENPROOF_TEST_POSTGRES test database this GTest is skipped, not passed.
The four source-contract tests in
scripts/test-coroutine-auth-transaction-metadata-batch.mjs passed. The
strict migration gate now additionally rejects a regression to repeated
metadata INSERT round trips. No live database was accessed or mutated.

#### Build and validation boundary for this checkpoint (2026-11-07)

The native openproof_postgres_async_repository and
openproof_postgres_async_auth_repository libraries successfully compiled
with GCC 16.2/C++26 AFTER the deadline changes. These successes do not
validate the subsequent async_auth_transaction.cpp metadata batch change.
That later async I/O + C++ GTest build was deliberately SIGTERM-stopped
after approximately 151 seconds of constrained low-priority compilation
with no compilation diagnostic, to protect the shared server from prolonged
resource contention. Therefore the batched SQL C++ source and associated
GTest are not marked as compiled or executed in this checkpoint. A full
network-listener test build from the prior checkpoint was also deliberately
stopped during a slow gateway/http.cpp compile. A disposable PostgreSQL
test cluster has not been provisioned, so no test assertions requiring
OPENPROOF_TEST_POSTGRES have been exercised.

The source-level coroutine regression suite ran 64/64 assertions, protocol
neutrality passed, and the strict gate correctly remains NOT_APPROVED
with 19 real blocking findings. No production database, schema or service
was modified. Real database integration, C++ compilation for the metadata
batch and TCP listener regressions, and matched E2E benchmarking remain
mandatory before this development branch can be merged or deployed.

#### Native active-session enumeration excludes historical rows (2026-11-07)

Audit identified a correctness regression in the earlier 256-row SQL list
bound: the account HTTP service only displays active/unexpired sessions, but
the native repository first queried all historical sessions with LIMIT 257.
An identity with hundreds of revoked or expired sessions could therefore
receive a sanitized 503 even when only one active session remained, while
the corresponding legacy service could still enumerate it.

A separate AsyncSessionSql::listActive now restricts its parameterized SQL
to the authenticated identity, state=0, unexpired absolute lifetime and
unexpired idle lifetime *before* deterministic ordering and LIMIT 257.
The original all-state list remains unchanged for callers needing historical
records and continues to reject 257-row overflow rather than returning a
misleading partial audit result. CoroutinePostgresSessionRepository::listActive
keeps the operation-wide steady-clock deadline and independently checks
identity, state and expiration for every restored row before returning.
CoroutinePostgresSessionService::list uses only that scoped method and
preserves an in-memory expiration guard. Equal activity timestamps now have
a stable session-ID tie breaker. The account HTTP JSON guard still rejects
responses over 256 sessions.

Disposable PostgreSQL regression HistoricalSessionsCannotEvictActiveListing
loads 300 revoked and 300 expired sessions, verifies that a single current
session remains visible, then checks that exactly 256 active records succeed
and 257 fail closed. It also checks foreign identity isolation, inclusive idle
expiration and connection reuse. The source contract
scripts/test-native-active-session-enumeration.mjs and strict coroutine gate
verify that the active filter is applied at SQL level before the LIMIT,
rather than merely filtering the 257 rows after transfer. These source
tests do not substitute for actually executing PostgreSQL integration.

Existing production index sessions_by_identity_state already supports the
state-filtered lookup. No migration or production SQL mutation is required.

Build scope at this checkpoint: the low-priority CMake target
openproof_postgres_async_tests compiled the updated async_session.cpp
translation unit successfully, then began rebuilding the prior checkpoint's
async_auth_transaction.cpp dependency and stalled under shared-host load.
It was intentionally SIGTERM-stopped to avoid another prolonged build.
Consequently this checkpoint does NOT claim compilation of the new
CoroutinePostgresSessionRepository::listActive or the newly added native
GTest, and does NOT claim PostgreSQL-backed execution. The native full
repository, network-loopback and disposable database acceptance gates
remain open even though the source-contract suite passes.

#### Native HTTPS completion and bounded authentication metadata (2026-11-08)

The shared native outbound HTTPS adapter for GitHub/OIDC/X/Web3 previously
awaited peer TLS close_notify AFTER Beast had already received and parsed a
complete, bounded HTTP/1.1 response. A TLS peer that left its socket open
could therefore keep an otherwise successful OAuth exchange suspended for
the remaining operation deadline. After the verified TLS handshake and the
successful length/header/body-limited HTTP read, the one-shot transport now
closes the non-reusable socket directly. Incomplete HTTP bodies continue to
fail in Beast's async_read, and redirect handling, certificate/hostname
verification, PublicInternet SSRF protections and shared deadlines remain
unchanged. No extra peer data is consumed or accepted after the complete
response. A new disposable loopback TLS fixture deliberately holds its
connection open for 500 ms after a valid response and asserts that the native
caller returns the body independently of peer close_notify. The GCC16/C++26
library and test binary build succeeded; all 11 actual loopback HTTPS CTests
passed. The source-contract test also explicitly forbids a regression to a
post-response co_await stream.async_shutdown.

The native PostgreSQL authentication-transaction SQL adapter could also
retrieve unlimited metadata rows for a successfully redeemed challenge
before checking the 64-pair bound. The SELECT now includes ORDER BY key
LIMIT 65 (one overflow sentinel), and the adapter rejects more than 64
without returning a partial challenge. Write-time metadata validation uses
the same named 64-row constant. This preserves atomic UPDATE/metadata/COMMIT
behavior, and a failed metadata validation leaves the connection
non-reusable so the pool cannot lend a half-completed transaction.
The disposable PostgreSQL test now injects 65 persisted metadata rows
directly into an isolated temporary table and checks rejection plus
connection invalidation. No live database schema was changed.

The strict migration gate has been strengthened for both shared HTTPS
response completion and bounded authentication metadata retrieval. It still
correctly rejects this branch: 19 independent legacy blocking findings
remain. Source-contract regression suite: 75/75 passed; tenant-neutrality
audit passed. C++ execution of the 65-row PostgreSQL regression requires
an explicit disposable OPENPROOF_TEST_POSTGRES URI and is not claimed by
source-contract checks.

#### Verification results for the November 8 changes

- GCC 16.2/C++26 compiled and linked the shared native HTTPS library
  and its updated local-TLS GTest binary. CTest ProviderHttps: 11 passed,
  0 failed, 0 skipped, including the held-open TLS response regression.
- GCC 16.2/C++26 compiled the updated async authentication-transaction SQL
  library and both modified native PostgreSQL GTest binaries.
- NativePostgres session CTest: 1 passed (pure domain decoder), 11 skipped
  because OPENPROOF_TEST_POSTGRES is unset.
- NativePgAuthTransaction CTest: 0 passed, 4 skipped (all require an
  independently provisioned disposable PostgreSQL instance). One of these
  skipped tests is the new metadata-overflow/poisoned-transaction regression.
  NativePgAuthStore offline fail-closed CTest: 1 passed.
- Node-based coroutine/security contract suite: 75/75 passed; protocol
  neutrality audit passed. The strict release verifier still reports
  NOT_APPROVED with 19 blocking findings and no uncovered blocking sources.

Do not treat a CTest zero exit status with skipped cases as a passed
PostgreSQL behavioral test. Neither a production database nor an unrelated
application workload was used for validation, and no release, merge or
deployment is authorized by these results.

#### Native LDAPv3 Asio transport work in progress (2026-11-08)

A separate, provider-neutral asynchronous LDAPv3 implementation was added
under src/providers/enterprise/async_ldaps.{hpp,cpp}. It does not call
OpenLDAP's synchronous LDAP bind/search/result functions, and it does not
offload blocking directory operations to a thread pool. Instead it uses one
Boost.Asio executor and an operation-wide 10-second monotonic deadline for
asynchronous DNS, TCP connect, TLS handshake and bounded LDAPv3 BER
bind/search response framing. The configured CA trust roots and TLS server
hostname are verified before issuing any directory credential. This
is a restricted client for certificate-verified ldaps://, not a general
referral-following LDAP engine or plaintext ldap:// downgrade mechanism.

The request first binds a configured service identity (or performs an
anonymous bind), then executes a BER-encoded equalityMatch filter, requiring
exactly one directory entry. It rejects duplicate entries, unexpected
protocol messages, referrals, missing stable subjects, oversize wire frames
and malformed/multi-value attributes. A successful unique lookup is followed
by a user-password bind on the same verified TLS connection, without
subsequent directory reads. Heap-owned plaintext password copies and the
encoded bind request are overwritten by scoped destructors on all exits.

The enterprise LDAP provider now advertises the genuine
CoroutineAuthenticationProvider SPI and has a native completion path that
preserves the existing username-binding HMAC, proof policy, IAL1 claim
validation, account evidence and sanitized failure responses. Existing
synchronous LDAP functionality remains for compatibility and is still
explicitly detected by the strict migration gate; it is not quietly
exempted as an acceptable long-term coroutine migration. The gate fell
from 19 to 18 blockers because actual co_await native LDAP code now exists,
not because the remaining blocking APIs were hidden.

A standalone local TLS/LDAPv3 fixture and GTests cover successful two-bind
authentication, rejected user credentials, duplicate search matches,
missing stable subjects, certificate rejection, invalid message identifiers,
malformed BER frame length, tight operation timeouts and invalid LDAPS
configuration. Source-contract checks test coroutine transport, strict
framing, TLS hostname validation, one shared deadline, plaintext scrubbing
and the provider SPI. At the time of writing, 85/85 overall static
coroutine-related checks passed, but real LDAP fixture GTests and full
GCC C++26 module linkage still require separate runtime/compiler results.
The production deployment is unchanged and remains blocked by the
remaining unconverted entry points.

#### Isolated LDAPS implementation validation (2026-11-08)

With Clang 23 in C++26 mode, the standalone native LDAPS transport passes
syntax checking and links together with its real loopback TLS/BER GTests
against the test-only OpenSSL/GTest libraries. All nine network GTests passed
on the isolated 127.0.0.1 fixture, including an authenticated two-bind
flow, untrusted certificate rejection, wrong user credentials, ambiguous
directory search, missing stable subject, malformed BER size, wrong LDAP
message ID, short deadline and invalid transport configuration.

Five dedicated source-contract checks passed and the full coroutine
source regression suite completed 85/85. Release migration gate remains
NOT_APPROVED with 18 blockers, including two reachable LDAP synchronous
compatibility bind/search call sites. The GCC16 named-module build and
transport compilation under the full release flags are in progress and
must NOT be inferred from the Clang standalone test results.

#### Gateway native TLS response completion (2026-11-08)

The existing BeastProxyTransport::sendAsync shared a verified, bounded
Beast/Asio coroutine transport with the HTTP proxy gateway, but waited
for server TLS close_notify after completing the HTTP response read.
As in the first-party native OAuth transport, a slow upstream could
hold an otherwise finished authenticated response until the request's
remaining total deadline expired. The one-shot HTTPS proxy now closes
the socket immediately after exchangeAsync has completed the framed,
header- and body-limited response; truncated bodies remain errors.
TLS hostname verification, trust roots, deadline propagation, sanitized
error paths, retries and request sealing are unchanged.

tests/gateway/http_integration_test.cpp now includes a local ephemeral
X509/Ed25519 TLS peer that writes a complete Content-Length response
then deliberately holds the socket open for 750ms. The native Gateway
coroutine proxy must return the complete response in less than 500ms,
independent of peer close_notify. The strict release verifier rejects a
regression to the post-response async_shutdown wait. Four new source
contract checks passed. A full GCC16 named-module gateway C++ build and
the new real network GTest have not been executed for this checkpoint
because the recent named-module fingerprint invalidated ~87 module BMIs.
They remain mandatory acceptance gates, separate from the already
passing native provider TLS and LDAP test suites.

#### Native recovery-code coroutine domain and PostgreSQL implementation (2026-11-08)

The RecoveryCodeRepository compatibility API still performs synchronous SQL.
A separate vendor-neutral CoroutineRecoveryCodeRepository SPI and
CoroutineRecoveryCodeService now support issue/consume/revoke/remaining
without dispatching synchronous repositories onto an Asio reactor. Issuance
preserves the domain policy of up to 32 fresh 20-byte CSPRNG tokens,
pepper-keyed HMAC-SHA256 digests and never returns the plaintext batch
before the asynchronous replacement has completed. Consumption hashes the
presented scoped SecretString and awaits a one-statement identity-scoped
atomic DELETE ... RETURNING; a used, unknown or foreign digest is denied.

The PostgreSQL CoroutinePostgresRecoveryCodeRepository owns a
capacity-limited asynchronous libpq pool. Its monotonic SQL budget includes
queue admission, connection establishment and all statements. The
underlying AsyncRecoveryCodeSql supports bounded atomic replacement of up
to 64 canonical SHA-256 hex digests, rejects malformed/duplicate values
before BEGIN, uses only server-bound SQL parameters and one batched INSERT,
and holds a transaction-scoped, per-identity PostgreSQL advisory lock before
DELETE to serialize concurrent rotations without schema changes. Failed
queries discard the connection, preventing reuse of a transaction with
uncertain commit state.

GCC16/C++26 built the native SQL library, recovery-code repository,
credential coroutine service, and both focused GTest executables successfully.
Five credential-service tests passed against an asynchronous in-memory
repository, including failure-before-plaintext, one-time redemption and
revocation. One SQL test independent of the database passed. Three SQL
tests for real transaction semantics are present, but were *skipped* because
the disposable PostgreSQL test URL was not available in this execution
environment. A private Unix-socket-only fixture runner was added as
scripts/run-disposable-postgres-recovery-tests.sh; the remote execution
policy did not allow launching the bash script, and this is explicitly an
outstanding integration acceptance requirement.

Six SQL and five service source checks plus the existing strict coverage gate
prevent regression to synchronous/unsafe persistence. This implementation
has *not* yet been connected to live /auth/recovery-codes. That endpoint
still relies on synchronous authentication, external identity listing and
TOTP confirmation; routing only the final recovery-code insert through a
coroutine would not make the endpoint nonblocking or preserve the full
authorization/race boundary. Migration acceptance remains NOT_APPROVED with
18 blockers. Production service remains unchanged.

#### Bounded active-session index and native recovery-code HTTP boundary (2026-11-08)

Migration 0020 adds the additive partial B-tree index
`sessions_active_identity_recency` on
`(identity_id, last_seen_at_ms DESC, id ASC) WHERE state = 0`.
It matches the native account active-session query's identity scope,
state predicate and deterministic ORDER BY, keeping inactive history
outside this pagination index. Three source/SQL-contract tests pass.
This migration has NOT been applied to any production database or benchmarked
with representative cardinality. Its regular CREATE INDEX is run within the
checksum-verifying Migrator's SQL transaction, which can block writes while
the index is built; it requires a separately reviewed maintenance/online
rollout strategy before production deployment. It intentionally does not
change existing schema checksums or the independent OpenProof protocol.

The experimental `CoroutineRecoveryCodeHttpAdapter` is a fail-closed,
per-request native POST /auth/recovery-codes handler. The compatibility
`handle()` never invokes a blocking service or fallback. Its
`handleAsync()` rechecks native capability, rate limits by source IP,
authenticates a real session through an injected awaitable callback,
requires IAL2, awaits configured local-provider/TOTP eligibility, awaits
atomic native recovery issuance and checks eligibility again. If TOTP is no
longer enabled, all newly generated codes are invalidated before any raw
code is returned. Success yields the existing 201 JSON codes payload;
all responses set no-store/no-cache and sanitizer headers. An invalid
or failing eligibility callback returns a sanitized error, not a success.

`AsyncRecoveryCodeSql::eligible()` implements the nonblocking, parameterized
`SELECT EXISTS` across active canonical identities, attached configured
local-provider external identities, password and TOTP credentials. It selects
no secret columns and permits private TEMP-table testing. The PostgreSQL
repository exposes `eligibleAsync(identity, configuredProvider)`, with one
monotonic pool/query budget and sanitized failures. The SQL and native
HTTP fixture tests include wrong provider, foreign identity, disabled TOTP,
suspended account, low IAL, missing bearer, failed persistence and final
eligibility revocation. Five native HTTP source-contract tests have passed.
**The new HTTP handler is not installed on the production listener.** Its
GCC C++26 build and real C++ GTests are not yet approved. The migration gate
must remain NOT_APPROVED until all synchronous HTTP/provider/storage
compatibility paths and end-to-end tests are resolved.

#### Verified and deferred compiler boundaries (2026-11-08)

The complete GCC 16.2 C++26 `openproof_provider_enterprise` static
library **built successfully** after the native LDAPS addition. This
confirms the actual named-module class and its native awaitable provider
methods compile under the supported GCC toolchain, in addition to the
standalone Clang 23 local TLS/LDAP test suite (9/9).

A separate targeted GCC build of the Gateway HTTP C++ tests was stopped
during the expensive `http.cppm` module stage after extended inactivity.
The new delayed-peer-close-notify C++ GTest is **not yet compiled/run**.

The experimental native recovery-code HTTP library and its C++ GTest are
now gated behind the CMake option
`OPENPROOF_EXPERIMENTAL_ASYNC_RECOVERY_HTTP=ON`, **OFF by default**.
The source contracts pass; activation, compilation of the opt-in target,
end-to-end PostgreSQL authorization checks and production listener
integration remain outstanding and require explicit approval. The static
coverage gate still reports all 18 synchronous release blockers.

#### Recovery-code implementation checkpoint (2026-11-11)

The storage-neutral coroutine RecoveryCodeService and new PostgreSQL
RecoveryCodeRepository still pass their GCC 16/C++26 focused builds.
The additional PostgreSQL native TOTP/local-provider eligibility query
and its expanded C++ test executable now also compile and link
successfully with the production project flags. CTest for recovery
currently reports **6 actually passed and 4 skipped**: all 5 service
GTests and the static maximum-size GTest passed; four SQL integration
scenarios are skipped because OPENPROOF_TEST_POSTGRES is unset.

A private Unix-socket-only PostgreSQL-16 test runner is provided in
scripts/run-disposable-postgres-recovery-tests.py, which refuses to use
any production database. Remote Ops' sandbox reports
`runuser: cannot set user id: Operation not permitted`, even when
`id` reports root. PostgreSQL refuses to initialize a cluster as root,
so the isolated SQL scenarios cannot run on this remote sandbox.
Do not replace this with a connection to the active production cluster.
Four real SQL integration tests remain outstanding.

The experimental native HTTP Recovery Code handler has 5 passing
source-contract tests. The default configuration excludes it behind
OPENPROOF_EXPERIMENTAL_ASYNC_RECOVERY_HTTP=OFF. An opt-in GCC build was
attempted on the isolated development worktree; it has a substantial
`openproof_gateway_http` C++ module dependency. Neither the handler
GTests nor the full listener regression have yet passed this build.
No live routing, merge, release or deployment is authorized.

The 2026-11-11 opt-in native HTTP compile was stopped after more than six minutes in GCC's gateway HTTP named-module dependency; that timeout is a compile-resource limitation, not a passing C++ route test. The opt-in flag in the isolated CMake cache was restored to OFF. No test bundle or production service was replaced. All 109 coroutine source contracts pass; the overall migration gate remains NOT_APPROVED at 18 blocking findings.

#### Security review of disposable PostgreSQL recovery-code fixture (2026-11-11)

A GitGuardian "Generic Password" alert pointed at the OS account lookup in
scripts/run-disposable-postgres-recovery-tests.py (commit 5ea62d4, line 28).
The flagged call used Python's Unix-account metadata lookup to select
the unprivileged database test identity; it did not read an
application/database password or any pw_passwd field. Reviewing all 1,075
added lines of that GitHub commit against common private-key, provider-token,
credential-assignment and credential-bearing URI patterns found no such
patterns; the sole matching pattern was the flagged Unix account lookup.
This limited scan is not an exhaustive repository-wide secret audit. The
alert is assessed as a detector false positive, not automatically marked
resolved in the external GitGuardian incident dashboard. No credential
rotation is indicated by that line alone.

The fixture nevertheless received a security hardening pass: it no longer
imports or calls the Python pwd module; the unprivileged PostgreSQL OS
account is selected by shutil.chown, with mandatory privilege dropping
when invoked as root. PostgreSQL is initialized with local peer
authentication and reject for host authentication (not trust); it has
no TCP listener and its Unix socket lives under a private temporary
directory. The test process uses the matching Unix identity. All inherited
PG* and pre-existing OPENPROOF_TEST_POSTGRES environment variables are
discarded before a fresh socket-only test URI is supplied, preventing an
inherited production connection or secret from influencing the fixture.

Because the isolated development worktree and executable are permission
0700, the test binary is copied into the temporary directory and made
accessible only to its selected OS owner. No production directory
permissions are widened. The previous Bash entrypoint now delegates
directly to this single audited Python runner, so it cannot resurrect
a less restrictive PostgreSQL authentication mode.

Five JavaScript structural security checks and three isolated Python tests
(mocking every subprocess, including privilege dropping and cluster startup)
validate these controls and fail-closed behavior. Actual disposable
PostgreSQL integration remains blocked by the remote execution
sandbox's runuser: cannot set user id: Operation not permitted. Do not
substitute the production database or report skipped SQL tests as passed.

#### Docs MCP npm dependency security fix (2026-11-11)

An on-host `npm audit --json --package-lock-only --audit-level=moderate`
initially reported one real transitive moderate-severity vulnerability:
`@hono/node-server` 2.1.1, GHSA-rmxm-3fg6-px4f
(CWE-174 double-decoding of static paths, potentially bypassing middleware).
The remediation is a targeted package-lock-only upgrade of that transitive
dependency to 2.1.6, above the fixed minimum 2.1.3. The direct MCP SDK
remains pinned to 1.32.2 and no other lockfile dependencies were modified.

`tools/docs-mcp/test.mjs` now asserts the lockfile never resolves
`@hono/node-server` below 2.1.3. A clean `npm ci --ignore-scripts`
succeeded (94 installed packages); `npm run check` and the real local HTTP
Docs MCP integration `npm test` both passed. The repeated online `npm audit`
reported 0 vulnerabilities (0 low, moderate, high or critical).
This targets the GitHub Dependabot moderate alert's matching dependency;
the precise alert ID and whether GitHub has closed it must be verified
separately. No production binaries or live service configuration changed.

#### Temporary CSPRNG entropy memory lifetime (2026-11-11)

A security review found that the successful randomTokenBase64Url path
previously encoded bytes from an ordinary transient std::vector, whose
destructor did not explicitly wipe that raw entropy. The CSPRNG remains
OpenSSL RAND_bytes; no PRNG, token format or entropy strength was changed.
The raw vector is now transferred into foundation::Secret<vector<byte>>
and its storage is best-effort securely wiped on scope exit, including
if base64url encoding throws. If RAND_bytes reports failure after
partially writing its output, randomBytes explicitly wipes the buffer
before returning an error. The compiler's C++26 implicit move is
retained when returning a local vector to Result<T>; an unnecessary
explicit std::move was rejected by GCC16 under -Werror and removed.

The actual openproof_security static library and a standalone
openproof_security_rng_tests binary compile and link successfully
under GCC 16.2 C++26 RelWithDebInfo. Four real GTests pass for token
alphabet/length/uniqueness, zero-length output, impossible entropy
request and scoped Secret<vector<byte>> behavior. Four source-contract
checks prevent regressions in failure-path wipe and transient secret
ownership. The failure path of RAND_bytes cannot be forced by these
integration tests; that branch is structurally checked but not
runtime-fault-injected. The existing full umbrella test and production
binaries have not been rebuilt for this change, and no deployment is
authorized. Wiping does not guarantee erasure from allocator copies,
swapped pages or core dumps, as documented by foundation::secureWipe.

#### Retired blocking OpenLDAP bind/search, native federation dispatch still blocking release (2026-11-11)

The enterprise LDAP provider's legacy synchronous completion no longer
opens an OpenLDAP connection or invokes blocking ldap_sasl_bind_s or
ldap_search_ext_s. The 244-line legacy bind/search/parse and credential-copy
implementation was removed, not moved to another thread. The existing
certificate-verified Asio-based AsyncLdapsClient remains the sole network
LDAP verifier; the existing native completeAuthenticationAsync path still
awaits it with bounded DNS/TCP/TLS/BER operations. The synchronous provider
SPI now immediately fails closed with Unavailable. Local RFC4514 DN
configuration validation and SAML authentication are unchanged.

CRITICAL DEPLOYMENT BLOCKER: FederatedAuthenticationHttpApi in
src/authentication/http/federated.cpp still calls the synchronous
AuthenticationService::complete method. Deploying this development
branch BEFORE native federation HTTP completion is wired will disable
LDAP sign-in on that route. The old blocking calls removed two source
violations, but a distinct explicit federation HTTP integration blocker
was added, so the strict gate moves from 18 to 17 blockers and remains
NOT_APPROVED. It would be unsafe to merge or deploy now.

GCC 16.2 C++26 successfully compiled and linked
openproof_provider_enterprise. A focused standalone real C++ GTest
(openproof_ldap_native_only_tests) confirms legacy completion returns
Unavailable without directory network I/O. Four structural tests cover
the synchronous retirement, native LDAPS operations, remaining federation
HTTP gap, and preservation of SAML/DN validation. The broad source
suite reports 120 passing tests, and the protocol-independence check
remains green. Network LDAPS behavior requires running its separate
openproof_provider_async_ldaps_tests target (not a default build
artifact in the initial CTest discovery). No production process, main
branch or live authentication configuration was changed.

Verification update: the GCC16 C++26
openproof_provider_async_ldaps_tests target was compiled and linked
successfully. All 9 native LDAP/TLS GTests passed, including verified
TLS service-bind/search/user rebind, invalid credentials, ambiguous
search, missing subject, untrusted certificate, BER framing, timeout
and invalid URI. Together with the focused legacy fail-closed test,
CTest reports **10/10 successful**. No external directory or
production database was contacted by these isolated tests.

#### Enterprise LDAP HTTP route ownership and coroutine boundary (2026-11-11)

The LDAP provider is a ChallengeResponse provider. Its real network-facing
endpoints are POST /auth/ldap/start and POST /auth/ldap/complete in
src/authentication/http/enterprise.cpp. These are NOT the federated
OAuth Redirect callback endpoints. The previous acceptance-check reference
to federated.cpp as the owner of LDAP completion was incorrect; the
coverage gate and source regression checks now inspect the correct endpoint.

The development EnterpriseAuthenticationHttpApi now has request-scoped native
capability checks and awaited startLdapAsync / completeLdapAsync paths:
native challenge persistence via AuthenticationService::beginAsync,
single-use proof redemption and canonical identity finalization via
completeAsync, and awaited persisted bearer issuance via
session::CoroutineSessionIssuer::issueAsync. The native route preserves strict
JSON fields, binding/continuation cookies, username challenge binding,
SameSite=Strict, rate limiting and redacted no-store failure responses.
The compatibility LDAP start/complete methods now return Unavailable before
creating a challenge or consuming a proof; they never call the synchronous
AuthenticationService or SessionService.

CRITICAL: The production entrypoint apps/opp/main.cpp still does not construct
and inject CoroutinePostgresSessionService, the required native
transaction store, or CoroutinePostgresCanonicalFinalizer. The native
session-issuer parameter therefore defaults to null, and the new route
is not currently usable from the production listener. Deploying this
development branch would make LDAP login unavailable; absolutely no merge
or production rollout is allowed until that dependency stack and end-to-end
challenge/login tests are complete. The strict migration gate retains one
LDAP integration blocker and is still NOT_APPROVED at 17 findings.

Eight targeted LDAP HTTP + native provider source tests pass, but static
tests alone are not acceptance: GCC16 named-module compilation and genuine
HTTP/LDAP network tests are separate required verification steps.

#### Native LDAP HTTP security verification and build limitation (2026-11-11)

The native LDAP completion also applies a dedicated
`ldap-complete-ip:` rate limit before parsing passwords, and wipes the
separately parsed Boost.JSON password buffer before suspending for
native provider proof verification. The resulting CredentialValue is
move-only and has its own best-effort secret scrubber. The original
Gateway-owned HTTP request body remains separately allocated and is
NOT claimed to be wiped at this boundary. A follow-up audit of request
buffer lifetime is still necessary.

Four new executable-source contracts in
`scripts/test-coroutine-enterprise-ldap-http.mjs` cover strict JSON
input, callback/session cookies, issuer capability checks, direct
coroutine fail-closed behavior, async proof/issuance ordering and no
synchronous fallback. The legacy provider + native LDAP contracts also
verify that the real Enterprise HTTP endpoints are the authoritative
LDAP challenge routes. CMake configuration succeeds and registers a
new standalone `openproof_enterprise_coroutine_http_tests` GTest
target. That C++ target and the modified Enterprise HTTP implementation
have NOT yet been successfully compiled in GCC.

The initial GCC16 `openproof_authentication_http` attempt required
228 named-module dependency steps after the global source fingerprint
was invalidated by the interface change. It was stopped near 23/228
after several minutes rather than continuing an expensive server-wide
rebuild while other workloads were active. This is a **build and
runtime acceptance blocker**, not a source-test success. The
`NOT_APPROVED` gate remains at 17 findings pending actual native
transaction, canonical finalizer, session issuer wiring in
`apps/opp/main.cpp`, native C++ HTTP GTests and end-to-end LDAP login.
No live service, production database or public API release was updated.

#### LDAP completion HTTP-body credential lifetime (2026-11-11)

The native LDAP proof route now calls `HttpRequest::wipeBody()` immediately
before the first asynchronous proof-verification suspension. This erases the
bytes in the request-owned string in place and clears its logical body.
`SensitiveRequestBodyGuard` also wipes on early returns, including invalid
JSON and rate-limited native completion. The synchronous compatibility
completion and the native-unavailable dispatch path wipe before refusal.
The separately parsed password buffer is wiped before suspension as well.
These are best-effort reductions of credential lifetime: they do **not** erase
allocator history, copies in the transport stack, or OS paging/core dumps.

New source contracts and a Gateway HTTP-request GTest cover the erasure
API, route identity preservation, and scrub-before-suspend ordering. The
relevant 14 JavaScript source tests pass. CMake configuration succeeded, but
a refreshed GCC16 C++ compilation and runtime LDAP network E2E have not
passed in this change. Because the exported Gateway module interface was
modified and GCC16 modules require rebuilding dependents, this branch
remains `NOT_APPROVED`; no production wiring or listener deployment follows.

#### Explicit native LDAP overlay at the HTTP listener (2026-11-11)

The live application composition now constructs a transport-neutral
`gateway::http::CoroutineRouteOverlay` above the existing synchronous
Health/Evidence/SCIM handlers. Only the exact paths
`/auth/ldap/start` and `/auth/ldap/complete` can select the
EnterpriseAuthenticationHttpApi coroutine implementation, and only if that
handler explicitly reports request-scoped native readiness. Every other
request follows the unchanged compatibility chain. On listed paths whose
native service is unavailable, the overlay wipes the inbound body and
returns a sanitized no-store 503 **without** executing a synchronous
credential handler. Calling `handleAsync` directly for a non-native
request likewise fails closed rather than executing compatibility code.

Two real-loopback HTTP GTests were added to cover the permitted native
route, disabled credential route, exact-path boundaries, original
compatibility routing, and direct async rejection. The JavaScript
source gate was extended to verify the production composition passes the
Enterprise handler through the overlay to `runListener`. This closes
only the listener-dispatch architecture gap; it does not turn on LDAP
login. The native auth transaction store, canonical identity finalizer
and PostgreSQL session issuer remain **unconstructed and unbound** in
`apps/opp/main.cpp`. No GCC C++ build or HTTP network E2E has passed for
this change, so `NOT_APPROVED` remains mandatory. The existing running
OpenProof service and production database have not been modified.

#### Dedicated PostgreSQL coroutine LDAP runtime composition (2026-11-11)

`apps/opp/main.cpp` now stages a separate, opt-in native LDAP authentication
coordinator rather than replacing the synchronous coordinator used by OAuth,
local accounts, SCIM, SAML, Web3 or administration. The native coordinator
shares the provider registry, original operator trust policy and configured
organization, but consumes a dedicated `CoroutinePostgresAuthenticationTransactionStore`
and awaits `CoroutinePostgresCanonicalFinalizer`. It issues persisted
sessions through `CoroutinePostgresSessionService` backed by
`CoroutinePostgresSessionRepository`. The native and compatibility session
services derive the *same* pre-existing session HMAC key; no separate bearer
namespace is introduced. Each native SQL repository has a bounded two-slot
maximum (or smaller configured database pool limit), 2s admission / 3s
connection / 5s operation deadlines, and receives an independent Asio executor
with bounded workers. The native repositories and authentication service are
destroyed before their executor.

`OPENPROOF_EXPERIMENTAL_NATIVE_LDAP` is **absent/disabled by default**; only
the exact string `1` opts in. The exact value `0` disables it and every
other explicit value fails startup rather than being silently interpreted.
These checks happen **before** database connection and schema migration.
An opt-in with no configured LDAP URI or disabled authentication also fails
startup. An extra copy of the session HMAC secret is created only while
native LDAP is explicitly enabled. Without opt-in,
`/auth/ldap/start` and `/auth/ldap/complete` still fail closed and preserve
the existing compatibility stack. Native canonical finalization intentionally
rejects automatic identity self-provisioning: only explicitly linked,
tenant-active canonical identities can log in. No change is made to the public
protocol's provider abstraction.

**Acceptance remains blocked**: CMake configuration and source-level wiring
tests do not prove compiler/linker success, live HTTP/LDAP behavior, DB
transaction correctness or nonblocking handler lifetime. Do not turn on the
experimental flag in Production, deploy, merge to `main`, or report this
phase complete without a verified GCC16 C++ build, disposable PostgreSQL +
TLS LDAP HTTP challenge/completion E2E, failed-auth/replay tests, and
comparative performance evidence.

#### Scrub all LDAP HTTP credential copies (2026-11-11)

LDAP completion receives sensitive material in multiple distinct allocations:
the original HTTP request body, its parsed Boost.JSON `password` value, a
separate validated `std::string`, and the browser continuation/binding cookie
values. Wiping only the inbound body does **not** erase the other allocations.
The native completion now uses separate RAII guards for the parsed password,
the extracted password copy, each extracted cookie value, the request body,
and the cookie header. The guards cover invalid/missing fields, missing or
duplicated cookies, rate-limited/early failures, and exception unwinding.
The parsed password and owned header/body are explicitly scrubbed **before**
the first asynchronous proof-verification suspension. The continuation is
moved into an auto-wiping `SecretString`; the binding token is wiped after
hashing. Both synchronous compatibility and fail-closed overlay paths also
erase cookies before refusing authentication.

The gateway provides `HttpRequest::wipeCookieHeader()`, which erases the
normalized cookie header in place and removes it without creating another
copy, while keeping unrelated headers and route information intact. A Gateway
GTest checks this request behavior and JavaScript contracts verify guard
presence and ordering; the strict coroutine scan now flags removal of these
protections. This is best-effort in-process hygiene, **not** guaranteed
erasure of historical heap reallocations, malformed-parser intermediates,
transport buffers, swap, or core dumps. Native C++ build and disposable LDAP
network tests remain unverified; release approval is still blocked.

#### Shared Gateway bearer/cookie credential scrubbing (2026-11-11)

The existing protected-route `gateway::takeSessionCredential()` previously
copied Bearer and session-cookie values into ordinary `std::string` objects
that could be destroyed without erasure, and discarded incoming Authorization
or Cookie header storage using `eraseHeader()` without overwriting the
credential bytes. This also affected invalid and duplicate credentials.
The extractor now holds parsed Bearer credentials in `SecretString`, delays
the copy of a session cookie until all cookie duplicates and syntax have been
checked using request-owned `string_view` slices, and scrubs the original
header allocations through `wipeAuthorizationHeader()` and
`wipeCookieHeader()`. Unrelated application cookies are reconstructed using
views instead of a vector of plain-string copies. Ambiguous authentication
(Bearer and session cookie together), a duplicate session cookie, or invalid
authorization fails closed and erases the presented headers. Accepted bearer
or cookie material remains owned by the auto-wiping `SecretString` type.

Four focused C++ Gateway GTests cover valid bearer, valid session cookie,
duplicated/mixed credentials and unauthenticated requests while checking the
unrelated-cookie and non-secret-header compatibility contract. The companion
source regression `scripts/test-gateway-credential-scrub.mjs` guards the
copy-before-validation and scrub-before-erase invariants. C++ compilation and
end-to-end validation of this change are still outstanding. This does not
grant coroutine release approval or modify the deployed runtime.

#### Atomic native LDAP browser re-login (2026-11-11)

The opt-in LDAP HTTP completion previously called
`CoroutineSessionIssuer::issueAsync()`, which always added a new persisted
session and did not retire the browser's existing authenticated session. The
first-party login and OAuth callbacks instead implement re-login replacement.
The enterprise HTTP adapter now explicitly requires
`CoroutineReplacingSessionIssuer`; native readiness cannot be advertised
with a basic issuer lacking atomic replacement. On successful LDAP proof
verification, the endpoint passes an auto-wiping `SecretString` containing
the previously presented `__Host-openproof-session` cookie (when present)
to `issueReplacingAsync()`. The bound PostgreSQL session service verifies
the old digest and issues/revokes in a single native SQL replacement; an
unknown or expired old cookie is treated as a fresh login. A database error
fails closed and does not return a new bearer. Cookie, password and JSON
copies are scrubbed before the verification suspension, and returned bearer
characters are validated before being placed in a session cookie.

LDAP HTTP now rejects passwords over the provider's **1024-byte** maximum
before redeeming the one-time challenge, rather than accepting up to 4096
bytes at the transport layer only to fail inside proof verification. The
source acceptance tests check replacement invocation, old-token ownership,
operation ordering and the matching provider bound. Existing native session
repository integration tests exercise old-session revocation, failed
replacement rollback, stale cookies, replay and independent sessions; those
C++ tests have **not** been executed on the current branch in this change.
Production remains unchanged and the full coroutine release gate remains
`NOT_APPROVED` pending compiled native HTTP/LDAP/PostgreSQL E2E.

#### No unprotected token copies in HTTP issue responses (2026-11-11)

Three response handlers copied a bearer or one-time challenge with
`const auto token = secret.expose()`: native enterprise LDAP completion,
native first-party authentication completion, and Evidence challenge
issuance. Since `SecretString::expose()` returns `const std::string&`,
plain `auto` constructs an additional ordinary `std::string` not covered
by the secret destructor's secure wiping. All three inspection paths now use
`const auto&`. HTTP response serialization still necessarily contains the
issued value; the change avoids a redundant local copy, not all transport
or serializer copies. Source regressions in
`scripts/test-secret-reference-http.mjs`,
`scripts/test-coroutine-auth-http-contract.mjs`, and
`scripts/test-coroutine-enterprise-ldap-http.mjs` protect the corrected
borrow semantics. The strict coroutine scanner also rejects reintroduced
plain copies in both native login handlers.

#### Targeted C++ and disposable PostgreSQL validation status (2026-11-11)

**22 existing compiled C++ tests passed** on the isolated server: nine native
TLS/BER LDAP loopback checks, eleven native authentication service tests,
one native PostgreSQL deadline test and one synchronous-API rejection test.
These are **prebuilt binaries**, not a compilation of the latest source
changes, so they cannot qualify the experimental runtime or certify the
new security fixes.

A secure disposable PostgreSQL recovery fixture was attempted via
`python3 scripts/run-disposable-postgres-recovery-tests.py`. It correctly
refused to run the temporary PostgreSQL instance with root privileges, but
the remote command environment denied its OS identity switch with
`runuser: cannot set user id: Operation not permitted`. No PostgreSQL
instance was started and no production connection was attempted. A separate
33-case CTest selection included **27 skipped database-dependent cases**.
CTest can show "100% passed" while counting these skips as nonfailures;
**the skipped tests are explicitly NOT accepted as SQL validation**.
No disposable PostgreSQL SQL regression was certified by these attempts.

`cmake -S . -B cmake-build-gcc-release` succeeded with GCC 16.2.
Configuration invalidated sixteen stale GCC module BMI files. Full native
C++ recompilation and linking were deliberately not started because this
rebuild fans out through module dependencies and the previous attempt
required hundreds of translation units. Keep `NOT_APPROVED` and 17 strict
blocking findings until isolated DB runner permissions, a bounded
module-build environment, live HTTP/TLS LDAP/SQL E2E, and benchmark
acceptance are genuinely resolved.

#### RAII erase of temporary authentication HMAC material (2026-11-11)

Two existing signing/binding operations retained browser- or provider-secret
bytes in normal `std::string` buffers. `AuthenticationHttpApi::preauthBinding`
constructed `bindingToken || NUL || subject` for SHA-256, then returned
without erasing that temporary. The X OAuth 1.0a HMAC-SHA1 signer kept the
percent-encoded consumer/token signing key in a plain string and used
`std::ranges::fill` after signing. A compiler may eliminate a dead-store
wipe, and an exception could skip it entirely.

Both operations now install noncopyable RAII guards as soon as the sensitive
buffer is constructed. Their destructors call `foundation::secureWipe`,
covering normal return and exception unwinding. X OAuth additionally erases
the key immediately after HMAC computation, rather than retaining it while
the Authorization header is assembled. The source tests in
`scripts/test-preauth-signing-material-scrub.mjs` and the strict coroutine
scanner prevent regression. Three **prebuilt** X OAuth C++ tests passed; they
do not certify compilation of the newly modified signer. No network,
Production service, release or main-branch change was made.

#### Single-owner native persisted bearer handoff (2026-11-12)

The coroutine PostgreSQL session service had an unnecessary protected-bearer
copy on each return from `issueAsync` and `issueReplacingAsync`. Both
methods called `issued->token().clone()` after durable persistence, allocating
a second sensitive buffer inside the coroutine frame. The native
`CoroutineSessionGrant` now exposes an rvalue-only
`takeToken() && noexcept` method that transfers the same `SecretString`
owner into the provider-neutral `CoroutineIssuedSession`, retaining the
existing ID and public issuer SPI. Both variants invoke
`std::move(*issued).takeToken()` after successful persistence; error paths
remain fail-closed and transfer no token. This avoids one secret allocation
and copy per successful issuance/replacement, but no throughput or latency
improvement is claimed without actual benchmark measurements.

A new C++ GTest `PostgresCoroutineDomainTest.
NativeSessionGrantTransfersBearerWithoutCloning` checks moved-from emptiness,
retained identifier, bearer contents and buffer ownership for a 64-byte token;
the JS source contract `scripts/test-coroutine-session-token-transfer.mjs`
and the strict acceptance scanner reject a future return to cloning.
The new GTest has **not yet been compiled** because of GCC module rebuild
requirements. A previous CTest filter found no registered
`PostgresCoroutineDomainTest` tests in the current build directory; that
result is not a test pass. The remote command allowlist also declined direct
execution of the prebuilt `openproof_postgres_domain_tests` executable.
Do not claim E2E SQL acceptance or a completed coroutine migration.

#### Disposable PostgreSQL acceptance must execute SQL, not skip it (2026-11-12)

The auth-transaction SQL fixture previously trusted a zero CTest exit code:
CTest can exit successfully even when every PostgreSQL integration case was
reported `SKIPPED` (or when no tests were discovered). Both the auth and
canonical SQL fixtures now write JUnit results and **reject missing/empty
testcase output or any `<skipped` testcase**, in addition to CTest's normal
nonzero-failure status. When executed as uid 0, the fixture also checks
`runuser -u postgres` capability **before** allocating a temporary
directory, refusing a restricted root shell rather than leaking a fixture
directory or falling back to any host/Production PostgreSQL. The fixtures
continue to bind only to private temporary Unix-domain sockets, never TCP.
The source-only regression `scripts/test-disposable-postgres-acceptance.mjs`
guards these invariants.

A bounded build attempt for the PostgreSQL domain test target on this server
expanded to **396 Ninja steps** due stale GCC 16 module dependencies. It was
terminated deliberately after 17 dependency-scan steps and its SIGTERM exit
was confirmed. No compiled result or benchmark may be claimed from it.
Remote command restrictions prevent executing the Bash fixture directly,
and the restricted root runtime cannot change OS identity to `postgres`.
Neither native SQL E2E nor fresh C++ acceptance has passed on this host.

#### Native account/recovery HTTP credential erasure and MIME tightening (2026-11-12)

Two opt-in coroutine HTTP adapters previously rejected requests before
`gateway::takeSessionCredential()` on rate limiting or disabled-route
branches. That meant request-owned `Authorization` and `Cookie` bytes could
reach ordinary `std::string` destruction without an explicit secure wipe.
`CoroutineAccountSessionAdapter` now installs a noncopyable RAII header
wipe guard in `handleAsync`, `sessionList`, and `sessionRevoke`.
`CoroutineRecoveryCodeHttpAdapter` does likewise in its synchronous
fail-closed entry, async dispatch and issuance. The guards erase both
credential header classes on normal and exceptional exits, while the
existing `takeSessionCredential` path still moves an accepted credential
into an auto-wiping `SecretString` before suspending.

The native account session-revoke JSON parser and the existing legacy
account JSON parser also now require the exact `application/json` media
type, optionally followed by `;` parameters, rather than accepting arbitrary
prefixes such as `application/json-invalid` or `application/jsonp`.
The new C++ unit case
`AccountCoroutineSessionHttpTest.RevokeRejectsLookalikeJsonMimeTypes`
checks denial without revocation and acceptance of `application/json;
charset=utf-8`. The source contract test
`scripts/test-native-http-credential-erasure.mjs` and strict coverage
scanner guard early-denial credential handling and media-type matching.
These source tests are **not** evidence of a successful fresh C++ build;
the native GTest has not been recompiled and production was not changed.

#### PostgreSQL-native session mutation early-denial scrubbing (2026-11-12)

`sessionMutation` (native rotate/logout/logout-all) previously evaluated its
IP rate-limit and POST method restrictions *before*
`gateway::takeSessionCredential`, so invalid requests could be disposed
without an explicit wipe of the request-owned bearer or cookie header.
A noncopyable RAII guard now installs before either check and securely wipes
both headers on normal and exceptional exits. The existing accepted-credential
path remains single-owner `SecretString`. The route-boundary contract test
and strict migration scanner validate that the guard precedes rate limiting
and credential extraction. This change requires fresh C++ validation before
deployment; no Production listener is modified.

#### Native first-party password/TOTP verification scrub before await (2026-11-12)

The experimental `AuthenticationHttpApi::verifyAsync` route previously
parsed password, TOTP and recovery code into independent `std::string`
copies; left the matching Boost.JSON strings and raw request body alive;
and copied continuation/previous-session cookie credentials into temporary
unprotected storage. These buffers could remain live across two coroutine
suspension points for native provider verification and PostgreSQL session
issuance. `requiredString` also copied its parsed JSON value into a
redundant Boost.JSON temporary through plain `auto`.

A request-owned RAII guard now scrubs body, Authorization and Cookie headers
on normal and exceptional exits, and both native dispatch and login/verify
install it before any early-denial checks. A parsed-JSON guard erases
`password`, `totp` and `recovery_code` values even when the request
fails field validation. Validated string and optional-string copies also
have independent noncopyable guards. On successful completion parsing, the
native handler moves the one-time continuation and old session bearer into
`SecretString`, clears the parsed JSON and request-owned buffers **before**
`co_await completeAsync`, and continues to use the atomic native
`issueReplacingAsync` session grant. Native challenge creation keeps its
random browser-binding token in an auto-wiping `SecretString` across the
asynchronous transaction write. Shared `cookieValue` now validates the
whole cookie header using a `string_view` before allocating the returned
credential, so duplicate-cookie rejection cannot strand a copied secret.

The source regression suite
`scripts/test-coroutine-native-auth-secret-scrub.mjs` and the strict scanner
check exact cleanup ownership and ordering. The change does **not** establish
that the new C++ coroutine implementations compiled, passed live HTTP/LDAP
or PostgreSQL E2E, or produced benchmark improvements. All pre-existing
17 migration blockers remain active; Production still runs the previously
installed application binary.

#### Short secret string move: residual inline-buffer bytes (2026-11-13)

An additional low-level secret-lifetime audit identified a specific gap in
`foundation::SecretString` and `identity::provider::CredentialValue`.
Moving a short `std::string` (for example a six-digit TOTP) can copy
its small-string-optimized characters and set the source's length to zero,
without clearing the remainder of the source's inline buffer. Calling
`secureWipe(data(), size())` **after** that move consequently wipes zero
bytes, although most characters may still be present in the source object.

`foundation::wipeMovedFromString` now makes a best-effort, standard-library
safe correction: if the original length fits the moved-from string's
**current capacity**, it resizes the moved-from object back to the original
length, explicitly wipes only its valid elements, then clears it. If
ownership of a heap buffer transferred (and its prior size does not fit
the moved-from capacity), the destination will wipe that owned buffer
normally. The helper never writes beyond `std::string::size()`, and a
failed resize does not throw from cleanup. The source move constructor,
move assignment and rvalue-owning constructor in `Secret<T>` use this
path when `T=std::string`; non-string, contiguous secret types retain
their earlier behavior. `CredentialValue` likewise uses the helper for
rvalue construction and both moves, preserving a distinct constructor for
intentionally copied caller-owned lvalues.

The new native C++ unit cases in `tests/foundation/secret_test.cpp` and
`tests/identity/provider_test.cpp` inspect the *object representation*
for residual **suffix bytes** after short-string moves; checking the
whole value is insufficient because libstdc++ often zeros the first
byte during a move. The source contract
`scripts/test-secret-small-string-move-wipe.mjs` complements these tests.
The tests are not substitutes for fresh GCC16/C++26 compilation and do not
prove erasure of allocator copies, swapped pages or core dumps.

This security hardening is part of the unapproved development branch;
it is **not** a completed migration finding or a Production deployment.

#### Separate opt-in native Account session routing and DNS deadline gate (2026-11-16)

The native Account HTTP session overlay was previously instantiated only
inside the `OPENPROOF_EXPERIMENTAL_NATIVE_LDAP=1` composition branch. This
incorrectly tied provider-neutral account session list/revoke migration to
an unrelated LDAP login setting. The composition root now validates an
independent `OPENPROOF_EXPERIMENTAL_NATIVE_ACCOUNT_SESSIONS=0|1` flag
**before** database connection/migration, and requires account management
to be configured when it is enabled. With only this flag set, the runtime
constructs the bounded coroutine PostgreSQL session repository/issuer and
the Account HTTP adapter without creating LDAP authentication transactions
or canonical finalizer pools. LDAP-only and combined opt-in retain their
original fail-closed native authorization path and HMAC key derivation;
both flags remain **off by default**, and no live service was reconfigured.

The Gateway native HTTPS/HTTP proxy now rechecks the *absolute deadline*
after awaitable DNS completion even if DNS returned success. A DNS
completion racing the timeout must not start an additional TCP/TLS
connection. This is a correctness change in the native proxy, **not**
removal of the blocking legacy proxy façade.

Updated source-contract tests cover both independent and combined
account/LDAP composition and the DNS timeout gate. The LDAP scanner now
recognizes the actual exact-path vector passed to the route overlay; it
still reports the authentic remaining blocker, that LDAP is experimental
and default-disabled pending compiled and isolated LDAP/PostgreSQL E2E.
Older fixture and enterprise test expectations were updated to assert the
existing stronger isolation/startup cleanup semantics rather than their
obsolete syntax. The complete JS/source-contract suite passed
**150/150**, and the protocol-neutrality checker passed; neither proves
fresh GCC C++26 compilation or isolated SQL/LDAP acceptance.

**Release remains NOT_APPROVED (17 blocking findings).** No `main`,
Production, active services or containers were modified.

#### Fail-closed native listener credential erasure (2026-11-16)

When an exact-path CoroutineRouteOverlay denies a route due to unavailable
native dependencies, **both** synchronous compatibility entry and direct
`handleAsync` denial now overwrite request-owned Authorization, Cookie
and body buffers. The direct, disabled /metrics coroutine path performs
the same scrub. The native PostgreSQL session listener's synchronous
fail-closed entry and its revoked async fallback also scrub all three
classes before returning 503. Previously, these branches rejected the
request but could leave bearer material in the request allocation until
destruction. Tests in
`scripts/test-coroutine-native-capability-defaults.mjs` and
`scripts/test-native-http-credential-erasure.mjs` check the exact
denial paths without weakening native opt-in gates.

This is **boundary security hardening**, not migration completion:
C++26 rebuild and HTTP loopback verification remain pending, and legacy
synchronous repository/provider surfaces are still blocking findings.

#### Independent opt-in native Web3 login composition (2026-11-16)

`OPENPROOF_EXPERIMENTAL_NATIVE_WEB3_LOGIN=0|1` is now validated
before connecting to PostgreSQL or applying migrations. When explicitly
set to `1`, with authentication enabled, the runtime assembles the
coroutine PostgreSQL transaction repository, canonical finalizer and
session issuer even if enterprise LDAP is disabled. It constructs a
native-only `Web3AuthenticationHttpApi` above the enterprise native
handler and exposes exactly `POST /auth/web3/start` and
`POST /auth/web3/complete` through the per-request native overlay.
This uses the already implemented `beginAsync`, `completeAsync` and
`issueAsync` methods; it never dispatches the old synchronous Web3
facade from the native request. LDAP paths are now included only when
the LDAP opt-in is set, and Account session paths only with the separate
Account opt-in. This avoids enabling unrelated native routes by
configuring Web3 alone.

**Not migrated:** legacy browser-handoff ticket issue/redemption,
account-connection ceremonies, and synchronous provider compatibility
facades. The native Web3 handler rejects unsupported handoff tickets and
presentation-profile writes before consuming one-time challenge material.
No default behavior or running application has been changed. Route
composition and gating have source-contract tests in
`scripts/test-coroutine-native-web3-runtime.mjs`.
A real GCC16 C++26 rebuild, isolated PostgreSQL/wallet HTTP E2E and
operational verification are required before enabling the opt-in.
The separate Gateway HTTP test build consumed substantial resources
without completing the named-module compilation and was stopped;
**it is not a passing C++ test**.

This change is a development-branch increment, not acceptance of the
entire Web3 provider or HTTP plane. The strict gate remains
`NOT_APPROVED` with 17 blocking findings.

#### Independent native authentication session mutations (2026-11-16)

A fourth independently validated runtime opt-in,
`OPENPROOF_EXPERIMENTAL_NATIVE_AUTH_SESSIONS=0|1`, allows **only**
`POST /auth/session/rotate`, `POST /auth/logout`, and
`POST /auth/logout-all` to use the existing coroutine PostgreSQL
session service instead of the synchronous SessionService. It is
validated before migrations and requires configured authentication;
it is disabled by default. This path uses the same session HMAC key
derivation and authoritative persisted session policy.

`CoroutineSessionListenerStack` now composes above the native Web3/LDAP
handlers when this flag is enabled, and below the independently enabled
Account session adapter. The stack's synchronous entry *always denies*;
its continuation to Web3/LDAP checks request-scoped native capability
again and never calls a synchronous fallback. The exact-path overlay
restricts dispatch to the opt-in endpoints. Configuring this flag
alone does not silently enable LDAP, Web3, Account session listing,
password login, MFA, OAuth or recovery-code issuance. The existing
`openproof_postgres_async_listener` target is linked into the development
server so that the feature is truly composed, without modifying its
runtime default or production process.

The native session loopback C++ suite
`tests/storage/postgres_coroutine_network_test.cpp` already covers
real Beast HTTP route behavior for rotate and logout. The new source
contract `scripts/test-coroutine-native-auth-session-runtime.mjs` verifies
the independent runtime flag, stack order, exact paths, async service
calls and CMake linkage. **Fresh GCC16 C++26 compilation and isolated
end-to-end tests are still mandatory**: these structural tests do not
establish that the server rebuild is passing. The strict migration
status remains `NOT_APPROVED`, with 17 blocking findings.

#### Web3 coroutine credential ownership before suspension (2026-11-16)

The experimental native Web3 login boundary now owns the browser
binding token in `foundation::SecretString`, and both native start and
complete requests wipe their raw body, `Authorization`, and Cookie
headers on every return. In `completeAsync`, the SIWE message/signature
are moved into auto-wiping provider `CredentialValue` parameters; the
continuation is transferred to a `SecretString`, while copied cookie
tokens and parsed Boost.JSON one-time proofs are securely erased
**before** suspending for verification. The request's already-captured
client context and correlation remain available. Duplicated or
malformed cookies now create no extra temporary plaintext string during
parsing. This also retains existing legacy cookie semantics.

`scripts/test-coroutine-native-web3-secret-scrub.mjs` checks the exact
ownership and await-order contract. Source-level tests alone are not
evidence of freshly compiled C++26 or isolated wallet/SQL E2E; these
release gates remain open.

#### Gateway translation-unit decomposition for bounded GCC 16 builds (2026-11-16)

The gateway's approximately 41 KiB single implementation unit formerly
instantiated Beast HTTP listener, TLS proxy, and native coroutine routing in
one GCC 16 C++26 module implementation. With an ongoing module build taking
many hours on the single-core test host, this created a serious bottleneck
to release qualification.

The same named module `openproof.gateway.http` now has separate
implementation units: `http.cpp` (Beast HTTP listener),
`http_proxy.cpp` (TLS proxy), and `http_coroutine.cpp` (route overlay,
metrics and gateway coroutine adapters). The CMake target links all three,
and the coroutine scanner explicitly concatenates the units so that moving
the old blocking `context.run()` facade cannot hide its blocking finding.
The TLS-specific headers are limited to the proxy. Public module
declarations, wire protocol and native opt-in defaults were not changed.

`scripts/test-gateway-translation-unit-split.mjs`,
`scripts/test-native-gateway-tls-completion.mjs` and
`scripts/test-coroutine-native-capability-defaults.mjs` validate the
decomposition, bounded network framing and native capability gates at
source-contract level. Real C++26 compile/link and loopback tests are
**not yet passing for this split**: an unrelated long-running build in the
shared development checkout prevented a fresh isolated rebuild during
this session. No build success is inferred from CMake source inspection.
Production remains unchanged. The legacy blocking compatibility facade
remains a release blocker, and the release gate is NOT_APPROVED.

#### GCC 16 gateway coroutine-frame diagnostic resolved (2026-11-16)

A seven-hour stalled OpenProof test compilation was terminated via its
isolated Remote Operations build session. No production processes or
unrelated projects were stopped. The development checkout was cleanly
fast-forwarded to the verified GitHub commit `543bbd1` and the
temporary stash created for this Git synchronization was dropped,
preserving unrelated historical stashes.

A fresh, limited GCC 16.2 C++26 compile of
`http_coroutine.cpp.o` exposed
`-Werror=mismatched-new-delete` in Boost.Asio's aligned
`awaitable_frame_base` allocation. The same false-positive diagnostic
was previously resolved in the native PostgreSQL adapters by disabling
compiler inlining at the translation-unit level. Added GCC-only
`-fno-inline` **solely** to `http_coroutine.cpp`, preserving
`-Werror` and all other security/quality diagnostics across the project.
The formerly failing object then **compiled successfully** with the
existing C++26 RelWithDebInfo configuration. Source-contract
regressions verify this narrow scope.

The split TLS proxy and listener compilation, full module link,
fresh HTTP loopback E2E and full SQL/LDAP release acceptance remain
separate required checks. This fix does not close the migration gate,
which still reports 17 findings.

#### GCC 16 Gateway build bottleneck closed at library scope (2026-11-16)

The original OpenProof test build had remained at gateway C++ compilation
for more than seven hours. It was terminated cleanly, and a new isolated
three-object build was performed against the existing GCC 16.2
`RelWithDebInfo`, `-std=c++26`, `-Werror` toolchain. The first attempt
revealed a GCC false-positive `mismatched-new-delete` diagnostic arising
from inlining Boost.Asio's aligned coroutine allocation. A per-source
`-fno-inline` workaround, restricted to GCC 16.x and the three gateway
implementation units only, preserves all diagnostics and public module
interfaces. The three **fresh native compiler outputs** succeeded:
`http_coroutine.cpp.o` (previous diagnostic eliminated),
`http_proxy.cpp.o` (about 124 seconds), and `http.cpp.o` (about 65
seconds). A subsequent `openproof_gateway_http` target build linked
`libopenproof_gateway_http.a` successfully.

This is proof of a *compiled and linked gateway static library*, not yet
proof of a rebuilt `opp` executable, complete HTTP listener integration
tests, HTTPS identity/timeout E2E, or a release performance benchmark.
Compiler inlining is disabled only on GCC 16 due to the observed compiler
behavior. A release-grade performance comparison with the baseline remains
a mandatory acceptance gate before Production changes.

#### Native gateway absolute-deadline completion and overflow (2026-11-17)

The gateway coroutine TLS/plain-HTTP transport now uses a transport-local
`saturatingSteadyDeadline` utility rather than adding a caller-provided
millisecond duration directly to a nanosecond steady clock. An extreme
`milliseconds::max()` request therefore saturates at the maximum monotonic
time point instead of wrapping into an immediately expired deadline. The
utility also rejects nonpositive budgets. The native upstream exchange
rechecks the **same absolute deadline** after constructing the outbound
request, after asynchronous write, and after asynchronous read—even when
those operations report success. Timed-out operations may not start a new
read or accept an over-deadline response.

The exact production utility is exercised by a new **standalone GCC 16.2
C++26 CMake/CTest binary** in
`tests/gateway/standalone_deadline`: 1/1 native test passed with warnings as
errors and the test runtime linked statically. A separate Beast loopback
integration regression was added to
`tests/gateway/http_integration_test.cpp` for an extreme caller budget.
Source-contract tests cover post-I/O deadline gates, and all 173 JS
coroutine/native/security contract tests pass. The protocol-neutrality check
passes and the three legacy SQL checksums are unchanged.

The standalone test does **not** verify the rebuilt named-module/TLS proxy
or the new Beast loopback integration binary, and it does not clear the
legacy synchronous facade. The strict coroutine acceptance remains
`NOT_APPROVED` with 17 outstanding blockers.

#### Native OAuth/OIDC public discovery slice (2026-11-17)

`OPENPROOF_EXPERIMENTAL_NATIVE_OIDC_DISCOVERY=0|1` is a new independent,
default-disabled cutover for the public `GET` and `OPTIONS` routes
`/.well-known/openid-configuration` and `/.well-known/jwks.json`.
Its flag and OIDC configuration preconditions are validated before opening
PostgreSQL. Once the configured `OpenIdProvider` exists, the runtime obtains
the same issuer metadata and JWKS that the synchronous OAuth API serves;
a JWKS construction error fails server startup instead of returning a
partially configured key set. The documents are snapshotted before listener
startup. Their keys are immutable during this process lifetime; rotations
require a restarted instance with the updated signing-key configuration.
The native handler reads no SQL, uses no synchronous OAuth facade, and
preserves the existing public no-store/CORS/security headers and GET/OPTIONS
response codes. The native route overlay includes only these two explicit
well-known paths and preserves the previously configured Web3/LDAP/Account
native fallback chain. Unsupported verbs on the opted-in exact paths fail
closed; all stateful OAuth operations continue on the compatibility workers.

`src/oauth/http/coroutine_discovery_http.cpp` is linked into the OAuth HTTP
target, and a new source-contract test verifies independent feature gating,
key initialization, route exactness, OAuth response metadata and credential
scrubbing without damaging the native fallback's incoming credentials.
The full JS source/security suite passed 178/178; protocol-neutrality passed.

**Compile/E2E caveat:** this checkout has no retained C++ build directory.
A new GCC16 CMake configuration reached dependency discovery but could not
find Boost 1.88+ (the server's system package is Boost 1.83); no native
OAuth binary or HTTP E2E was compiled or executed this run. Do not lower
the required Boost version to evade this gate. All other OAuth/OIDC routes
remain synchronous, and the strict migration scanner remains
`NOT_APPROVED` with 17 findings.

#### GCC 16.2 / Boost 1.88 development build resolution (2026-11-17)

The missing dependency from the first CMake attempt was **not** an absent
Boost 1.88 installation; it was an incorrectly selected system Boost 1.83.
The host already has the required private, pinned tree at
`/opt/genyleap/openproof/.deps/boost-1.88-install`. Configure the isolated
development checkout with the explicit prefix (replace the prefix on other
hosts, rather than reducing the protocol's minimum Boost version):

```sh
cmake -S . -B /tmp/openproof-dev-boost188-20261117 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/gcc.cmake \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DOPENPROOF_BUILD_TESTS=ON \
  -DOPENPROOF_ENABLE_EXPERIMENTAL_CONTRACTS=OFF \
  -DCMAKE_PREFIX_PATH=/opt/genyleap/openproof/.deps/boost-1.88-install
```

CMake then **configured successfully** with the unchanged GCC 16.2
production-stability toolchain, Boost 1.88 and tests enabled. The
production `src/oauth/http/coroutine_discovery_http.cpp.o` subsequently
**compiled successfully** in that isolated tree, together with the
prerequisite C++26 module interfaces. This proves the native adapter can
compile; a separate focused native GTest runner now checks its actual
GET/JWKS/OPTIONS and security-fallback behavior when compiled and run.
No production server, database or `main` branch was changed.

#### GCC 16 OAuth partition build recovery in a clean Ninja tree (2026-11-17)

During the first fresh Native OIDC GTest build, GCC/CMake built
`service.cppm.o` but its corresponding
`openproof.oauth-service.gcm` module BMI was missing when
`oauth.cppm` imported `openproof.oauth:service`. This was a genuine
build failure and **not** an OAuth protocol or C++ API error. Explicitly
building the two prerequisite objects with the same isolated CMake build
configuration regenerated the missing BMI, after which the primary OAuth
module interface compiled successfully:

```sh
cmake --build /tmp/openproof-dev-boost188-20261117 \
  --target src/oauth/CMakeFiles/openproof_oauth.dir/service.cppm.o -j 1
cmake --build /tmp/openproof-dev-boost188-20261117 \
  --target src/oauth/CMakeFiles/openproof_oauth.dir/oauth.cppm.o -j 1
```

The module ABI revision and public interface were unchanged, and no
missing BMI was copied from a different source/build fingerprint. An
isolated native HTTP GTest target
`openproof_native_oidc_discovery_tests` was added to verify real
asynchronous GET/OIDC/JWKS, OPTIONS, invalid-verb denial and native
provider fallback without accessing PostgreSQL.

#### Executed Native OIDC coroutine regression (2026-11-17)

A focused, real GCC 16.2 / C++26 GoogleTest runner was compiled, linked
and executed from the isolated Boost 1.88 development tree:

```sh
cmake --build /tmp/openproof-dev-boost188-20261117 \
  --target openproof_native_oidc_discovery_tests -j 1
ctest --test-dir /tmp/openproof-dev-boost188-20261117 \
  -R '^FocusedNativeOidc\.' --output-on-failure -j 1
```

**Result: 5/5 CTest tests passed.** The production
`CoroutineOidcDiscoveryAdapter` was exercised through a real Asio
`io_context` for anonymous GET discovery/JWKS JSON and policy headers,
OPTIONS preflight, unsupported-method fail-closed behavior, native
provider delegation preserving its bearer and cookie input, and direct
legacy-entry rejection with no synchronous handler calls. This is
genuine C++ coroutine runtime testing, rather than only a source contract
or pre-existing binary. The target links the same OAuth HTTP and Gateway
libraries used by the application. It does **not** establish a socket-level
HTTP E2E, rebuilt application executable, SQL/LDAP E2E, or full OAuth
conversion; those remain separate release gates.

#### Native OIDC listener wire integration acceptance (2026-11-17)

The focused GCC16/Boost1.88 test binary was extended with **actual
ephemeral-loopback Beast HTTP listener tests**, not only direct calls.
It starts `BeastHttpServer` on `127.0.0.1:0` (private ephemeral socket)
and sends real HTTP/1.1 requests over TCP. It validates public
Discovery/JWKS GET responses, security/CORS headers, OPTIONS 204,
unsupported JWKS POST rejection without a synchronous fallback call,
and that a distinct native Web3 route receives its bearer, cookie,
and request body intact. The server is stopped in each test.

`ctest --test-dir /tmp/openproof-dev-boost188-20261117
-R '^FocusedNativeOidc\\.' --output-on-failure -j 1`
completed with **7/7 tests PASS** from the freshly linked C++26 binary.
No production server, external identity provider or PostgreSQL instance
was contacted. This closes the *focused OIDC read-only listener wire
verification*, but not the full OAuth HTTP migration, full application
E2E, or the 17 existing release-blocker findings.

#### Public federated provider catalog native slice (2026-11-18)

Added a provider-neutral and independent, default-disabled cutover via
`OPENPROOF_EXPERIMENTAL_NATIVE_PROVIDER_CATALOG=0|1` for the **exact**
`GET /auth/providers` endpoint. An invalid flag, or enabling it while
authentication is disabled, fails before any database connection or
migration. The composition root snapshots the same redirect and
challenge-response provider classifications as
`FederatedAuthenticationHttpApi::providers()` from the validated
registry **once before starting HTTP workers**. The resulting JSON is
immutable for the lifetime of that server instance. Consequently no
PostgreSQL, external provider network request, registry mutex or
synchronous federated facade is reached on the HTTP reactor.

`CoroutineProviderCatalogAdapter` in
`src/authentication/http/coroutine_provider_catalog_http.cpp` has an
independent CMake library and a fail-closed synchronous entry point.
The listener's existing route overlay only opts `/auth/providers` into
native handling. The adapter denies direct misuse and does not delegate
unsupported native calls to a synchronous handler. Other explicitly
enabled native routes continue via `co_await` with their request-owned
cookies and bearer headers intact. The public catalog request's ignored
body/cookie/authorization buffers are scrubbed. All federated login,
callback, linking and token operations retain the existing synchronous
compatibility path; this change must not be interpreted as their migration.

**Executed acceptance evidence:** GCC 16.2 C++26 / Boost 1.88
`openproof_authentication_async_catalog_http` compiled and linked in
`/tmp/openproof-dev-boost188-20261117`. The freshly built
`openproof_native_provider_catalog_tests` runner passed **4/4 CTest
tests**, including two real 127.0.0.1 TCP/Beast HTTP listener tests,
fail-closed route/method rejection and native Web3 fallback credential
preservation. Four dedicated composition/security contract tests also
passed. The full application `opp` rebuild and production readiness
are separate gates, not proven by these focused tests. This is a useful
native route slice, **not** closure of the scanner's 17 original
blocking findings.

#### Native provider catalog composition-root compile follow-up (2026-11-18)

After the independently tested adapter was committed, its server startup
wiring in `apps/opp/main.cpp` was compiled with the actual C++26 GCC16
module graph. The first compile surfaced a genuine
`-Werror=shadow` collision with an existing outer `providerId`;
the new snapshot loop variable was renamed `registeredProvider`.
The O2 build of the oversized composition root subsequently consumed
extensive compiler time under host contention and was terminated
without touching production services. GCC16-only `-fno-inline` was
then confined to **`apps/opp/main.cpp`** (startup composition only),
retaining `-O2`, `-Werror` and all normal diagnostics. The fresh
object target

```sh
cmake --build /tmp/openproof-dev-boost188-20261117 \
  --target apps/opp/CMakeFiles/opp.dir/main.cpp.o -j 1
```

then **compiled successfully** with exit code 0. The compilation
uses the same pinned Boost 1.88 CMake prefix as the focused CTest
runner. This is a genuinely rebuilt server composition translation
unit, **not** a fully linked `opp` executable or a production
performance comparison. A full app link, startup smoke test, and
benchmark of the GCC16 main-TU inlining tradeoff remain release gates.
No LDAP/SQL E2E acceptance or broader provider migration is implied.

#### Main/Coroutine security + RC7 integration audit (2026-11-18)

The independently updated branches were compared against **actual remote**
`origin/main=3635f83c1ae683a4f83d3dbd8f0fb1c82b85690c` and
`perf/openproof-full-optimization-20261026=f7138a28b22984cd28f698a159d9280d3df7447d`
at the start of this integration; future runs must fetch both remote heads
afresh, rather than treating those SHAs as fixed anchors.

The main-branch wallet self-provisioning change
`ce150ef0ec553f92b377428b041dde9f8e8a2dbf` was confirmed to be
**source/test equivalent** to the coroutine branch change
`f7138a28b22984cd28f698a159d9280d3df7447d`. The switch
`OPENPROOF_ETHEREUM_WALLET_SELF_PROVISIONING=false` applies through
the provider-neutral operator trust policy, so previously linked wallets
retain login but unlinked wallets cannot self-register. Defaults remain
backward-compatible unless an operator explicitly opts out. Related
main changes also have independently integrated coroutine counterparts:
owner-only tenant member enumeration (`a4ab284` / `581832f`),
failed signup delivery cleanup (`9fadb44` / `7b509e4`), and
Docs MCP dependency-lock security (`e3064a0` / `b962d3e`);
the current patched Docs MCP lockfile and the account-service source
match main. Do not cherry-pick these fixes a second time or overwrite
the extended coroutine implementations with legacy files.

Main's `1.1.0-rc7` release metadata commit
`02d48ac5d466b227d18e8b2687c6b4756ca40b80` was applied
without changing native runtime code to the coroutine development
branch as `8d8ae29da1d7c8228d5cfd1bf5a9894e0380c135`.
It aligns `VERSION`, OpenAPI, README, changelog, installation
handbook, JavaScript/Kotlin SDK versions, and Docs MCP version assertions.
This is **development metadata parity**, not an authorized RC7 release,
production deployment, merge to `main`, or closure of release blockers.

A freshly recompiled real GCC 16.2/C++26 GTest runner now also covers the
operator's wallet registration policy through the native
`AuthenticationService::beginAsync()/completeAsync()` calls. Two
additional tests validate both (1) retained linked-wallet login versus
first-time unlinked-wallet rejection, without invoking synchronous
provider methods or creating a canonical link, and (2) explicitly
authorized linking of a previously unseen verified wallet to an
*existing* canonical identity followed by successful native login.
Both scenarios run through the test-only in-memory coroutine canonical
finalizer and **do not** use PostgreSQL; the production PostgreSQL native
finalizer independently rejects missing canonical links. Results:
`ctest -R '^TrustedAsyncAuth\\.'` **15/15 PASS**, plus previously
linked OIDC/catalog HTTP CTests **11/11 PASS**. The core policy and
migration scanner remain separate acceptance gates; full database
and network-provider E2E are not asserted here.

Every future hourly development run must compare the latest remote
`main` and coroutine heads for new upstream fixes and integrate missing
relevant changes carefully before building further coroutine migrations;
never blindly merge or overwrite native coroutine code.

#### Rebuilt native PostgreSQL 16 E2E on isolated Docker (2026-11-18)

The GCC 16.2 / Boost 1.88 / C++26 development tree
`/tmp/openproof-dev-boost188-20261117` compiled and linked the native
`openproof_postgres_async_tests` and
`openproof_postgres_async_auth_transaction_tests` executables. The real
`openproof_postgres_async_repository` and
`openproof_postgres_async_http` libraries and
`openproof_postgres_domain_tests` executable were also compiled and linked
from current sources, not reused from a previous build fingerprint.

The restricted remote host cannot drop UID from root to `postgres`
(`runuser: cannot set user id: Operation not permitted`). An attempted
private Unix-socket fixture therefore **failed safely before launching
any database**. No running system PostgreSQL service was accessed or
modified. The pre-existing disposable Docker PostgreSQL 16 fixture was
instead updated to accept `--build-dir` with a checked
`CMAKE_HOME_DIRECTORY`, and a `--native-only` mode for the actual
newly compiled native SQL binaries. It rejects occupied test ports,
pre-existing named containers, inherited libpq and GTest overrides,
missing test executables, skipped or incomplete test results, and any
native result with fewer than 32 passed tests. It uses a disposable
`postgres:16` image, tmpfs-backed data, bounded subprocesses, and
`127.0.0.1:55432` only; the container is removed on exit.

Executed **real PostgreSQL** commands and results:

```sh
cmake --build /tmp/openproof-dev-boost188-20261117 \
  --target openproof_postgres_async_tests \
           openproof_postgres_async_auth_transaction_tests -j 1
python3 scripts/ci/test-local-coroutine-docker.py --native-only \
  --build-dir /tmp/openproof-dev-boost188-20261117
# PASS: 32 native libpq, pool and session SQL tests
# PASS: 4 native authentication-transaction SQL tests
# PASS: disposable test container removed

cmake --build /tmp/openproof-dev-boost188-20261117 \
  --target openproof_postgres_domain_tests -j 1
python3 scripts/ci/test-local-coroutine-docker.py \
  --build-dir /tmp/openproof-dev-boost188-20261117
# PASS: 32 native SQL tests, 1 full native domain repository test
# PASS: disposable test container removed
```

**Unique real PostgreSQL native GTests: 37/37 PASS across these
executions**, none skipped. The full domain integration applies real
OpenProof schema migrations solely inside the disposable container and
checks native/legacy session repository interoperability, canonical
ownership, HTTP session mutation boundaries, replay rejection,
revocation, persistence and rollback behavior. The fixture verifies
the server's expected cluster name and data directory independently.
Five additional no-database native PostgreSQL tests also passed
on CTest; source-level disposable acceptance guards passed 8/8.

**Scope remains narrow:** the legacy synchronous `PQexec` and pool
contracts are still present for compatibility, and the 17-finding
strict coroutine scanner is still `NOT_APPROVED`. This evidence
proves actual native PostgreSQL SQL and session-domain operation on
a disposable database, not full federated OAuth/LDAP HTTP E2E,
removal of legacy blocking facades, or release approval. `main`
and Production were not changed.

### Native federated OAuth start: compiler and TCP loopback checkpoint (2026-11-19)

The previously blocking `GET /auth/federated/start` first leg has a separate,
operator-opt-in `CoroutineFederatedStartAdapter` which awaits the real
`AuthenticationService::beginAsync` and rejects an untrusted or non-native
redirect provider before any synchronous provider execution. The adapter
preserves server-bound continuation/binding/transaction/challenge/return
cookies and the registered provider's HTTPS authorization redirect. Invalid
or ambiguous query parameters and nonlocal redirect targets fail closed.
The option `OPENPROOF_EXPERIMENTAL_NATIVE_FEDERATED_START=1` defaults OFF;
the route's compatibility handler is not modified when it is off.

Validation on a separate detached worktree with
`/opt/gcc-16.2.0`, Boost 1.88 and a clean RelWithDebInfo C++26 build,
with `-Werror` and no experimental Contracts:

```sh
cmake --build /tmp/openproof-fedstart-build-20261119 \
  --target openproof_authentication_async_federated_start_http --parallel 1
# PASS: native federated start translation unit compiled, library linked
cmake --build /tmp/openproof-fedstart-build-20261119 \
  --target openproof_authentication_coroutine_tests --parallel 1
# PASS: dedicated compiled C++ test executable linked
ctest --test-dir /tmp/openproof-fedstart-build-20261119 \
  -R '^TrustedAsyncAuth\.' --output-on-failure -j 1
# PASS: 18/18 CTests, including 3 new federated-start tests
```

The new TCP/Beast loopback test exercises an actual listening HTTP server
on an OS-chosen localhost port, verifies HTTP 302, location, five distinct
Set-Cookie headers and no synchronous provider or fallback calls.
The negative native tests deny malformed/duplicate queries, malicious return
paths and a synchronous-only provider. These are **not** external GitHub
OAuth callback E2E or real PostgreSQL login tests.

**Remaining acceptance debt:** the native federated callback, explicit
connection and session issuing endpoints are not converted by this change;
startup composition root executable `opp` has not yet had its full build
and cross-provider end-to-end HTTP/database verification for this opt-in.
The scanner remains **NOT_APPROVED**, with 17 findings in 11 of 25 critical
areas (14/25 = 56% static area coverage), unchanged by this first-leg
migration. Do not merge into `main`, enable in Production or claim an
approved end-to-end coroutine migration from this checkpoint.


### Federated native HTTP development integration checkpoint (2026-11-21)

**Dev integration completed, release NOT APPROVED.** PR #54 was merged to the
Coroutine development branch in commit
`845e79e5014dfeea745692e66fe54f3915f88004`. `main` and production
remain unchanged. The feature is still disabled by default and requires
**both** `OPENPROOF_EXPERIMENTAL_NATIVE_FEDERATED_START=1` and
`OPENPROOF_EXPERIMENTAL_NATIVE_FEDERATED_CALLBACK=1`; a split-brain
configuration must fail startup rather than mixing transaction stores.

- GitHub Actions CI #204 built the full GCC 16.2/C++26 release tree and
  completed the full CTest stage successfully, including the previously
  failing `HistoricalTenantSeedsNeverAutoApply` regression. The test now
  asserts that only the **three exact archived tenant-specific migrations**
  stay absent while the unrelated active
  `0020_active_session_recency.sql` migration remains installed.
- The disposable PostgreSQL/Farcaster compatibility E2E and native Gateway/TCP
  integration passed in CI #204. These do **not** constitute full live-provider
  native Federated Callback/PostgreSQL acceptance.
- On an isolated GCC 16.2 build of the pre-merge feature head, the dedicated
  Account, Enterprise and Federated native HTTP CTests passed **30/30**.
  Seven sensitive native federation/concurrency tests passed **210/210**
  consecutive executions, and two JS auth-contract/scrubbing suites passed
  **11/11**. None replaces adversarial real-provider/SQL E2E.
- The generic CTest intentionally skips four *real-database* coroutine tests
  lacking an explicit disposable database acknowledgment; their guarded
  fixtures must never be pointed at production or force-enabled simply to
  remove a Skip. The dedicated native PostgreSQL integration CI stage passed.
- Matched **real TCP Gateway benchmark**, CI #204 (five alternating pairs on the
  same runner; 600 requests, 24 concurrent, 50 ms delayed upstream per run):
  median throughput approximately **422 versus 78 req/s** (about **5.4x**);
  p50 approximately **57 versus 306 ms**, p95 **60 versus 309 ms** and
  p99 **62 versus 310 ms**, optimized versus pinned baseline, respectively.
  All ten runs reported **zero request errors**. This is evidence for the
  gateway's specific network-wait workload, *not* for all OpenProof requests,
  production load or complete Coroutine migration.
- The separate paired **mixed-read identity E2E** sample (600 requests,
  concurrency 24) measured approximately **591 versus 596 req/s**
  and p95 **45.85 versus 45.49 ms**, optimized versus baseline.
  This shows **no validated identity-path speedup**, and a single
  uncontrolled sample cannot establish a meaningful regression or win.
  CPU/RSS differed as well, so performance release acceptance still needs
  repeated matched, isolated measurements at 1/8/32/128 concurrency with
  latency, error, resource and correctness checks.
- The strict source-coverage gate remains **NOT_APPROVED**: **14/25**
  areas passing, **17 blocking findings** across 11 areas. In particular the
  legacy synchronous provider facades, PostgreSQL and remaining HTTP APIs
  have not completed end-to-end Coroutine migration. The paired performance
  baseline, delayed-upstream benchmark, release builds and dynamic/security
  release checklist have separate acceptance requirements.

**Next gate:** eliminate blocking I/O from each remaining production-active
route and provider without relaxing the scanner, the SSRF/PKI policy,
single-use authentication transactions or tenant boundaries. Run real
disposable-PostgreSQL identity/callback E2E, all compilation/test profiles and
matched baseline benchmarks before moving the development branch to `main`.


### Native federated redirect and request-secret hardening (2026-11-22)

**Development integration complete; release NOT APPROVED.** PR #55
was merged into the Coroutine development branch as
`ba012bca96910e8a99ecc30df846d8e5924e30f5`. No changes were made to
`main` or production. Experimental native federation remains default-off,
with both native start/callback switches required together.

- Native Redirect provider authorization URLs are syntactically validated
  before the authentication service allocates or persists a one-time
  transaction. A malformed URL, unsafe authority or raw header-control
  sequence fails closed without creating an orphaned transaction or emitting
  a Location header. This supplements, and does **not** replace, trusted
  provider configuration and HTTPS/PKI/SSRF controls.
- The native start endpoint explicitly accepts only `provider` and optional
  `return_to`. Unsupported `intent=connect`, `mode=link` or arbitrary
  `state` cannot silently become a login ceremony. The native start and
  callback handlers erase raw credential and request-query bytes on error
  paths, before coroutine suspension and on completion.
- CI #212 (`45010024925`) passed GCC 16.2 `opp` and full C++26
  **Build**, full **CTest**, disposable PostgreSQL/Farcaster compatibility
  E2E, and native Gateway/TCP integration on the PR head. Dedicated native
  Account/Enterprise/Trusted Authentication tests passed **31/31** locally;
  eight federation/concurrency tests repeated 30 times passed **240/240**;
  JavaScript source-contract tests passed **13/13**.
- This adds no new identity provisioning or schema dependencies. A real
  provider + native callback + PostgreSQL cross-service E2E remains a separate
  required release acceptance test. Baseline benchmarks and packaging have
  independent acceptance; do not interpret passing focused tests as approval
  for production migration.
- The strict coroutine static gate remains **NOT_APPROVED** with **17
  findings** and **14/25 areas passing**. The synchronous legacy PostgreSQL,
  provider and HTTP facades still need separate, real nonblocking retirement.


### Native local credential storage checkpoint

The native local credential store reads the exact linked active identity,
tenant, encoded password hash and optional encrypted TOTP generation from
bounded asynchronous PostgreSQL. It confirms a password-only snapshot
against the current hash and change timestamp and rejects an intervening
TOTP enrollment. The TOTP consumption statement compares the password and
TOTP generation (ciphertext, key version, enrollment timestamp), owner,
provider, subject and tenant, then atomically advances the replay step.

This is a storage primitive, not an authenticated identity or a complete
local login implementation. Cryptographic verification, bounded CPU
admission, recovery-code consumption, password rehash and canonical
completion/session issuance must be composed before native HTTP activation.
The dedicated disposable PostgreSQL tests exercise tenant/lifecycle
isolation, stale credentials, intervening MFA enrollment, concurrent
same-step consumption and re-enrollment. No runtime route switches changed.
The full PostgreSQL and authentication coverage gates remain NOT_APPROVED.


### Native local recovery redemption and password-policy upgrade

The local credential store now redeems recovery-code digests under the
same transaction advisory lock used by code-set rotation, checking the
exact password and enrolled MFA generation, active canonical owner,
provider subject and tenant in the deletion statement. Failed/stale
proofs do not consume codes. A separate post-verification password
rehash uses compare-and-swap on the original encoded hash and password
change timestamp; successful rehash does not change that timestamp.

The disposable SQL regression covers no-MFA denial, foreign tenant,
stale password and MFA generations, concurrent single-use redemption,
preserved unused codes, rehash and locked-account denial. The SQL
primitives still require bounded cryptographic verification and native
provider composition before HTTP activation. No production flags changed.


### Bounded password cryptographic execution

Password verification and post-factor rehash are isolated from network I/O
on a dedicated one- or two-worker pool. Admission is immediate and bounded:
a saturated pool rejects a request rather than queuing unbounded plaintext
passwords. A permit follows the worker coroutine frame, so cancellation of
the awaiting HTTP operation cannot prematurely release a running KDF slot.
Each unknown subject verifies a startup-generated dummy hash and returns
false even if the dummy password matches. A rehash candidate is generated
only when requested after factor verification and the original password
verifies again. The persisted compare-and-swap remains separate.

The worker is an internal credential primitive; native local provider
composition and HTTP activation are not part of this checkpoint. Callers
must quiesce before destroying the executor. No Production change.


### Native local proof provider composition

The independent local coroutine provider now delegates full factor
verification to a storage-neutral verifier SPI. PostgreSQL implements
the SPI using the native credential store, bounded password KDF executor,
authenticated TOTP ciphertext and recovery-code HMAC. No SQL lease is
held while hashing. Password-only and possession-factor proofs preserve
IAL1 and IAL2 respectively; the synchronous completion entry fails closed.
Recovery-code authentication retains the existing no-rehash policy.

Before runtime activation, bind the verified canonical owner to the
trusted coordinator's finalization/session boundary: a local alias could
be rebound after SQL proof confirmation but before canonical finalization.
The provider-neutral canonical lookup must not authenticate the new owner
of an alias using a proof for its former owner. Also complete runtime
composition and actual HTTP/password/MFA regression acceptance. No route
or production flag changes are included here.


### Canonical owner constraint for local credential proofs

A native local proof carries an explicit internal owner constraint from the
credential snapshot, not a client parameter or presentation claim. The
canonical finalizer rejects an alias whose active tenant-scoped owner has
changed, before any profile write. The trusted authentication coordinator
independently rejects a substituted finalizer result. Owner-bound proofs
are login-only and denied on the legacy synchronous and connection paths.
Existing unbound provider outcomes retain their prior semantics. The
disposable regression rebinds the alias between proof and finalization.
Runtime activation remains pending; no public HTTP route changes.


### Native local HTTP runtime pilot

The opt-in local login route overlay connects the existing native HTTP
login/verify adapter to the owner-bound local provider, bounded password
worker, native authentication transactions, canonical finalization and
atomic session replacement. A separate provider registry preserves legacy
OAuth behavior without exposing synchronous local completion on the
selected native routes. Shared LDAP/Web3 and independent session/account
overlays retain their own flags. The disposable LDAP HTTP workload also
enables local login and recovery redemption; ordinary baseline remains
unchanged. Full executable build and real HTTP acceptance are required
before changing the default. Production remains NOT_APPROVED.


### Local disposable Docker HTTP acceptance

The existing identity-platform E2E now additionally tests native local
unknown and locked subjects, wrong password, cross-browser binding,
one-time challenge replay, no implicit provisioning, atomic same-browser
session replacement, and missing/replayed TOTP. These checks run only
with the native local pilot enabled.

On a restricted development server with Docker and a locally installed
postgres:16 image, use scripts/run-local-native-login-e2e.py --opp
PATH_TO_BUILT_OPP. The wrapper creates a unique, memory/CPU-limited
loopback-only database, checks that it is empty, passes only test
configuration to the existing E2E, then removes the container and its
anonymous volume. Use --probe-only to validate creation and cleanup
without a built executable. This probe is not HTTP acceptance. The
local workload is for correctness, not comparative throughput.

### Native account password upgrade status

When both the existing native local login and account-session pilots are
selected, the GET /account/password/upgrade projection uses a tenant-scoped,
owner-bound native SQL read and metadata-only password policy inspection.
No KDF is executed, no TOTP material is queried, and no encoded hash is
returned to HTTP. If Argon2id is not selected, the hash is not retrieved at
all. A missing local-provider link returns unavailable=false semantics
(available=false, needs_upgrade=false). First-party cookie authentication
and owner echo are required; delegated OAuth and POST mutations retain
legacy behavior. No additional feature flag or schema migration is added.
Focused HTTP and disposable SQL regressions are included; compiled and
real HTTP acceptance remains required before changing defaults.


### Development runtime artifact and independent server acceptance

After successful Build, Test, isolated E2E, benchmarks and packaging, CI
preserves the already verified amd64 runtime bundle and a development-only
provenance manifest containing the exact source tree and SHA-256 digest.
This is not a release, attestation or authorization to install anything.
Download only from the trusted OpenProof Actions run. For example:

```sh
gh run download RUN_ID -R genyleap/openproof -n openproof-tested-development-bundle -D /tmp/opp-development-bundle
python3 -B scripts/ci/development-bundle.py verify /tmp/opp-development-bundle/openproof_VERSION_linux_amd64.tar.gz
python3 -B scripts/ci/development-bundle.py e2e /tmp/opp-development-bundle/openproof_VERSION_linux_amd64.tar.gz
```

Run from the exact candidate source tree (PR merge commit or equivalent
tree); mismatched/tampered bundles and dirty tracked source for E2E are
denied. Use the verify command for non-executing archive admission and
the e2e command to run only the real ELF and bundled libraries in a private
temporary directory with the existing disposable Docker PostgreSQL fixture.
Do not run installer or service-manager commands. The host needs a
compatible Linux amd64 glibc, Node, PostgreSQL client and Docker. The
manifest is integrity metadata, not a cryptographic signature; trust
the Actions artifact origin. A separate full native local/account HTTP
workload now checks password-upgrade status with valid and inactive
identities. The official coroutine migration gate remains unchanged.

### Native explicit password-policy confirmation

The existing local-login and account-session opt-in also covers POST
/account/password/upgrade for first-party cookies. Retains HTTPS same-origin
and identity/IP rate limits, strict JSON, delegated OAuth compatibility, and
no-store. Raw request and parsed password buffers are scrubbed; password
verification and optional Argon2id generation share a bounded worker permit.
The tenant/owner/provider/password-generation snapshot is released before
KDF and checked again by SQL CAS (including already-current hashes).
No password-reset timestamp, TOTP, recovery code, or session is mutated.
The C++ regressions exercise wrong passwords, current hashes, real Argon2id
upgrade and timestamp preservation; HTTP tests cover origin and policy denial.
No new schema or runtime flag is introduced.

### Native account profile mutation

The existing experimental native account-profile capability now covers
GET, PATCH and PUT for first-party sessions. PATCH retains the historical
replacement semantics for presentation fields; delegated OAuth access
retains the compatibility path. The SQL transaction locks the active
identity/tenant and profile, uses the existing domain validation, checks
linked avatar eligibility and only writes presentation columns. It does
not rewrite verified contact fields, ownership, creation time, credentials
or sessions. No new schema or feature flag. Missing or foreign profiles,
invalid avatar selection and untrusted adapter owner echoes fail closed.

### Native OAuth2 connection handoff

The paired federation experiment now includes cookie-authenticated direct
connection start and ticket issuance/redemption. Native transaction storage
consumes the short-lived handoff atomically, checks its purpose, and verifies
the active tenant-bound canonical target before starting a native connection
proof. A link callback completes the server-bound connection transaction
without issuing or replacing a login session. The mode cookie does not
authorize a link; the consumed server transaction must match its purpose.
Delegated Bearer issuance/start remain on compatibility. SAML/POST and
OAuth1 are not migrated by this change; provider bridges are intentionally
not removed until all relevant runtime routes are covered.

### Native X OAuth1 callback and pre-provider ceremony validation

Native GET callback admits exactly one proof family (OAuth2 code/state or
OAuth1 token/verifier), rejects mixed or control-bearing values before
dispatch, and binds OAuth1 to the registered X transaction provider.
The coordinator checks the consumed transaction's login/link purpose
before either synchronous or asynchronous provider invocation. Mismatched
ceremonies still burn the proof but cannot cause an outbound exchange.
Tests cover mismatched provider and wire shape, one-time callback, no
legacy dispatch, and purpose rejection before provider I/O. SAML POST and
compatibility bridges remain outside this acceptance increment.

### Transaction-store cutover regression

The synchronous and native PostgreSQL repositories use the same durable
transaction and metadata tables when configured for the same database.
The disposable PostgreSQL suite now exercises both directions of repository
cutover, exact provider/connection/challenge metadata, cross-adapter replay
denial and binding-failure burn. This test establishes the compatibility
precondition for retiring legacy federation transport without abandoning
in-flight browser transactions. It does not by itself authorize default
activation of native callbacks or removal of compatibility handlers.

### Mandatory native first-party authentication runtime

The authenticated executable now requires native local login, native
session mutations and native recovery issuance. Their historical flags
may be unset or 1; explicitly disabling any rejects startup before
migration. All three AuthenticationHttpApi constructions in opp use
the native-only constructor, which has no synchronous session,
credential or recovery dependencies. Six exact paths fail closed rather
than fall back. Existing library compatibility constructor/methods
remain for the old in-memory regressions; this increment does not remove
them from the library or claim a passing global HTTP authentication gate.
Default candidate E2E exercises native proof and recovery behavior;
only the pinned historical benchmark sets OPENPROOF_E2E_EXPECT_LEGACY_AUTH.
Full compiled and disposable HTTP acceptance is required before release.

### Removal of synchronous first-party authentication HTTP implementation

AuthenticationHttpApi no longer exposes a synchronous constructor or
login/verify/rotation/logout/recovery implementations. Its synchronous
entry rejects its namespace and delegates only non-authentication paths.
The native-only constructor accepts a replacing session issuer; exact
runtime overlays dispatch session mutation and recovery to their existing
native adapters. The static gate now requires those actual dependencies,
mandatory pre-migration configuration checks, strict paths and absence
of old functions/SPIs, rather than expecting the retired methods to exist.
The in-memory password HTTP regressions now use native test ports; session
mutation and recovery eligibility wire semantics remain covered by their
dedicated native C++/PostgreSQL suites and default identity-platform E2E.
The gate result is source-level evidence; compiled and runtime approval
still require exact-head tests and benchmarks.

### Native OAuth2 form_post callback

Native callbacks now admit bounded application/x-www-form-urlencoded POST
responses (including the Apple user payload), without mixing query and body
proofs. OAuth1 remains GET-only. Duplicate parameters, malformed encoding,
oversized inputs, alternate proof families and incomplete cookies are denied.
The parsed credential values and decoded cookie copies are scrubbed on all
exits. New provider-neutral callback regressions cover successful form POST,
provider-selection independence, malformed proof rejection and replay.
SAML assertion verification and full provider transport retirement remain
separate work; no default cutover for federation is made by this increment.

### Native SAML assertion completion

The existing SAML signature and assertion verifier is reused on a dedicated
single-worker executor, with one admission permit held in the work frame
until verification finishes (including waiter cancellation). The provider
declares the SAML proof family, checked against the consumed transaction
before dispatch. HTTP POST accepts only an isolated SAMLResponse/RelayState
pair within the previous 1 MiB encoded body and 900 KiB assertion limits.
GET and mixed OAuth/SAML proofs are rejected. Tests cover wire dispatch,
provider mismatch, replay and bounded worker architecture. Full signed
SAML interoperability, worker cancellation/saturation and exact-head
compiled acceptance remain required before mandatory federation cutover.

### GitHub blocking exchange retirement

GitHub's duplicated synchronous remote exchange and private io_context
bridge are removed. The common synchronous completion SPI rejects with
Unavailable before any remote work. All three remote exchanges now exist
only in completeAuthenticationAsync. Authenticated runtime mandates both
native federation legs and strictly overlays the callback route; the
native callback handles login and connection proof completion. Legacy
delegated Bearer authorization may still issue a handoff or construct a
local GitHub redirect challenge, but cannot complete remote proof on a
blocking worker. The updated source gate checks actual native exchanges
and runtime wiring as well as absence of the retired bridge. This is
source-level progress; compiled/runtime verification remains outstanding.

### OIDC and X blocking exchange retirement

Removed duplicated synchronous discovery, token, JWKS, UserInfo and
OAuth1 request/access token exchanges. Both synchronous remote-provider
entry points now deny rather than performing network I/O. The authenticated
runtime compatibility federation handler requires native redirects and
rejects synchronous callback/redemption; an authorized delegated direct
connection start instead issues the existing one-time owner-bound handoff.
The browser follows that local URL without forwarding the Bearer token.
This is an intentional additional redirect for direct delegated clients.
The native redemption and callback paths preserve provider/owner binding.
Source gates require the actual native outbound exchanges and runtime
handoff wiring. Exact-head runtime and external-provider acceptance remain
mandatory; source results are not release approval.

### Native mobile wallet handoff domain foundation

Adds coroutine issue, publication and redemption of the existing split
publisher/redeemer tickets using the same transaction schema and lifetime.
Publication and redemption independently revalidate the active tenant-bound
external-account owner using a read-only SQL query; no profile refresh or
provisioning is performed. Redemption preserves the canonical-owner
constraint. Tests cover pending, successful redemption, replay and link
removal before redemption, plus wrong-tenant/owner SQL denial. HTTP wiring,
presentation metadata, connection flows and exact-head executable tests
remain pending. The old Web3 RPC facade is intentionally retained until
these runtime paths preserve all existing behavior.

### Native mobile wallet HTTP handoff

The existing native Web3 opt-in now also overlays POST /auth/web3/handoff
and /auth/web3/handoff/redeem. Login start retains a wiping publisher
credential, completion publishes only after verified proof, and redemption
alone issues a session. Pending/replay response shape remains 202; issuance
201 and publish/redeem success 200 remain unchanged. Stale mode/publisher
cookies are cleared on start and malformed or duplicate optional cookies
cannot silently downgrade a handoff to ordinary login. Native connection
and presentation persistence remain incomplete; the Web3 RPC bridge is
not retired. Compiled and disposable end-to-end acceptance are pending.

### Native Web3 login presentation

Wallet login and mobile publication accept the same sanitized presentation
fields as the legacy path. They never enter the provider proof or trusted
claims. The post-proof native update locks the active tenant identity,
conditionally updates only the originally verified owner/provider/subject
link and refreshes presentation without contact claims. Failure remains
best effort as in the legacy HTTP contract. Native connection presentation
and complete Web3 cutover remain pending. No schema change.

### Native wallet connection HTTP lifecycle

Extends the existing native Web3 opt-in to first-party connection handoff
issuance, direct session-authenticated start, one-time handoff start and
connection completion. The provider interaction model is checked on ticket
issue and redemption. Link completion uses the server transaction's
canonical owner and never issues a login session. Optional presentation
refresh uses that same owner and stays best effort. Cookie-only initiation
and completion use native storage; delegated Bearer start/issuance retain
compatibility authorization. Compiled HTTP and live provider acceptance
remain required. No schema change.

### Native delegated Web3 account authorization

The native Web3 connection start and handoff issuance now accept both
first-party and delegated credentials through a native authorization port.
The delegated token is HMAC-digested using the same derived OAuth token key
as TokenService. A single bounded SQL snapshot checks active access token,
family, client, application, identity and tenant, the account scope and
absence of sender constraints. The synthetic authorization context is not
persisted as a session. Existing status/response shapes are preserved for
authorized clients; inactive identities and revoked families fail closed.
Strict route overlays prevent blocking fallback. Web3 remains opt-in until
compiled PostgreSQL/HTTP and external-provider tests confirm parity.

### Web3 RPC retirement

Removed the private synchronous RPC executor and duplicate synchronous
chain, smart-wallet, and Farcaster registry exchange functions.
Synchronous network-capable provider methods deny before I/O; Wallet
local challenge construction remains available. All seven Web3 HTTP
paths are strict native overlays and authenticated startup rejects the
historical disable flag. Legacy provider regression tests now exercise
the native API using test-only in-memory verifiers. Native transport
retains its shared monotonic deadline and smart-account verification
fallback semantics. Source gate checks actual native probes and mandatory
runtime wiring. Exact-head compiled, live RPC and E2E acceptance remain
required before production approval.

### Native contact verification issuance runtime

Account-enabled authenticated deployments now route POST /account/email/change
and POST /account/phone through native account authorization, native
generation-bound reservation/challenge storage, and coroutine webhook
delivery. The authenticated identity alone selects the owner; payload
fields remain email or phone_number, success remains HTTP 202 accepted.
Delegated account-scoped credentials use the same native authorization
port as Web3. Delivery failure compensates only the exact issued generation.
The remaining signup/resend/password-reset flows still use the legacy
delivery boundary. The proxy bridge cannot yet be retired; protected
gateway coverage and those remaining callers require separate migration.
No new schema migration. Compiled and live delivery acceptance pending.

### Native public email issuance

Resend signup verification and forgotten-password requests now use native
email lookup, purpose-bound challenge replacement and coroutine delivery.
A pending signup requires its existing untagged reservation and password
credential in the same tenant; password reset requires an active local
link and password credential. Eligibility is rechecked under the owner
lock before insertion. Resend does not extend or delete the original
signup reservation. Public responses do not distinguish unknown owners,
storage or delivery failures (202 for structurally valid requests; invalid
resend email syntax retains its existing error). This intentionally
changes legacy delivery-failure status to prevent direct enumeration;
latency equivalence is not established. No provisioning, schema change,
or synchronous delivery fallback. Signup itself and protected gateway
remain blocking proxy callers; compiled/runtime acceptance is pending.

### Native public proxy in authenticated runtimes

Both OIDC and non-OIDC authenticated compositions now select native
forwarding for explicitly public, scope/audience-free routes under the
reserved /proxy namespace. The native preparation rechecks the matched
route, applies rate limiting and the existing header sanitization and
context sealing. It never enters synchronous session, delegated-token
or authorization policy evaluation. Protected routes retain their
existing opt-in/compatibility policy. Real TCP regression exercises
public forwarding, segment boundary, protected fallback and synchronous
dispatch refusal. Delegated account SQL was checked directly against an
isolated PostgreSQL 16 with the complete migration set; C++ integration
still fails on a previous head and needs diagnosis before OAuth
protected cutover. No schema changes.

### First-party protected gateway default and SQL fixture repair

The canonical PostgreSQL runner omitted the existing 0010 sender
constraint migration, although delegated account authorization queries its
columns. The fixture now applies 0010 and can target an explicit existing
CMake build directory; no historical migration file changed. An actual
PostgreSQL 16 fixture with the runner's migration list must return the
expected delegated authorization row and deny revoked/expired/constrained,
missing-scope and foreign-tenant credentials.

The existing native first-party protected proxy defaults on for
authenticated non-OIDC configurations. Explicit disable remains available
during executable acceptance. Namespace, configured protection, scope,
audience, policy and denied-decision audit checks remain unchanged.
Delegated OAuth and proof-of-possession proxy paths are not cut over.
The source gate remains incomplete; real compiled acceptance is required.

PR 99's workflow 45849207493 passed all 20 isolated canonical
PostgreSQL tests and the native public proxy real-TCP regression.
The subsequent opp build failed on three contact-issuer lambda parameters
shadowing an enclosing provider. Renamed those parameters without disabling
-Werror=shadow; exact repaired executable acceptance remains pending.

### Native delegated access context foundation

The account authorization SQL now shares a bounded, read-only native
access-context reader with future OAuth protected gateway composition.
Token and family revocation, expiry, tenant and client/application/identity
lifecycle, scopes, audiences and sender binding are read in one statement
snapshot. A lateral union avoids multiplying scope and audience rows;
more than 256 total grants fail closed rather than being truncated.
Account authorization continues to require account scope and reject any
sender constraint. The new context reader does not verify DPoP/mTLS proof:
a caller must verify it before using a sender-constrained context.
Protected OAuth gateway dispatch is deliberately unchanged until that
verification boundary is native. No schema change.

### Native sender proof replay boundary

Shared DPoP and authenticated mTLS preparation retains signature, method,
target, token binding, issuer origin and time checks before replay I/O.
The new native verifier awaits only a callback owning the validated proof
tuple, not request/credential references. The PostgreSQL consumer uses
the existing global replay tables, atomic conflict handling, bounded
64-row expired cleanup and an expiry bound; no schema change. Replayed
or expired assertions fail closed. Timestamp overflow, control characters
in replay keys and the exact mTLS expiry boundary are rejected by both
native and legacy validation. The OIDC protected gateway still uses
compatibility dispatch until the native verifier is wired end-to-end.

### Native account middleware composition correction

PR 100 built opp and passed 20 canonical PostgreSQL tests; its identity
E2E failed at Farcaster connection start with 503. Account session
middleware denied all unowned account paths before the downstream
Web3 adapter could report its native capability. Exact Web3 and federated
connection paths now defer to that downstream capability. Method and
dependency guards remain authoritative there; unrelated account paths
are not enabled. Added HTTP dispatch regression. The repaired full E2E
still needs execution.

### Native delegated protected proxy opt-in

The existing protected gateway adapter now supports an explicit OIDC
runtime opt-in through OPENPROOF_EXPERIMENTAL_NATIVE_PROTECTED_GATEWAY=1.
It awaits first-party verification, falls back to native delegated access
only on authentication failure (not storage outage), checks sender binding,
required scope/audience, identity rate limit, authoritative policy and
denial audit, then uses native upstream I/O. Trusted client and scope
headers are attached before signing; proof headers are ingress-only.
First-party default is unchanged. OIDC stays opt-in until compiled and
live DPoP/mTLS proxy acceptance. No schema change. Signup and legacy
unmigrated paths still prevent complete synchronous proxy retirement.

### Native transaction replay parity and signup KDF foundation

PR 102's workflow 45856448467 passed the delegated gateway real-TCP
regression, native mTLS verifier and 21/21 isolated canonical PostgreSQL
tests. Broad CTest discovered 831 tests and reported two failures: native
Web3 replay fixtures received 412 from the in-memory store, while the
PostgreSQL native store returns 401 for unknown/non-pending generations.
The in-memory native entry now rejects unknown/non-pending state atomically
under its existing mutex, preserving initially pending expiry handling
and the synchronous contract. Existing HTTP replay expectations remain
unchanged. Exact repaired CTest/E2E are still pending.

New enrollment KDF API uses the existing shared bounded password worker
pool and permit, with a fresh salted hash and no SQL lease held. Signup
HTTP and atomic persistence are not switched over yet. No schema changes.

### Atomic pending signup persistence

Adds a native provisioning operation accepting a precomputed PasswordHash.
It serializes native same-subject attempts, checks the active tenant,
globally occupied provider subject/reservation, bounded verified-email
candidates and local-credential absence, locks the canonical owner, then
commits deactivated identity/unverified profile (only when needed),
untagged signup reservation, password hash and digest-only challenge
together. The existing verified owner is preserved without profile
mutation. Only a committed operation returns the move-only dispatch.
No plaintext password or verification secret reaches SQL. Fresh signup
replaces stale signup proofs under the owner lock. Late errors discard
the non-idle lease, rolling back the entire unit. No runtime cutover yet:
delivery failure compensation and verification activation must be
generation-safe, and cross-path concurrency with legacy signup and
federated profile updates requires executable acceptance. No schema change.

### Native signup proof activation

Introduces tenant-bound digest-only signup activation. Locate the owner,
lock the canonical identity before its proof, enforce purpose/channel,
expiry and maximum attempts, and compare the keyed digest in constant
time. Under the same transaction, revalidate the live untagged
reservation, password row, existing local link absence and unchanged
profile email; atomically attach the local subject, mark email verified,
activate the owner and consume both proof and reservation. A late error
rolls back the whole promotion. No session is issued by the persistence
operation. Native HTTP verification and session issuance still require
wiring. Compensation deliberately retains pending enrollment and the
untagged reservation for resend, removing only the exact failed delivery
challenge. This differs from legacy fresh-signup rollback; expired
pending-enrollment cleanup and cross-path legacy concurrency remain
open. Added compiled regressions for wrong tenant, wrong proof, locked
owner, rollback, concurrent redemption, and stale compensation.
No migration changes.

### Native signup HTTP composition

OPENPROOF_EXPERIMENTAL_NATIVE_SIGNUP=1 selects both POST /account/signup
and POST /account/email/verify as strict native routes. Bounded KDF
completes before persistence, webhook delivery follows committed
provisioning, and failed delivery discards only that proof. Verification
consumes the proof and commits activation before rechecking the exact
committed owner/link and minting IAL1 possession authentication and a
native session. No raw password/proof copies survive the first await in
the parser; cookie fields are validated before interpolation. The existing
201/200 response shapes and secure cookie contract remain. Session
issuance is a separate transaction: a failure after activation requires
ordinary login rather than replay of the consumed proof. The flag remains
opt-in until executable acceptance, expired pending cleanup and cross-path
concurrency are verified. Both isolated native E2E workloads enable it.
No schema or production change.

### Bounded abandoned fresh native signup collection

New fresh native signup IDs use the reserved opaque opi_signup_ namespace.
After bounded KDF admission, the opt-in signup route collects at most eight
untouched, deactivated, unverified fresh accounts in its own tenant after
48 hours and only when every reservation and signup challenge is expired.
It locks canonical identity/profile/password, then reservations and proofs,
and repeats eligibility on a fresh statement snapshot. Active or historical
IDs, modified profiles or credentials, other verification purposes, external
links, memberships, sessions, OAuth records, passkeys, SCIM, evidence, and
audit-associated owners are excluded. Unknown cascading identity FK tables
fail closed. No historical identity is automatically deleted. Cleanup is
opportunistic on signup traffic, not a timer; existing verified owners with
expired pending local enrollment still need a separate retry policy.
The isolated canonical runner includes the referenced existing schema
tables. No new migration. Exact-head executable acceptance pending.

### Expired existing-owner enrollment retry

Under the same subject advisory and canonical owner locks, a previously
verified human owner may retry an expired pending local enrollment only
when an exact untagged reservation still belongs to that owner and
provider/subject, no other reservation or live/mismatched verification
exists, the locked password generation predates reservation expiry, and
no local link exists. A generation-conditional hash update, renewed
reservation and replacement proof commit together. Fresh enrollment
remains insert-only; a bare password row is never overwritten. No
canonical profile or owner lifecycle mutation occurs. Legacy and native
cross-path concurrency still requires acceptance. Expired rows whose
reservation provenance has been lost remain fail closed for operator
recovery. No migration change.

### Atomic native password reset persistence

A new digest-only password reset entry accepts a precomputed PasswordHash.
It locates and locks an active tenant-bound owner, checks only purpose-3
email proof, expiry and bounded attempts, compares the digest in constant
time, and locks the current matching local link and password generation.
A reset proof older than the current password change is rejected. Hash
replacement, revocation of existing active first-party sessions and exact
proof consumption commit together; failures roll back the entire unit.
No authentication grant is issued. OAuth family revocation is not added
by this change (legacy reset also revokes first-party sessions only).
The HTTP route remains compatibility until native KDF and callback wiring
and executable acceptance. Concurrent session creation from an already
verified login requires separate end-to-end generation fencing.
No new schema.

### Native password reset HTTP composition

The existing opt-in signup workload now also selects strict POST
/account/password/reset. It bounds and scrubs both submitted secrets,
derives the proof digest, hashes the new password on the shared bounded
KDF worker before taking a SQL lease, and invokes the atomic reset.
Success returns the existing password_reset JSON shape with no session
or cookie. Added HTTP and live E2E checks for replay denial and old-cookie
revocation. The route remains opt-in: a previously verified local login
can still race reset before final session persistence, so credential
generation fencing is a prerequisite for default cutover.

### Local password generation fence at session commit

The native local proof carries the verified password changed_at_ms
generation through the internal AuthenticationOutcome. It is not a claim
or a client-visible field. Fresh and replacing first-party sessions
both acquire the canonical owner lock, then verify the same provider,
subject, active owner/organization and locked password generation before
persisting and committing. Native reset uses the same lock order. If
login wins, reset revokes the inserted session; if reset wins, login's
stale generation is denied. Real password changes now advance the
generation monotonically even for same-ms/backward clock observations,
including compatibility local/admin password writes. Policy rehash
preserves generation. Native handoff rejects password-fenced outcomes
rather than dropping the constraint. Added C++ regression for stale
insert/replacement, subject mismatch and successful current generation.
No schema change. This does not yet fence all non-password grants, MFA
generation transitions or legacy session issuers. Exact compiled/live
acceptance remains required before enabling signup/reset by default.

### Native owner-bound phone verification completion

The signup opt-in also enables strict POST /account/phone/verify. The
HTTP handler obtains its owner from native authentication, bounds and
scrubs the proof before suspension, and never accepts a body owner.
PostgreSQL independently locks the active tenant owner, exact purpose-2
SMS proof, checks digest/attempts/expiry and exact generation-tagged
reservation, inserts only the matching local phone-provider subject,
updates the existing profile, consumes proof and releases reservation
in one transaction. Failed/exhausted proof cleanup is generation-scoped.
Existing same-owner links remain idempotent; historical other phone
links are retained, matching legacy semantics. Profile response is a
separate owner-checked native read after commit. No session or identity
is created. Added compiled regression and source checks. Legacy untagged
contact reservations are not accepted by native completion. No schema
change; exact-head executable acceptance pending.

### Atomic native email change completion

The opt-in account workload now selects POST /account/email/change/verify
with native authentication and exact owner/generation-bound email proof.
Optional enrollment password uses the bounded KDF before the SQL lease.
Profile-only verification creates no credential or local link. Initial
local enrollment is insert-only; existing local accounts retain their
password hash, and a subject rebind removes only the exact previous
owner link and advances the credential generation to fence alias ABA.
Ambiguous local links fail closed. Subject, profile, proof and reservation
commit together. Contact issuance cannot overwrite a live untagged
signup reservation even for the same owner. Profile response is a
separate native read after commit; no session issued. Native completion
requires tagged reservations, as phone verification does. Legacy
compatibility writers and exact-head executable acceptance remain open.
No schema change.

### Native MFA management storage foundation

Owner-bound MFA password confirmation reads a unique active local link
and current password/factor snapshot, releases its SQL lease, then uses
the shared bounded KDF. Native factor installation, replacement and
removal revalidate the exact owner/link, password and factor generation
under recovery advisory and canonical row locks. TOTP ciphertext,
accepted step, recovery batch deletion and a monotonic credential
generation advance commit atomically; no plaintext seed reaches SQL.
Same-millisecond changes invalidate stale password-authenticated session
proofs, including enrollment/removal ABA. Old recovery batches are
invalidated on any factor change. Existing sessions are not revoked
by this operation, matching the prior MFA session lifecycle policy.
This is an internal storage boundary: the runtime still needs a bounded
pending enrollment store, code verification/encryption, IAL2 guards and
native HTTP dispatch. Recovery issuance currently has a separate
eligibility/read and rotation boundary; full concurrent issuance
fencing remains open. Legacy MFA writers do not yet share these locks.
No schema change. The LDAP implementation applies the existing scoped
GCC16 no-inlining workaround after PR111's compiler diagnostic; no
warning is disabled. Exact-head executable acceptance remains pending.

### Native TOTP enrollment ceremony and HTTP composition

The opt-in account workload enables strict POST /account/totp/start,
/account/totp/complete and /account/totp/disable. First-party native
sessions only (delegated account tokens are intentionally no longer
accepted for MFA mutation). Shared per-IP/path and per-identity rate
admission, bounded body, password/code scrubbing before authentication
suspension. A process-local enrollment map holds one pending ceremony per
owner and at most 256 overall, with ten-minute expiry and five code
attempts. A valid code is verified against the actual generated seed,
sealed with the existing owner-bound AES-GCM format, and the ceremony is
burned before durable mutation. The map mutex is not held across I/O or
KDF. Expired entries are collected on begin or matching completion;
restart loses pending enrollment, not persisted TOTP. Replacement
requires IAL2 at both begin and completion; removal requires IAL2 before
KDF. Existing JSON/status contracts preserved. A failed or ambiguous
commit requires a new ceremony. Added C++ regressions exercising actual
generated seed, wrong owner/password, expiry, attempt exhaustion, replay,
replacement/removal assurance and HTTP first-party routing. No schema
change. Recovery issuance fencing, legacy MFA writer parity and exact
compiled/live acceptance remain blockers to default native cutover.

### Generation-fenced recovery batch issuance

Recovery HTTP now uses issueFenced, not two separate boolean eligibility
checks and an unconditional compensating revocation. A tenant-scoped
read captures the unique active local subject, credential generation and
TOTP generation. The batch transaction obtains the recovery advisory
lock and canonical owner lock, then rechecks and locks the exact
password, local subject and TOTP generation before any DELETE. A stale
request returns 412 without deleting any newer recovery batch. Native
MFA mutation shares those locks and invalidates all prior batches.
Only committed digests produce plaintext codes; a later MFA change may
invalidate already-issued codes, as expected. The production coroutine
repository refuses unfenced nonempty replacements. No change to the
existing IAL2 session lifetime policy. Legacy factor writers remain a
separate compatibility concern; exact-head C++/E2E acceptance is pending.
No schema change.

## Consolidated release candidate (2026-11-29)

**State: NOT APPROVED.** The isolated consolidation branch includes both
remote main 656ed02 and dev 08f2fc1 ancestry, prepared SQL runtime,
lock-clock correction and single-handler qualification infrastructure.
Four merge conflicts were reviewed; retain the native composition root,
retired blocking admin adapter, native configuration and trust parser.
Port all seven mainline admin enumeration cases to the asynchronous test
harness. Merge 29c75b0 differs from candidate 0e9a8b1 only in those tests.
The static migration gate and 16 focused authorization/profile source
contracts passed; compiled and dynamic parity remain required.
Native linked-login denies unlinked subjects even when legacy operator
policy would permit registration or email convergence. Document this
stricter compatibility boundary rather than restoring implicit linking.
Run the unchanged historical 16-pair gate against ccb3961, the delayed
TCP guard and normal Release, Debug, ASan/UBSan, disposable DB, schema
and real LDAPS suites on the consolidated revision. Single-handler remains
an explicitly qualified profile, not an unconditional default.
Mixed mutation and other pool/session candidates remain separately gated.
No production merge, deployment, version tag or approval is implied.
