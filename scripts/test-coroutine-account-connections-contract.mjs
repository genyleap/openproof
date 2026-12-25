#!/usr/bin/env node
// Contract checks complement GCC16 native compilation and disposable real-PG E2E.
import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import { cppExecutableText } from "./cpp-lexical-scan.mjs";

const root = path.resolve(import.meta.dirname, "..");
const read = name => fs.readFileSync(path.join(root, name), "utf8");
const main = read("apps/opp/main.cpp");
const http = read("src/account/http/coroutine_session_http.cpp");
const native = cppExecutableText(http);
const sql = read("src/storage/postgres/coroutine_canonical_finalizer.cpp");
const sqlNative = cppExecutableText(sql);

test("connection reads are mandatory for enabled account API and strict-path scoped", () => {
  const header = read("src/account/http/coroutine_session_http.cppm");
  assert.match(header, /ReadConnections readConnections = \{\}/);
  assert.match(main, /OPENPROOF_EXPERIMENTAL_NATIVE_ACCOUNT_CONNECTIONS/);
  assert.match(main, /nativeAccountConnectionsFlag && \*nativeAccountConnectionsFlag == "1"/);
  assert.match(main, /nativeAccountConnectionsEnabled[\s\S]*?!nativeAccountEnabled/);
  assert.match(main, /nativePaths.emplace_back\("\/account\/connections"\)/);
  assert.match(http, /request.method\(\) == gateway::HttpMethod::Get\s*&& request.path\(\) == "\/account\/connections"/);
  assert.match(http, /if \(connectionsReadRoute\(request\)\)[\s\S]*?\!request.header\("authorization"\).has_value\(\)/);
});

test("native SQL refuses other tenants and inactive identities without mutating", () => {
  const start = sqlNative.indexOf("CoroutinePostgresCanonicalFinalizer::readConnectionsAsync(");
  const end = sqlNative.indexOf("CoroutinePostgresCanonicalFinalizer::authorizeConnectionTargetAsync(", start);
  assert.ok(start > 0 && end > start);
  const impl = sqlNative.slice(start, end);
  const original = sql.slice(start, end);
  for (const guard of ["m_impl->pool.acquire(deadline)", "remaining(deadline)",
    "owner.empty()", "result.rows.size() > 256U", "required(row[0]) != owner.value()"])
    assert.ok(impl.includes(guard), "missing bound: " + guard);
  for (const term of ["i.id=$1", "i.organization_id=$2", "i.status=0",
    "o.state=0", "LIMIT 257", "LEFT JOIN openproof.external_identities"])
    assert.ok(original.includes(term), "missing SQL constraint: " + term);
  assert.doesNotMatch(impl, /\b(?:PQexec|PQexecParams|PQconnectdb|PQreset|context\.run)\s*\(/);
  assert.doesNotMatch(original, /INSERT INTO|UPDATE openproof|DELETE FROM/);
});

test("HTTP validates session and repository owner before disclosure", () => {
  const start = native.indexOf("CoroutineAccountSessionAdapter::connectionsRead(");
  assert.ok(start > 0);
  const body = native.slice(start);
  const auth = body.indexOf("co_await authenticate(std::move(credential->value()))");
  const readIndex = body.indexOf("co_await m_readConnections(authenticated->identity())");
  const validate = body.indexOf("connections->first != authenticated->identity()");
  const serialize = body.indexOf("json::array connectionsJson;");
  assert.ok(auth < readIndex && readIndex < validate && validate < serialize);
  assert.match(body, /connections->second.size\(\) > 256U/);
  assert.match(body, /jsonResponse\(200/);
  assert.doesNotMatch(body, /m_legacyAccount->handle\s*\(/);
  const cxx = read("tests/account/session_coroutine_http_test.cpp");
  assert.match(cxx, /ConnectionsReadIsCookieOnlyAndPreservesLegacyBearer/);
  assert.match(cxx, /ConnectionsReadRejectsForeignAndMissingWithoutDisclosure/);
});

test("native disconnect checks scoped owner and locks a surviving registered method before deletion", () => {
  const body=sql.slice(sql.indexOf("CoroutinePostgresCanonicalFinalizer::disconnectAsync("));
  const ordered=["co_await m_impl->pool.acquire(deadline)",'connection.query("BEGIN"',
    "pg_advisory_xact_lock(hashtextextended($1::text, 684271993))","co_await activeTarget(",
    "WHERE provider=$1 AND external_subject=$2 FOR UPDATE",
    "required(linked.rows.front().front())!=owner.value()",
    "AND NOT (provider=$2 AND external_subject=$3) AND provider IN (",
    "LIMIT 1 FOR UPDATE","survivor.rows.empty()","DELETE FROM openproof.external_identities",
    "UPDATE openproof.identity_profiles SET avatar_source='auto'","connection.query(\"COMMIT\""];
  let previous=-1;
  for(const term of ordered) {
    const index=body.indexOf(term,previous+1);
    assert.ok(index>previous,term);
    previous=index;
  }
  assert.match(body,/std::find\(authenticationProviders.begin\(\),authenticationProviders.end\(\)/);
  assert.doesNotMatch(body,/\bPQ(?:exec|execParams|connectdb|reset)\s*\(/);
  assert.match(main,/nativePaths.emplace_back\("\/account\/connections\/disconnect"\)/);
  assert.match(main,/reader->disconnectAsync\(std::move\(owner\),std::move\(external\),\s*registered,clock.now\(\)\)/);
  const handler=http.slice(http.indexOf("CoroutineAccountSessionAdapter::disconnect("),
    http.indexOf("CoroutineAccountSessionAdapter::totpStatusRead("));
  assert.match(handler,/co_await authenticate\(std::move\(credential->value\(\)\)\)/);
  assert.match(handler,/co_await m_disconnect\(actor->identity\(\),std::move\(external\)\)/);
  assert.match(handler,/parsed.as_object\(\).size\(\)!=2U/);
  assert.match(read("tests/account/session_coroutine_http_test.cpp"),/NativeDisconnectUsesOwnedScopedCredentialAndNeverFallsBack/);
  assert.match(read("tests/storage/postgres_async_canonical_test.cpp"),/RealDatabaseDisconnectPreservesLastRegisteredMethodUnderRace/);
});

test("native connection list preserves Farcaster projection and no-store", () => {
  assert.match(http, /item\["profile_url"\] = "https:\/\/farcaster.xyz\/\~\/profiles\/"/);
  assert.match(http, /std::ranges::all_of\(fid/);
  const tests = read("tests/account/session_coroutine_http_test.cpp");
  assert.match(tests, /connectionsCookieRequest/);
  assert.match(tests, /"www-authenticate"\), "Bearer"/);
  assert.match(tests, /"cache-control"\), "no-store"/);
});

test("canonical PostgreSQL and repeated HTTP E2E use isolated guarded databases", () => {
  const workflow = read(".github/workflows/ci.yml");
  assert.match(workflow, /Native canonical connections isolated PostgreSQL regressions/);
  assert.match(workflow, /bash scripts\/run-disposable-postgres-canonical-tests\.sh/);
  const collect = (name, endName) => {
    const start = workflow.indexOf("      - name: " + name);
    const end = workflow.indexOf(endName, start);
    assert.ok(start >= 0 && end > start, "missing scoped E2E step: " + name);
    const section = workflow.slice(start, end);
    const db = section.match(/OPENPROOF_E2E_POSTGRES: [^\n]*\/([a-z0-9_]+)\s*$/m)?.[1];
    assert.ok(db && /(^|_)e2e($|_)/i.test(db), "unsafe E2E database in " + name);
    assert.match(section, new RegExp("createdb -O openproof_ci " + db + "\\b"));
    assert.match(section, /OPENPROOF_E2E_DATABASE_ACK: YES_I_UNDERSTAND_THIS_DATABASE_MUST_BE_DISPOSABLE/);
    assert.match(section, /OPENPROOF_EXPERIMENTAL_NATIVE_ACCOUNT_CONNECTIONS: "1"/);
    assert.match(section, /node scripts\/e2e-identity-platform\.mjs/);
    return db;
  };
  const profile = collect(
    "Native account profile read disposable PostgreSQL E2E",
    "      - name: Repeated native connections disposable PostgreSQL HTTP E2E");
  const connections = collect(
    "Repeated native connections disposable PostgreSQL HTTP E2E",
    "      - name: Isolated OpenProof PostgreSQL E2E and mixed-read benchmark");
  assert.notEqual(profile, connections, "repeat E2E must use a fresh empty database");
});

test("native HTTP E2E exercises concurrent reads with no extra identity creation", () => {
  const e2e = read("scripts/e2e-identity-platform.mjs");
  assert.match(e2e, /const nativeAccountRuntime = process\.env\.OPENPROOF_E2E_EXPECT_LEGACY_AUTH !== "1"/);
  assert.match(e2e, /if \(nativeAccountRuntime\) \{[\s\S]*?const reads = await Promise\.all/);
  assert.match(e2e, /Promise\.all\(Array\.from\(\{ length: 8 \}/);
  assert.match(e2e, /edgeRequest\("\/account\/connections", \{ jar: consumerJar \}\)/);
  assert.match(e2e, /jsonBody\(response\)\.connections\.map/);
  assert.doesNotMatch(
    e2e.slice(e2e.indexOf("const reads = await Promise.all"),
      e2e.indexOf("const connectionStart = await jsonRequest")),
    /\/account\/signup|\/account\/connections\/web3\/complete/);
});

test("disposable proxy error classification never exposes raw upstream exception data", () => {
  const e2e = read("scripts/e2e-identity-platform.mjs");
  const start = e2e.indexOf('forwarded.on("error", (error) =>');
  const end = e2e.indexOf('request.pipe(forwarded);', start);
  assert.ok(start > 0 && end > start);
  const proxy = e2e.slice(start, end);
  for (const safeCode of ["ECONNRESET", "ECONNREFUSED", "EPIPE", "ETIMEDOUT"]) {
    assert.ok(proxy.includes(safeCode));
  }
  assert.match(proxy, /permitted\.has\(error\?\.code\) \? error\.code : "OTHER"/);
  assert.match(proxy, /"x-openproof-e2e-upstream-failure": category/);
  assert.match(proxy, /"x-openproof-e2e-upstream-stage": stage/);
  assert.match(proxy, /!upstreamConnected \? "connect"/);
  assert.match(proxy, /!upstreamRequestSent \? "send" : "response"/);
  assert.doesNotMatch(proxy, /error\?\.message|error\.stack|console\.|oppLog/);
  assert.match(e2e, /concurrent native connections upstream disconnected \(transport=/);
  assert.match(e2e, /oppProcess\?\.signalCode \?\? "none"/);
});

test("canonical integration exercises pool contention across executor threads", () => {
  const integration = read("tests/storage/postgres_async_canonical_test.cpp");
  assert.match(integration, /asio::awaitable<bool> concurrentConnectionRead\(/);
  assert.match(integration, /std::atomic<std::size_t> completed\{0U\}/);
  assert.match(integration, /std::atomic<std::size_t> failed\{0U\}/);
  assert.match(integration, /workers\.reserve\(4U\)/);
  assert.match(integration, /std::promise<void> allCompleted/);
  assert.match(integration, /asio::co_spawn\(concurrentIo,[\s\S]*?std::exception_ptr exception, bool valid/);
  assert.match(integration, /emptyExpected \? seed\.emptyConnectionsOwner : seed\.owner/);
  assert.match(integration, /asio::io_context concurrentIo/);
  assert.match(integration, /pg::CoroutinePostgresCanonicalFinalizer concurrentCanonical/);
  assert.match(integration, /auto work = asio::make_work_guard\(concurrentIo\)/);
  assert.match(integration, /completion\.wait_for\(std::chrono::seconds\{10\}\)/);
  assert.match(integration, /completed\.fetch_add\(1U, std::memory_order_acq_rel\) \+ 1U == 8U/);
  assert.match(integration, /EXPECT_EQ\(failed\.load\(std::memory_order_relaxed\), 0U\)/);
  assert.match(integration, /work\.reset\(\);\s*concurrentIo\.stop\(\);/);
  assert.match(integration, /for \(auto& worker : workers\) worker\.join\(\)/);
  assert.match(read(".github/workflows/ci.yml"), /bash scripts\/run-disposable-postgres-canonical-tests\.sh/);
});

test("disposable reverse proxy preserves the isolated fresh-socket experiment", () => {
  const e2e = read("scripts/e2e-identity-platform.mjs");
  const start = e2e.indexOf("const forwarded = http.request({");
  const end = e2e.indexOf("}, (upstream) => {", start);
  assert.ok(start >= 0 && end > start);
  const options = e2e.slice(start, end);
  assert.match(options, /hostname: "127\.0\.0\.1"/);
  assert.match(options, /port: oppPort/);
  assert.match(options, /agent: false/);
  assert.match(options, /process\.env\.OPENPROOF_EXPERIMENTAL_NATIVE_ACCOUNT_CONNECTIONS === "1"/);
  assert.match(options, /\? \{ agent: false \} : \{\}/);
});

test("Beast persistence retains explicit close, framing and bounded lifetime", () => {
  const gateway = read("src/gateway/http.cpp");
  assert.match(gateway, /constexpr std::size_t maximumRequestsPerConnection = 100U;/);
  assert.match(gateway, /reuseRequested = version == 11U && incoming\.keep_alive\(\)\s*&& incoming\[beastHttp::field::upgrade\]\.empty\(\)\s*&& \+\+m_requestCount < maximumRequestsPerConnection;/);
  assert.match(gateway, /wire\.keep_alive\(reuseRequested && wire\.keep_alive\(\)\s*&& wire\.result_int\(\) >= 200U && \(headRequest \|\| !wire\.need_eof\(\)\)\);/);
  const failureStart = gateway.indexOf("parserFailure(const boost::system::error_code& error");
  const failureEnd = gateway.indexOf("ServerConfig::ServerConfig(", failureStart);
  assert.ok(failureStart >= 0 && failureEnd > failureStart);
  assert.match(gateway.slice(failureStart, failureEnd), /response\.keep_alive\(false\)/);
  assert.match(gateway, /overload\.keep_alive\(false\);\s*overload\.prepare_payload\(\);\s*write\(std::move\(overload\)\);\s*co_return;/);

  const writeStart = gateway.indexOf("asio::awaitable<void> writeResponse(bool headRequest)");
  const writeEnd = gateway.indexOf("beast::tcp_stream m_stream;", writeStart);
  assert.ok(writeStart >= 0 && writeEnd > writeStart);
  const writer = gateway.slice(writeStart, writeEnd);
  assert.match(writer, /m_stream\.expires_after\(m_owner->m_config\.writeTimeout\(\)\)/);
  assert.match(writer, /if \(!error && m_response->keep_alive\(\)\s*&& m_owner->m_running\.load\(std::memory_order_acquire\)\) \{\s*m_continueReading = true;\s*co_return;\s*\}/);
  assert.equal([...gateway.matchAll(/m_continueReading = true;/g)].length, 1);
  assert.ok(writer.indexOf("m_stream.socket().shutdown(Tcp::socket::shutdown_send, ignored)") >
    writer.indexOf("m_continueReading = true;"));
  assert.match(gateway, /m_context\.stop\(\);\s*m_workers\.clear\(\);[\s\S]*?m_handlerPool\.join\(\);[\s\S]*?connection->closeAfterStop\(\)/);

  const integration = read("tests/gateway/http_integration_test.cpp");
  const persistentCases = [
    ["PersistentRequestsRecheckAuthorizationAndHonorClose", /EXPECT_EQ\(denied\.result_int\(\), 401U\)[\s\S]*?EXPECT_FALSE\(last\.keep_alive\(\)\)/],
    ["PersistentHeadAndNoContentPreserveFramingAndBufferedRequests", /EXPECT_EQ\(metadata\[beastHttp::field::content_length\], "1024"\)[\s\S]*?EXPECT_EQ\(empty\.result_int\(\), 204U\)/],
    ["PersistentConnectionRetainsParserLimitsAndClosesOnFailure", /payload_too_large[\s\S]*?EXPECT_FALSE\(rejected\.keep_alive\(\)\)/],
    ["PersistentConnectionRejectsAmbiguousFraming", /bad_request[\s\S]*?EXPECT_FALSE\(rejected\.keep_alive\(\)\)/],
    ["PersistentConnectionHonorsExplicitResponseClose", /EXPECT_FALSE\(terminal\.keep_alive\(\)\)/],
    ["PersistentConnectionEnforcesRequestBudget", /index <= 100U[\s\S]*?ASSERT_EQ\(response\.keep_alive\(\), index < 100U\)/],
    ["PersistentConnectionExpiresWhenIdle", /milliseconds\{250\}[\s\S]*?EXPECT_TRUE\(awaitSocketClosure\(stream\.socket\(\)\)\)/],
    ["StopClosesIdlePersistentSocketBeforeDestruction", /server\.stop\(\);\s*EXPECT_FALSE\(server\.running\(\)\);\s*EXPECT_TRUE\(awaitSocketClosure\(stream\.socket\(\)\)\)/],
  ];
  for (const [name, evidence] of persistentCases) {
    const start = integration.indexOf("TEST(BeastHttpIntegrationTest, " + name + ")");
    const end = integration.indexOf("TEST(", start + 5);
    assert.ok(start >= 0 && end > start, name);
    assert.match(integration.slice(start, end), evidence, name);
  }
});

test("native reset probe returns only safe status or transport categories", () => {
  const e2e = read("scripts/e2e-identity-platform.mjs");
  const start = e2e.indexOf("async function directNativeConnectionsProbe(jar)");
  const end = e2e.indexOf("async function waitUntilReady()", start);
  assert.ok(start > 0 && end > start);
  const probe = e2e.slice(start, end);
  assert.match(probe, /path: "\/account\/connections", method: "GET"/);
  assert.match(probe, /"x-forwarded-for": "127\.0\.0\.1"/);
  assert.match(probe, /agent: false, timeout: 1500/);
  assert.match(probe, /response\.resume\(\)/);
  assert.match(probe, /"invalid-status"/);
  assert.doesNotMatch(probe, /console\.|error\.message|error\.stack|response\.body/);
  assert.match(e2e, /const direct = await directNativeConnectionsProbe\(consumerJar\)/);
  assert.match(e2e, /stage=\$\{response\.headers\["x-openproof-e2e-upstream-stage"\]/);
});

test("unexpected Beast read-coroutine exceptions return sanitized JSON instead of dropping TCP", () => {
  const gateway = read("src/gateway/http.cpp");
  const start = gateway.indexOf("void sendReadFailureIfUnanswered() noexcept");
  const end = gateway.indexOf("asio::awaitable<void> readRequest()", start);
  assert.ok(start > 0 && end > start);
  const fallback = gateway.slice(start, end);
  assert.match(fallback, /m_response\.has_value\(\)/);
  assert.match(fallback, /beastHttp::status::internal_server_error/);
  assert.match(fallback, /beastHttp::field::cache_control, "no-store"/);
  assert.match(fallback, /failure\.keep_alive\(false\)/);
  assert.match(fallback, /write\(std::move\(failure\)\)/);
  assert.doesNotMatch(fallback, /exception\.what\(|error\.message\(|std::cerr|std::cout/);
  assert.match(gateway, /if \(error\) self->sendReadFailureIfUnanswered\(\)/);
});

test("Beast sockets and post-dispatch responses stay on the same strand", () => {
  const gateway = read("src/gateway/http.cpp");
  assert.match(gateway,
    /m_acceptor\.async_accept\(\s*asio::make_strand\(m_context\)/);
  // One socket-strand coroutine serves each request sequentially. It awaits
  // dispatch and the completed response before resetting per-request state.
  assert.match(gateway, /asio::co_spawn\(m_stream\.get_executor\(\),\s*serve\(\)/);
  const serveStart = gateway.indexOf("asio::awaitable<void> serve()");
  const serveEnd = gateway.indexOf("void sendReadFailureIfUnanswered() noexcept", serveStart);
  assert.ok(serveStart >= 0 && serveEnd > serveStart);
  const serveBody = gateway.slice(serveStart, serveEnd);
  assert.match(serveBody, /do \{\s*m_response\.reset\(\);\s*m_parser\.reset\(\);\s*m_continueReading = false;[\s\S]*?co_await readRequest\(\);\s*\} while \(m_continueReading\s*&& m_owner->m_running\.load\(std::memory_order_acquire\)\);/);
  assert.equal([...serveBody.matchAll(/co_await readRequest\(\);/g)].length, 1);
  assert.doesNotMatch(serveBody, /co_spawn|asio::post\(|m_buffer\.|dispatchHandler\(/);
  const readerBody = gateway.slice(gateway.indexOf("asio::awaitable<void> readRequest()"),
    gateway.indexOf("asio::awaitable<beastHttp::response<beastHttp::string_body>> dispatchOnWorker("));
  const workerBody = gateway.slice(
    gateway.indexOf("asio::awaitable<beastHttp::response<beastHttp::string_body>> dispatchOnWorker("),
    gateway.indexOf("asio::awaitable<beastHttp::response<beastHttp::string_body>> dispatchHandler("));
  assert.ok(readerBody.length > 0 && workerBody.length > 0);
  assert.match(readerBody, /m_parser\.emplace\(\);[\s\S]*?m_parser->header_limit\([\s\S]*?m_parser->body_limit\(m_owner->m_config\.bodyLimitBytes\(\)\);\s*m_stream\.expires_after\(m_owner->m_config\.readTimeout\(\)\);[\s\S]*?co_await beastHttp::async_read\(\s*m_stream, m_buffer, \*m_parser,/);
  assert.doesNotMatch(readerBody, /asio::make_strand\(|requestStrand/);
  assert.match(readerBody, /co_await asio::co_spawn\(m_owner->m_handlerPool\.get_executor\(\),\s*dispatchOnWorker\(std::move\(\*operation\), version, headRequest\),\s*asio::use_awaitable\)/);
  assert.match(workerBody, /auto executor = co_await asio::this_coro::executor;/);
  assert.match(workerBody, /auto requestStrand = asio::make_strand\(executor\);/);
  assert.match(workerBody, /co_return co_await asio::co_spawn\(requestStrand,\s*dispatchHandler\(std::move\(operation\), version, headRequest\),\s*asio::use_awaitable\)/);
  assert.doesNotMatch(workerBody, /m_stream|m_context|m_handlerPool/);
  assert.ok(readerBody.indexOf("m_response.emplace(std::move(wire))") > readerBody.indexOf("co_await asio::co_spawn("));
  assert.ok(readerBody.indexOf("co_await writeResponse(headRequest);") > readerBody.indexOf("m_response.emplace(std::move(wire))"));
  assert.doesNotMatch(gateway, /asio::post\(m_owner->m_context,/);
  const integration = read("tests/gateway/http_integration_test.cpp");
  const start = integration.indexOf(
    "TEST(BeastHttpIntegrationTest, NativeHttpConcurrentResponsesUseIndependentStrands)");
  assert.ok(start > 0);
  const testBody = integration.slice(start, integration.indexOf("TEST(", start + 5));
  assert.match(testBody, /64U, 32U/);
  assert.match(testBody, /round < 3/);
  assert.match(testBody, /clients\.reserve\(16\)/);
  assert.match(testBody, /EXPECT_EQ\(completed\.load\(std::memory_order_relaxed\), 16\)/);
});

test("reserved PostgreSQL permits remain exclusive and cancellation-safe", () => {
  const header = read("src/storage/postgres/async_pool.cppm");
  const implementation = read("src/storage/postgres/async_pool.cpp");
  assert.match(header, /struct PoolPermitDeleter final/);
  assert.match(header, /void \(\*recover\)\(void\*\) noexcept = nullptr/);
  assert.match(header, /std::unique_ptr<void, PoolPermitDeleter> m_permit/);
  assert.match(implementation, /struct Slot final/);
  assert.match(implementation, /std::weak_ptr<State> owner/);
  assert.match(implementation, /static void recoverSlot\(void\* raw\) noexcept/);
  assert.match(implementation, /SlotToken recovered\{raw, PoolPermitDeleter\{&State::recoverSlot\}\}/);
  assert.match(implementation, /state->returnSlot\(recovered\)/);
  assert.match(implementation, /return queue\.try_send\(boost::system::error_code\{\},\s*std::move\(token\)\)/);
  assert.match(implementation, /recovered\.release\(\)/);
  assert.match(implementation, /new Slot\{weak_from_this\(\), \{\}\}/);
  assert.match(implementation, /const bool received=queue\.try_receive\(/);
  assert.match(implementation, /auto permit=take\(fixed\?fixedSlots:slots\);/);
  assert.match(implementation, /if \(!permit\) permit=take\(fixed\?slots:fixedSlots\);/);
  assert.match(implementation, /if \(!waiters\.empty\(\)\) return \{\};/);
  assert.match(implementation, /index < maximumConnections/);
  assert.equal([...implementation.matchAll(/new Slot\{/g)].length,1);
  assert.match(implementation, /m_state->returnSlot\(m_permit\)/);
  assert.match(implementation, /struct Waiter final/);
  assert.match(implementation, /std::list<std::shared_ptr<Waiter>> waiters/);
  assert.match(implementation, /SlotToken reserved;/);
  assert.match(implementation, /if \(waiters\.empty\(\)\) \{[\s\S]*?return queue\.try_send/);
  assert.match(implementation, /auto selectedPosition = waiters\.begin\(\);[\s\S]*?maximumModeAffinitySkips = 8U;[\s\S]*?const bool fixed = slot->connection->fixedMode\(\);[\s\S]*?if \(\(\*candidate\)->fixed == fixed\)[\s\S]*?selected = std::move\(\*selectedPosition\);[\s\S]*?waiters\.erase\(selectedPosition\);[\s\S]*?selected->reserved = std::move\(token\);/);
  assert.match(implementation, /const bool fixed;/);
  const poolTests = read("tests/storage/postgres_async_pool_test.cpp");
  assert.match(poolTests, /CompatibleModeWaiterRetainsPreparedLeaseUnderBoundedHandoff/);
  assert.match(poolTests, /FixedOperation::Readiness/);
  assert.match(poolTests, /fixedRetainedPreparedSession/);
  assert.match(implementation, /selected->reserved = std::move\(token\);\s*\}\s*\/\/[^\n]*\n\s*wake\(std::move\(selected\)\);/);
  assert.match(implementation, /asio::post\(executor, \[waiter = std::move\(waiter\)\]/);
  assert.match(implementation, /waiter->timer\.cancel\(\)/);
  assert.match(implementation, /auto executor = waiter->executor;/);
  assert.match(implementation, /Registration registration\{\*state, waiter, fixed\}/);
  assert.match(implementation, /if \(state\.waiters\.empty\(\)\) waiter->reserved = state\.tryTakeIdle\(fixed\);/);
  assert.match(implementation, /if \(!waiter->reserved\)\s*waiter->position = state\.waiters\.insert/);
  assert.match(implementation, /~Registration\(\) noexcept\s*\{\s*SlotToken unclaimed;\s*\{[\s\S]*?unclaimed = std::move\(waiter->reserved\);\s*\}/);
  assert.match(implementation, /auto permit = registration\.takeReserved\(\);/);
  assert.match(implementation, /co_await waiter->timer\.async_wait/);
  assert.match(implementation, /cancellation\.cancelled\(\) != asio::cancellation_type::none/);
  assert.match(implementation, /if \(!permit\) \{[\s\S]*?State::waitForPermit\(state, admissionDeadline,fixed\)/);
  assert.doesNotMatch(implementation, /notifyWaiter\(/);
  assert.doesNotMatch(implementation, /retryInterval|retryTimer/);
  assert.match(implementation, /"DISCARD ALL"/);
  assert.doesNotMatch(implementation, /slots\.async_receive\(/);
  assert.match(implementation, /auto connection = std::move\(slot->connection\)/);
  assert.match(implementation, /slot->connection = std::move\(m_connection\)/);
  assert.match(implementation, /if \(!returned\) std::terminate\(\)/);
  assert.doesNotMatch(implementation, /std::condition_variable/);
});

test("native account connections retain legacy registered-provider projection", () => {
  const start = main.indexOf("connectionsReader = [reader, registered = providers.ids()]");
  const end = main.indexOf("ReadTotpStatus totpStatusReader", start);
  assert.ok(start >= 0 && end > start);
  const adapter = main.slice(start, end);
  assert.match(adapter, /co_await reader->readConnectionsAsync\(std::move\(owner\)\)/);
  assert.match(adapter, /std::erase_if\(result->second/);
  assert.match(adapter, /std::ranges::find\(registered, external\.providerId\(\)\) == registered\.end\(\)/);
  const e2e = read("scripts/e2e-identity-platform.mjs");
  const insert = e2e.indexOf("INSERT INTO openproof.external_identities(provider,external_subject,identity_id,linked_at_ms) \" +");
  const fixture = e2e.indexOf("fixture-retired-provider", insert);
  const readList = e2e.indexOf("const connectionsBefore = await edgeRequest", fixture);
  const stress = e2e.indexOf("const reads = await Promise.all(Array.from({ length: 8 }", readList);
  const cleanup = e2e.indexOf("DELETE FROM openproof.external_identities WHERE provider='fixture-retired-provider'", stress);
  assert.ok(insert >= 0 && fixture > insert && readList > fixture && stress > readList && cleanup > stress);
});
