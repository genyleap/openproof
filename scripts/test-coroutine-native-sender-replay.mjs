import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
const root=path.resolve(import.meta.dirname,"..");
const read=file=>fs.readFileSync(path.join(root,file),"utf8");
test("native replay store consumes global keys atomically with bounded cleanup",()=>{
  const sql=read("src/storage/postgres/coroutine_canonical_finalizer.cpp");
  const start=sql.indexOf("CoroutinePostgresCanonicalFinalizer::consumeSenderReplayAsync(");
  const body=sql.slice(start,sql.indexOf("CoroutinePostgresCanonicalFinalizer::authorizeHandoffOwnerAsync(",start));
  for (const table of ["oauth_dpop_replays","oauth_mtls_forwarding_replays"]) assert.ok(body.includes(table));
  assert.equal([...body.matchAll(/ON CONFLICT/g)].length,2);
  assert.equal([...body.matchAll(/WHERE r.expires_at_ms<=\$4 RETURNING 1/g)].length,2);
  assert.equal([...body.matchAll(/LIMIT 64 FOR UPDATE SKIP LOCKED/g)].length,2);
  assert.match(body,/expiresAt<=now/);
  assert.match(body,/if \(result.rows.empty\(\)\)/);
  assert.doesNotMatch(body,/m_impl->organization|PQexec\(|std::mutex/);
});
test("native sender verification shares cryptography and never invokes legacy replay storage",()=>{
  const source=read("src/oauth/http/sender.cpp");
  const prepare=source.slice(source.indexOf("SenderProofVerifier::prepareDpop("),
    source.indexOf("SenderProofVerifier::verifyDpop("));
  for (const guard of ["verifyRs256Jwk","expectedHtu(request)","expectedAth","replayWindow",
    "constantTimeEquals","assertedAt + maximumAge <= now"]) assert.ok(prepare.includes(guard),guard);
  const native=source.slice(source.indexOf("SenderProofVerifier::verifyAsync("),
    source.indexOf("SenderProofVerifier::tokenEndpointConstraint("));
  assert.match(native,/prepareDpop\(request,&accessToken\):prepareMtlsForwarding\(request\)/);
  assert.match(native,/prepared->binding.value\(\)!=constraint.value\(\)/);
  assert.match(native,/co_return co_await consume\(/);
  assert.doesNotMatch(native,/m_dpop->consume\(|m_mtlsReplays->|verifyDpop\(/);
});

test("native delegated proxy verifies sender and route grants before policy and forwarding",()=>{
  const app=read("apps/opp/main.cpp");
  const source=read("src/gateway/http_coroutine.cpp");
  const domain=read("src/gateway/gateway.cpp");
  const body=source.slice(source.indexOf("auto started = begin(*m_gateway"));
  const ordered=["co_await m_verify(","co_await m_verifyDelegated(","co_await m_verifySender(",
    "pending.credential=foundation::SecretString{}","delegated->permits(","delegated->permitsAudience(",
    "admitIdentity(","co_await m_authorize(","co_await m_transport->sendAsync("];
  let last=-1;
  for (const marker of ordered) {
    const index=body.indexOf(marker);
    assert.ok(index>last,marker);
    last=index;
  }
  assert.match(body,/authenticated.error\(\).code\(\)!=foundation::ErrorCode::AuthenticationFailed/);
  assert.match(body,/if \(!m_verifySender\)/);
  assert.match(app,/nativeCanonical->readDelegatedAccessAsync\(/);
  assert.match(app,/nativeGatewaySender->verifyAsync\(/);
  assert.match(app,/reader->consumeSenderReplayAsync\(/);
  const finish=domain.slice(domain.indexOf("GatewayNativePreparationSource::finish("),domain.indexOf("Gateway::nextForwardEndpoint("));
  assert.match(finish,/x-openproof-client-id/);
  assert.match(finish,/x-openproof-scopes/);
  assert.match(finish,/pending.request.eraseHeader\(name\)/);
});

test("combined gateway verification retains first-party precedence and one reset lease",()=>{
  const app=read("apps/opp/main.cpp");
  const canonical=read("src/storage/postgres/coroutine_canonical_finalizer.cpp");
  const store=read("src/storage/postgres/coroutine_gateway_session_authority.cpp");
  const verifier=read("src/storage/postgres/coroutine_session_authenticator.cpp");
  const adapter=read("src/gateway/http_coroutine.cpp");
  const prepare=store.slice(store.indexOf("GatewaySessionAuthority::verifyProtectedAccessAsync("),
    store.indexOf("GatewaySessionAuthority::verifyProtectedDigestsAsync("));
  assert.match(prepare,/verifier.fingerprintForGateway\(credential\)/);
  assert.match(prepare,/security::hmacSha256\(delegatedKey,credential.expose\(\)\)/);
  assert.doesNotMatch(prepare,/co_await|co_return/);
  const body=store.slice(store.indexOf("GatewaySessionAuthority::verifyProtectedDigestsAsync("),
    store.length);
  assert.equal([...body.matchAll(/pool.acquireFixed\(deadline\)/g)].length,1);
  const compatibility=body.indexOf("verifier.m_repository->permitsSharedLease(pool,queryTimeout)");
  assert.ok(compatibility>=0 && compatibility<body.indexOf("pool.acquireFixed(deadline)"));
  assert.match(body,/if \(!verifier.m_repository->permitsSharedLease\(pool,queryTimeout\)\)\s*co_return foundation::fail\(E::Unavailable\)/);
  const pool=read("src/storage/postgres/async_pool.cpp");
  assert.match(pool,/m_state->connectionString==other.m_state->connectionString/);
  assert.match(pool,/m_state->acquireTimeout==other.m_state->acquireTimeout/);
  assert.match(pool,/m_state->connectTimeout==other.m_state->connectTimeout/);
  assert.match(read("src/storage/postgres/coroutine_session_repository.cpp"),/m_impl->queryTimeout==queryTimeout && m_impl->pool.sameConnectionPolicy\(pool\)/);
  const first=body.indexOf("co_await verifier.verifyOnLease(lease.connection()");
  const accepted=body.indexOf("if (first) co_return ProtectedCredential");
  const denied=body.indexOf("if (first.error().code()!=E::AuthenticationFailed)");
  const delegated=body.indexOf("co_await lease.connection().queryFixed(");
  assert.ok(first>=0 && accepted>first && denied>accepted && delegated>denied);
  assert.match(body,/const auto delegatedNow=clock.now\(\)/);
  assert.match(body,/FixedOperation::Access,std::move\(params\),remaining\(deadline\)/);
  assert.match(body,/decodeDelegatedAccessRow\(result.rows.front\(\),delegatedNow\)/);
  assert.match(canonical,/GatewaySessionAuthority::verifyProtectedAccessAsync\(verifier,m_impl->pool,\s*m_impl->organization,m_impl->queryTimeout,std::move\(credential\),delegatedKey,clock\)/);
  const verify=verifier.slice(verifier.indexOf("CoroutineSessionAuthenticator::verifyOnLease("),
    verifier.indexOf("CoroutineSessionAuthenticator::verifyAsync("));
  assert.match(verify,/co_await sql.useToken\(connection/);
  assert.match(verify,/PostgresSessionDomainAdapter::restore\(\*fields\)/);
  assert.match(verify,/acceptVerifiedSession\(std::move\(restored\).value\(\),m_clock->now\(\)\)/);
  assert.match(verify,/co_return foundation::fail\(foundation::ErrorCode::Unavailable/);
  assert.match(app,/nativeCanonical->verifyProtectedAccessAsync\(\*nativeGatewayVerifier/);
  assert.match(adapter,/if \(m_verifyEither\) \{[\s\S]*?co_await m_verifyEither[\s\S]*?if \(!verified\) co_return reject[\s\S]*?delegated=std::move\(verified->second\)/);
  assert.match(adapter,/if \(delegated\) \{\s*if \(delegated->senderConstraint\(\)\)/);
  const tests=read("tests/storage/postgres_async_canonical_test.cpp");
  for(const term of ["delegatedOnly && delegatedOnly->second","EXPECT_FALSE(firstWins->second)","EXPECT_EQ(firstWins->first.session().id(),firstPartyId)","fallback && fallback->second"])
    assert.ok(tests.includes(term),term);
});

test("canonical verification declares its repository link dependency",()=>{
  const cmake=read("src/storage/postgres/CMakeLists.txt");
  const start=cmake.indexOf("openproof_add_module(openproof_postgres_async_canonical");
  const end=cmake.indexOf("target_include_directories(openproof_postgres_async_canonical",start);
  assert.ok(start>=0 && end>start);
  assert.match(cmake.slice(start,end),/\bLINK_PUBLIC\b[\s\S]*\bopenproof_postgres_async_repository\b/);
});
