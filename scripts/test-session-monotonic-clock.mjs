#!/usr/bin/env node
// Source regression only: native SQL semantics also require disposable-DB C++ tests.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

const root = path.resolve(import.meta.dirname, "..");
const read = name => fs.readFileSync(path.join(root, name), "utf8");
const native = read("src/storage/postgres/async_session.cpp");
test("the retired synchronous session implementation cannot return",()=>{
  assert.equal(fs.existsSync(path.join(root,"src/storage/postgres/postgres.cpp")),false);
  assert.doesNotMatch(read("src/storage/postgres/CMakeLists.txt"),/\bopenproof_storage_postgres\b/);
});
for (const [name, source, useStart, rotateStart, revokeStart] of [
  ["native", native, "AsyncSessionSql::useToken(", "AsyncSessionSql::rotateToken(", "AsyncSessionSql::revoke("],
]) {
  test(name + " session usage cannot roll back last-seen time", () => {
    const use = source.slice(source.indexOf(useStart), source.indexOf(rotateStart));
    const catalog=read("src/storage/postgres/async_fixed_catalog.hpp");
    const statement=catalog.slice(catalog.indexOf("inline std::string sessionUseSql("),catalog.indexOf("inline std::string accessSql("));
    assert.match(use, /queryFixed\(FixedOperation::SessionUse/);
    assert.match(use, /sessionUseSql\(tableName\(m_table\)\)/);
    assert.match(statement, /GREATEST\(last_seen_at_ms,\$2::bigint\)/);
    assert.match(statement, /\$2::bigint>=absolute_expires_at_ms/);
    assert.match(statement, /\$2::bigint>=last_seen_at_ms\+idle_timeout_ms/);
  });
  test(name + " token rotation cannot roll back last-seen time", () => {
    const rotate = source.slice(source.indexOf(rotateStart), source.indexOf(revokeStart));
    assert.match(rotate, /GREATEST\(last_seen_at_ms,\$4::bigint\)/);
    assert.match(rotate, /\$4::bigint<absolute_expires_at_ms/);
    assert.match(rotate, /\$4::bigint<last_seen_at_ms\+idle_timeout_ms/);
  });
}

test("standalone session verification uses the fixed lease without promoting general mutations",()=>{
  const repository=read("src/storage/postgres/coroutine_session_repository.cpp");
  const use=repository.slice(repository.indexOf("CoroutinePostgresSessionRepository::use("),
    repository.indexOf("CoroutinePostgresSessionRepository::find("));
  assert.match(use,/m_impl->pool.acquireFixed\(deadline\)/);
  assert.match(use,/m_impl->sql.useToken\(/);
  assert.equal([...repository.matchAll(/\.acquireFixed\(/g)].length,1);
  assert.match(repository,/pool.acquire\(deadline\)/);
  const integration=read("tests/storage/postgres_coroutine_repository_integration_test.cpp");
  assert.match(integration,/stale && stale->lastSeenAt\(\)==kNow\+2min/);
});

test("disposable C++ session regression covers stale use, stale rotate, and expiry", () => {
  const source = read("tests/storage/postgres_async_session_test.cpp");
  assert.match(source, /TEST\(PostgresAsyncSessionSqlTest, StaleConcurrentClocksNeverRegressLastSeen\)/);
  assert.match(source, /sql\.useToken\(\*conn, kDigestA, 1800, 3s\)/);
  assert.match(source, /sql\.useToken\(\*conn, kDigestA, 1300, 3s\)/);
  assert.match(source, /sql\.rotateToken\([\s\S]*?kDigestA, kDigestB, 1200, 3s\)/);
  assert.match(source, /sql\.useToken\(\*conn, kDigestB, 3500, 3s\)/);
});
