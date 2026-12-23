#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>
#include <boost/asio.hpp>

#include <chrono>
#include <future>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>


import openproof.storage.postgres.session_authority;
import openproof.storage.postgres.async_detail;
import openproof.storage.postgres.delegated_access_row;
import openproof.foundation;
import openproof.identity.core;
import openproof.session;
import openproof.security;

namespace {

namespace pg = openproof::storage::postgres;

namespace sess = openproof::session;

using Fields = std::vector<std::optional<std::string>>;

namespace fnd = openproof::foundation;
namespace detail = pg::async_detail;

template<class T>
concept ExposesGatewayFingerprint = requires(const T& verifier,const fnd::SecretString& bearer) {
    verifier.fingerprintForGateway(bearer);
};
template<class T>
concept ExposesVerificationOnLease = requires(const T& verifier,detail::AsyncConnection& connection,
    sess::TokenDigest digest,fnd::Instant now,fnd::Duration timeout) {
    verifier.verifyOnLease(connection,digest,now,timeout);
};
template<class T>
concept ExposesPoolPolicy = requires(const T& repository,const detail::AsyncConnectionPool& pool,
    fnd::Duration timeout) {
    repository.permitsSharedLease(pool,timeout);
};
template<class T>
concept ExposesDigestVerification = requires(const pg::CoroutineSessionAuthenticator& verifier,
    detail::AsyncConnectionPool& pool,openproof::identity::core::OrganizationId tenant,
    fnd::Duration timeout,fnd::Result<sess::TokenDigest> digest,
    fnd::Result<std::string> delegated,fnd::Instant now,const fnd::ClockSource& clock) {
    T::verifyProtectedDigestsAsync(verifier,pool,tenant,timeout,digest,delegated,now,clock);
};
static_assert(!ExposesGatewayFingerprint<pg::CoroutineSessionAuthenticator>);
static_assert(!ExposesVerificationOnLease<pg::CoroutineSessionAuthenticator>);
static_assert(!ExposesPoolPolicy<pg::CoroutinePostgresSessionRepository>);
static_assert(!ExposesDigestVerification<pg::GatewaySessionAuthority>);


[[nodiscard]] Fields activeRow()
{
    return {
        "session-domain-1", "identity-1", "provider-1",
        "1", "3", "t", "0",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "1000", "1200", "1500", "10000", "3000",
        std::nullopt, "Test client", std::nullopt
    };
}

TEST(PostgresCoroutineDomainTest, ValidRowRestoresStronglyTypedSession)
{
    const auto restored = pg::PostgresSessionDomainAdapter::restore(activeRow());
    ASSERT_TRUE(restored);
    EXPECT_EQ(restored->id().value(), "session-domain-1");
    EXPECT_EQ(restored->identity().value(), "identity-1");
    EXPECT_EQ(restored->provider().value(), "provider-1");
    EXPECT_EQ(restored->state(), sess::SessionState::Active);
    EXPECT_EQ(restored->lastSeenAt().time_since_epoch().count(), 1500);
    EXPECT_EQ(restored->idleTimeout().count(), 3000);
    ASSERT_TRUE(restored->userAgent().has_value());
    EXPECT_EQ(*restored->userAgent(), "Test client");
    EXPECT_FALSE(restored->remoteAddress().has_value());
    EXPECT_FALSE(restored->revokedAt().has_value());
}

TEST(PostgresCoroutineDomainTest, RevokedSessionRestoresWithoutAuthBypass)
{
    auto row = activeRow();
    row[6] = "1";
    row[13] = "1700";
    auto restored = pg::PostgresSessionDomainAdapter::restore(row);
    ASSERT_TRUE(restored);
    EXPECT_EQ(restored->state(), sess::SessionState::Revoked);
    const auto digest = restored->tokenDigest();
    const auto used = restored->use(
        digest, openproof::foundation::Instant{std::chrono::milliseconds{1800}});
    EXPECT_FALSE(used);
}

TEST(PostgresCoroutineDomainTest, CorruptedRowsAreDeniedWithoutException)
{
    const auto original = activeRow();
    const auto checkInvalid = [](Fields row) {
        const auto result = pg::PostgresSessionDomainAdapter::restore(row);
        EXPECT_FALSE(result);
        if (!result) {
            EXPECT_EQ(result.error().code(),
                          openproof::foundation::ErrorCode::Internal);
        }
    };
    auto empty = original;
    empty.pop_back();
    checkInvalid(empty);
    auto badBoolean = original;
    badBoolean[5] = "true";
    checkInvalid(badBoolean);
    auto missingDigest = original;
    missingDigest[7] = "nonhex-digest";
    checkInvalid(missingDigest);
    auto illegalState = original;
    illegalState[6] = "3";
    checkInvalid(illegalState);
    auto missingRequired = original;
    missingRequired[0] = std::nullopt;
    checkInvalid(missingRequired);
    auto invalidLifetime = original;
    invalidLifetime[11] = "1499";
    checkInvalid(invalidLifetime);
    auto orphanRevocation = original;
    orphanRevocation[13] = "1900";
    checkInvalid(orphanRevocation);
    auto overlongAgent = original;
    overlongAgent[14] = std::string(1025, 'x');
    checkInvalid(overlongAgent);
}

boost::asio::awaitable<void> verifyCoroutineRepositoryFailureIsolation(
    pg::CoroutinePostgresSessionRepository& repository,
    bool& findDenied, bool& useDenied,
    bool& writeDenied, bool& collectionDenied)
{
    // A deliberately invalid libpq keyword avoids reaching any live DB.
    // The repository must discard a failed physical connect and return a
    // sanitized error rather than leaking credentials or throwing at HTTP.
    auto first = co_await repository.find(sess::SessionId{"missing"});
    findDenied = !first &&
        first.error().code() == openproof::foundation::ErrorCode::Unavailable;
    auto next = co_await repository.use(
        sess::TokenDigest{openproof::security::Sha256Digest{}},
        openproof::foundation::Instant{std::chrono::milliseconds{1800}});
    useDenied = !next &&
        next.error().code() == openproof::foundation::ErrorCode::Unavailable;
    auto source = pg::PostgresSessionDomainAdapter::restore(activeRow());
    if (source) {
        auto stored = co_await repository.add(std::move(source).value());
        writeDenied = !stored && stored.error().code()
            == openproof::foundation::ErrorCode::Unavailable;
    }
    const auto listing = co_await repository.list(
        openproof::identity::core::IdentityId{"identity-1"});
    const auto counted = co_await repository.size();
    collectionDenied = !listing && !counted &&
        listing.error().code() == openproof::foundation::ErrorCode::Unavailable
        && counted.error().code() == openproof::foundation::ErrorCode::Unavailable;
}

TEST(PostgresCoroutineDomainTest, NativeRepositoryUsesAsyncPoolAndFailsClosed)
{
    boost::asio::io_context io;
    pg::CoroutinePostgresSessionRepository repository{
        io.get_executor(),
        openproof::foundation::SecretString{
            "openproof_invalid_connection_keyword=invalid"},
        1U, std::chrono::milliseconds{100},
        std::chrono::milliseconds{100},
        std::chrono::milliseconds{100}};
    bool findDenied = false, useDenied = false;
    bool writeDenied = false, collectionDenied = false;
    auto future = boost::asio::co_spawn(io,
        verifyCoroutineRepositoryFailureIsolation(
            repository, findDenied, useDenied,
            writeDenied, collectionDenied), boost::asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(findDenied);
    EXPECT_TRUE(useDenied);
    EXPECT_TRUE(writeDenied);
    EXPECT_TRUE(collectionDenied);
}

boost::asio::awaitable<void> verifyBearerAuthenticationBridge(
    pg::CoroutineSessionAuthenticator& authenticator,
    bool& emptyRejected, bool& dbFailedClosed)
{
    auto empty = co_await authenticator.authenticate(
        openproof::foundation::SecretString{std::string{}});
    emptyRejected = !empty && empty.error().code()
        == openproof::foundation::ErrorCode::AuthenticationFailed;
    auto validShape = co_await authenticator.authenticate(
        openproof::foundation::SecretString{
            "only-a-test-bearer-not-a-real-credential"});
    dbFailedClosed = !validShape && validShape.error().code()
        == openproof::foundation::ErrorCode::Unavailable;
}

TEST(PostgresCoroutineDomainTest, BearerHmacAuthenticationUsesAsyncRepository)
{
    namespace fnd = openproof::foundation;
    boost::asio::io_context io;
    pg::CoroutinePostgresSessionRepository repository{
        io.get_executor(),
        fnd::SecretString{"openproof_invalid_connection_keyword=invalid"},
        1U, std::chrono::milliseconds{100},
        std::chrono::milliseconds{100}, std::chrono::milliseconds{100}};
    const fnd::ManualClockSource clock{
        fnd::Instant{std::chrono::milliseconds{1800}}};
    EXPECT_THROW((pg::CoroutineSessionAuthenticator{
        repository, clock, fnd::SecretString{std::string(31, 'k')}}),
        std::invalid_argument);
    pg::CoroutineSessionAuthenticator authenticator{
        repository, clock, fnd::SecretString{std::string(32, 'k')}};
    bool emptyRejected = false;
    bool dbFailedClosed = false;
    auto future = boost::asio::co_spawn(
        io, verifyBearerAuthenticationBridge(
            authenticator, emptyRejected, dbFailedClosed),
        boost::asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(emptyRejected);
    EXPECT_TRUE(dbFailedClosed);
}


TEST(PostgresCoroutineDomainTest, GatewayAuthorityLinksAndDeniesInvalidOrUnavailableCredential)
{
    boost::asio::io_context io;
    const std::string connection="openproof_invalid_connection_keyword=invalid";
    const fnd::Duration timeout{100};
    const fnd::ManualClockSource clock{fnd::Instant{fnd::Duration{1800}}};
    pg::CoroutinePostgresSessionRepository repository{io.get_executor(),
        fnd::SecretString{connection},1U,timeout,timeout,timeout};
    pg::CoroutineSessionAuthenticator verifier{repository,clock,
        fnd::SecretString{std::string(32,'k')}};
    const fnd::SecretString delegatedKey{std::string(32,'d')};
    detail::AsyncConnectionPool pool{io.get_executor(),connection,1U,timeout,timeout};
    detail::AsyncConnectionPool otherPool{io.get_executor(),connection+"-other",1U,timeout,timeout};
    const openproof::identity::core::OrganizationId tenant{"authority-test"};
    const auto operation=[&](detail::AsyncConnectionPool& selected,fnd::Duration budget,
        std::string credential) {
        std::optional<fnd::Result<pg::GatewaySessionAuthority::ProtectedCredential>> result;
        auto pending=boost::asio::co_spawn(io,[&]() -> boost::asio::awaitable<void> {
            result.emplace(co_await pg::GatewaySessionAuthority::verifyProtectedAccessAsync(
                verifier,selected,tenant,budget,fnd::SecretString{std::move(credential)},delegatedKey,clock));
        },boost::asio::use_future);
        io.restart();
        io.run();
        pending.get();
        return std::move(result).value();
    };
    const auto empty=operation(pool,timeout,"");
    ASSERT_FALSE(empty);
    EXPECT_EQ(empty.error().code(),fnd::ErrorCode::AuthenticationFailed);
    const auto wrongPool=operation(otherPool,timeout,"test-bearer");
    ASSERT_FALSE(wrongPool);
    EXPECT_EQ(wrongPool.error().code(),fnd::ErrorCode::Unavailable);
    const auto wrongBudget=operation(pool,fnd::Duration{50},"test-bearer");
    ASSERT_FALSE(wrongBudget);
    EXPECT_EQ(wrongBudget.error().code(),fnd::ErrorCode::Unavailable);
    const auto outage=operation(pool,timeout,"test-bearer");
    ASSERT_FALSE(outage);
    EXPECT_EQ(outage.error().code(),fnd::ErrorCode::Unavailable);
}

TEST(PostgresCoroutineDomainTest, DelegatedAccessRowPreservesSenderGrantsAndIssueTime)
{
    namespace fnd = openproof::foundation;
    const Fields row{"identity-1", "provider-1", "1", "3", "t", "1000",
        "10000", "client-1", "0", "test-proof", "openid\x1f" "account",
        "resource-a", "1200"};
    const auto now=fnd::Instant{fnd::Duration{1500}};
    const auto decoded=pg::decodeDelegatedAccessRow(row,now);
    ASSERT_TRUE(decoded);
    EXPECT_TRUE(decoded->access.permits("openid"));
    EXPECT_TRUE(decoded->access.permits("account"));
    EXPECT_TRUE(decoded->access.permitsAudience("resource-a"));
    ASSERT_TRUE(decoded->access.senderConstraint());
    EXPECT_EQ(decoded->access.senderConstraint()->value(),"test-proof");
    EXPECT_EQ(decoded->issuedAt.time_since_epoch().count(),1200);
}

TEST(PostgresCoroutineDomainTest, DelegatedAccessRowDeniesMalformedOrExcessGrantState)
{
    namespace fnd = openproof::foundation;
    const Fields valid{"identity-1", "provider-1", "1", "3", "t", "1000",
        "10000", "client-1", std::nullopt, std::nullopt, "openid",
        "resource-a", "1200"};
    const auto now=fnd::Instant{fnd::Duration{1500}};
    ASSERT_TRUE(pg::decodeDelegatedAccessRow(valid,now));
    auto row=valid;
    row.pop_back();
    EXPECT_FALSE(pg::decodeDelegatedAccessRow(row,now));
    row=valid;
    row[8]="0";
    EXPECT_FALSE(pg::decodeDelegatedAccessRow(row,now));
    row=valid;
    row[10]="openid\x1f";
    EXPECT_FALSE(pg::decodeDelegatedAccessRow(row,now));
    row=valid;
    row[10]=std::string{};
    for (std::size_t i=0;i<257U;++i) {
        if (i) row[10]->push_back('\x1f');
        row[10]->append("scope");
    }
    EXPECT_FALSE(pg::decodeDelegatedAccessRow(row,now));
    row=valid;
    row[12]="1600";
    EXPECT_FALSE(pg::decodeDelegatedAccessRow(row,now));
}

} // namespace
