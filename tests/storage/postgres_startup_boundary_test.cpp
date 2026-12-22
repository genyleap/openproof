#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>
#include <chrono>
#include <cstddef>
#include <filesystem>

import openproof.storage.postgres.startup;
import openproof.foundation;
import openproof.security;

namespace {

namespace asio = boost::asio;
namespace fnd = openproof::foundation;
namespace sec = openproof::security;
namespace pg = openproof::storage::postgres;
using namespace std::chrono_literals;

TEST(PostgresStartupBoundaryTest, InvalidInputDoesNotReachDatabase)
{
    const auto dsn = [] {
        return fnd::SecretString{"openproof_invalid_connection_keyword=invalid"};
    };
    sec::Sha256Digest current{};
    sec::Sha256Digest replacement{};
    replacement[0] = std::byte{1};

    const auto checked = pg::verifyMasterKeyBeforeListener(dsn(), 0U, current);
    ASSERT_FALSE(checked);
    EXPECT_EQ(checked.error().code(), fnd::ErrorCode::InvalidArgument);

    const auto sameVersion = pg::rotateMasterKeyOffline(dsn(), 1U, current, 1U, replacement, true);
    ASSERT_FALSE(sameVersion);
    EXPECT_EQ(sameVersion.error().code(), fnd::ErrorCode::InvalidArgument);

    const auto sameFingerprint = pg::rotateMasterKeyOffline(dsn(), 1U, current, 2U, current, true);
    ASSERT_FALSE(sameFingerprint);
    EXPECT_EQ(sameFingerprint.error().code(), fnd::ErrorCode::InvalidArgument);

    const auto currentKey = sec::AeadKey::create(fnd::SecretString{"0123456789abcdef0123456789abcdef"});
    ASSERT_TRUE(currentKey);
    const auto sameKey = pg::rekeyTotpOffline(dsn(), currentKey.value(), 1U, currentKey.value(), 2U, true);
    ASSERT_FALSE(sameKey);
    EXPECT_EQ(sameKey.error().code(), fnd::ErrorCode::InvalidArgument);

    asio::io_context io;
    auto zero = asio::co_spawn(io, pg::migrateSchemaAsync(dsn(), {}, fnd::Duration::zero()), asio::use_future);
    auto tooLong = asio::co_spawn(io, pg::migrateSchemaAsync(dsn(), {}, 11min), asio::use_future);
    io.run();
    const auto zeroResult = zero.get();
    const auto longResult = tooLong.get();
    ASSERT_FALSE(zeroResult);
    ASSERT_FALSE(longResult);
    EXPECT_EQ(zeroResult.error().code(), fnd::ErrorCode::InvalidArgument);
    EXPECT_EQ(longResult.error().code(), fnd::ErrorCode::InvalidArgument);
}


} // namespace
