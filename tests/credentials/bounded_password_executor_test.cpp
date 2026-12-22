#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <future>
#include <optional>
#include <string>
#include <utility>

import openproof.credentials.password_executor;
import openproof.credentials;
import openproof.foundation;

namespace {

namespace asio = boost::asio;

namespace cred = openproof::credentials;

namespace fnd = openproof::foundation;

TEST(BoundedPasswordExecutorTest, VerifiesRealHashesAndNeverAuthenticatesDummy)
{
    const auto policy = cred::PasswordPolicy::create(1024U, 8U, 1U, 16U, 32U, 2U * 1024U * 1024U);
    ASSERT_TRUE(policy);
    auto maker = cred::PasswordHasher::create(fnd::SecretString{std::string(32U, 'p')}, policy.value());
    auto worker = cred::PasswordHasher::create(fnd::SecretString{std::string(32U, 'p')}, policy.value());
    ASSERT_TRUE(maker && worker);
    auto hash = maker->hash(fnd::SecretString{"fixture-password"});
    ASSERT_TRUE(hash);
    auto executor = cred::BoundedPasswordExecutor::create(std::move(worker).value(), 1U);
    ASSERT_TRUE(executor);
    asio::io_context io;
    auto run = [&]<typename T>(asio::awaitable<T> pending) {
        io.restart();
        auto complete = asio::co_spawn(io, std::move(pending), asio::use_future);
        io.run();
        return complete.get();
    };
    auto correct = run(executor.value()->verifyAsync(fnd::SecretString{"fixture-password"}, hash.value()));
    ASSERT_TRUE(correct);
    EXPECT_TRUE(correct.value());
    auto wrong = run(executor.value()->verifyAsync(fnd::SecretString{"incorrect-password"}, hash.value()));
    ASSERT_TRUE(wrong);
    EXPECT_FALSE(wrong.value());
    auto missing = run(executor.value()->verifyAsync(fnd::SecretString{std::string(32U, 'x')}, std::nullopt));
    ASSERT_TRUE(missing);
    EXPECT_FALSE(missing.value());
    auto unchanged = run(executor.value()->rehashAsync(fnd::SecretString{"fixture-password"}, hash.value()));
    ASSERT_TRUE(unchanged);
    EXPECT_FALSE(unchanged->has_value());
}

TEST(BoundedPasswordExecutorTest, PolicyUpgradeRequiresVerifiedOriginalPassword)
{
    const auto oldPolicy = cred::PasswordPolicy::create(1024U, 8U, 1U, 16U, 32U, 2U * 1024U * 1024U);
    const auto newPolicy = cred::PasswordPolicy::create(2048U, 8U, 1U, 16U, 32U, 4U * 1024U * 1024U);
    ASSERT_TRUE(oldPolicy && newPolicy);
    auto oldHasher = cred::PasswordHasher::create(fnd::SecretString{std::string(32U, 'p')}, oldPolicy.value());
    auto newHasher = cred::PasswordHasher::create(fnd::SecretString{std::string(32U, 'p')}, newPolicy.value());
    ASSERT_TRUE(oldHasher && newHasher);
    auto hash = oldHasher->hash(fnd::SecretString{"fixture-password"});
    ASSERT_TRUE(hash);
    auto executor = cred::BoundedPasswordExecutor::create(std::move(newHasher).value(), 1U);
    ASSERT_TRUE(executor);
    asio::io_context io;
    auto run = [&]<typename T>(asio::awaitable<T> pending) {
        io.restart();
        auto complete = asio::co_spawn(io, std::move(pending), asio::use_future);
        io.run();
        return complete.get();
    };
    auto denied = run(executor.value()->rehashAsync(fnd::SecretString{"incorrect-password"}, hash.value()));
    ASSERT_FALSE(denied);
    EXPECT_EQ(denied.error().code(), fnd::ErrorCode::AuthenticationFailed);
    auto upgraded = run(executor.value()->rehashAsync(fnd::SecretString{"fixture-password"}, hash.value()));
    ASSERT_TRUE(upgraded && upgraded->has_value());
    EXPECT_NE(upgraded->value().encoded(), hash->encoded());
    auto accepted = run(executor.value()->verifyAsync(fnd::SecretString{"fixture-password"}, upgraded->value()));
    ASSERT_TRUE(accepted);
    EXPECT_TRUE(accepted.value());
}

TEST(BoundedPasswordExecutorTest, EnrollmentHashUsesSharedAdmissionAndFreshSalt)
{
    const auto policy=cred::PasswordPolicy::create(1024U,8U,1U,16U,32U,2U*1024U*1024U);
    ASSERT_TRUE(policy);
    auto hasher=cred::PasswordHasher::create(fnd::SecretString{std::string(32U,'p')},policy.value());
    ASSERT_TRUE(hasher);
    auto executor=cred::BoundedPasswordExecutor::create(std::move(hasher).value(),1U);
    ASSERT_TRUE(executor);
    asio::io_context io;
    auto run=[&](std::string password){
        std::optional<fnd::Result<cred::PasswordHash>> result;
        auto capture=[](cred::BoundedPasswordExecutor& worker,fnd::SecretString secret,
            auto& output)->asio::awaitable<void>{
            output.emplace(co_await worker.hashAsync(std::move(secret)));
        };
        io.restart();
        auto done=asio::co_spawn(io,capture(*executor.value(),fnd::SecretString{std::move(password)},result),asio::use_future);
        io.run();
        done.get();
        return std::move(result.value());
    };
    auto invalid=run("short");
    ASSERT_FALSE(invalid);
    EXPECT_EQ(invalid.error().code(),fnd::ErrorCode::InvalidArgument);
    auto first=run("fixture-password");
    auto second=run("fixture-password");
    ASSERT_TRUE(first && second);
    EXPECT_NE(first->encoded(),second->encoded());
    io.restart();
    auto done=asio::co_spawn(io,executor.value()->verifyAsync(
        fnd::SecretString{"fixture-password"},first.value()),asio::use_future);
    io.run();
    auto verified=done.get();
    ASSERT_TRUE(verified);
    EXPECT_TRUE(verified.value());
}

TEST(BoundedPasswordExecutorTest, RejectsUnboundedWorkerConfiguration)
{
    auto hasher = cred::PasswordHasher::create(fnd::SecretString{std::string(32U, 'p')},
                                              cred::PasswordPolicy::recommended());
    ASSERT_TRUE(hasher);
    auto invalid = cred::BoundedPasswordExecutor::create(std::move(hasher).value(), 3U);
    ASSERT_FALSE(invalid);
    EXPECT_EQ(invalid.error().code(), fnd::ErrorCode::InvalidArgument);
}
}
