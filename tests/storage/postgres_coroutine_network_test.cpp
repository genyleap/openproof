#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

// The regular translation unit owns the thread-context storage required by
// Asio; this declaration avoids GCC 16 duplicate instantiations.
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <boost/beast.hpp>

import openproof.storage.postgres.session_authority;
import openproof.storage.postgres.session_service;
import openproof.storage.postgres.session_listener;
import openproof.storage.postgres.account_session_bridge;
import openproof.account.http.native_session;

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.session;

namespace {

namespace asio = boost::asio;

namespace beast = boost::beast;

namespace wire = beast::http;

namespace fnd = openproof::foundation;

namespace gw = openproof::gateway;

namespace gwHttp = openproof::gateway::http;

namespace pg = openproof::storage::postgres;

using namespace std::chrono_literals;

[[nodiscard]] wire::response<wire::string_body> send(
    std::uint16_t port, wire::verb method, std::string route,
    std::optional<std::string> bearer = std::nullopt,
    std::optional<std::string> cookie = std::nullopt)
{
    asio::io_context context;
    beast::tcp_stream stream{context};
    stream.expires_after(3s);
    asio::ip::tcp::resolver resolver{context};
    stream.connect(resolver.resolve("127.0.0.1", std::to_string(port)));
    wire::request<wire::string_body> request{method, std::move(route), 11};
    request.set(wire::field::host, "localhost");
    if (bearer) request.set(wire::field::authorization, *bearer);
    if (cookie) request.set(wire::field::cookie, *cookie);
    request.prepare_payload();
    wire::write(stream, request);
    beast::flat_buffer buffer;
    wire::response<wire::string_body> result;
    wire::read(stream, buffer, result);
    return result;
}

struct NativeFallback final : gwHttp::CoroutineHttpHandler {
    std::atomic<int>* observed;
    std::atomic<bool> throwAfterSuspend{false};
    mutable std::atomic<bool> enabled{true};
    std::atomic<bool> denySelectedRoute{false};
    std::atomic<bool> allowNativeRouteWithoutGlobalCapability{false};
    mutable std::atomic<bool> revokeCapabilityAfterFirstCheck{false};
    std::atomic<int> blockingCalls{0};
    explicit NativeFallback(std::atomic<int>& counter) : observed(&counter) {}
    [[nodiscard]] bool nativeEnabled() const noexcept override {
        return enabled.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool nativeEnabledFor(
        const gw::HttpRequest& request) const noexcept override
    {
        if (revokeCapabilityAfterFirstCheck.exchange(
                false, std::memory_order_acq_rel)) {
            // Simulate a dependency withdrawing native support after the
            // transport's first capability check but before coroutine entry.
            enabled.store(false, std::memory_order_release);
            return true;
        }
        if (allowNativeRouteWithoutGlobalCapability.load(
                std::memory_order_acquire)
            && request.path() == "/other/api") return true;
        return nativeEnabled() &&
            !(denySelectedRoute.load(std::memory_order_acquire)
              && request.path() == "/disabled/native");
    }
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest) override
    {
        blockingCalls.fetch_add(1, std::memory_order_relaxed);
        return gw::HttpResponse{503, {}, "blocking fallback must not execute"};
    }
    [[nodiscard]] asio::awaitable<gw::HttpResponse>
    handleAsync(gw::HttpRequest request) override
    {
        // A real downstream native handler must also reject capabilities
        // revoked after its caller's final readiness check. The listener
        // guarantees only that it never selects a synchronous fallback.
        if (!nativeEnabledFor(request)) {
            gw::HttpResponse rejected{
                fnd::errorHttpStatus(fnd::ErrorCode::Unavailable),
                gw::Headers{{"content-type", "application/json"}},
                fnd::toClientJson(
                    fnd::Error{fnd::ErrorCode::Unavailable},
                    request.correlation().value())};
            rejected.setHeader("cache-control", "no-store");
            co_return rejected;
        }
        ++(*observed);
        if (throwAfterSuspend.load()) {
            // Exercise the post-suspension exception boundary on real TCP.
            asio::steady_timer timer{co_await asio::this_coro::executor};
            timer.expires_after(1ms);
            co_await timer.async_wait(asio::use_awaitable);
            throw std::runtime_error{"test-only-private-provider-diagnostic"};
        }
        co_return gw::HttpResponse{209, {}, "async-route"};
    }
};

struct Fixture {
    asio::io_context databaseIo;
    fnd::ManualClockSource clock{
        fnd::Instant{std::chrono::milliseconds{1770000000000}}};
    pg::CoroutinePostgresSessionRepository repo{
        databaseIo.get_executor(),
        fnd::SecretString{"openproof_invalid_connection_keyword=invalid"},
        1U, 100ms, 100ms, 100ms};
    pg::CoroutinePostgresSessionService service{
        repo, clock, fnd::SecretString{std::string(32, 'x')},
        openproof::session::SessionPolicy::create(8h, 30min).value()};
    gw::TokenBucketRateLimiter limiter{
        gw::TokenBucketRateLimiter::create(clock, 20.0, 20.0, 50U).value()};
    std::atomic<int> forwarded{0};
    NativeFallback fallback{forwarded};
    pg::CoroutineSessionListenerStack stack{service, limiter, fallback};
    gwHttp::BeastHttpServer listener{
        stack.handler(), gwHttp::ServerConfig::create(
            "127.0.0.1", 0U, 8192U, 4096U, 2s, 2s, 16U, 2U).value()};
    asio::executor_work_guard<asio::io_context::executor_type> keepAlive{
        asio::make_work_guard(databaseIo)};
    std::jthread dbWorker{[this] { databaseIo.run(); }};
    ~Fixture()
    {
        listener.stop();
        keepAlive.reset();
        databaseIo.stop();
    }
};

TEST(PostgresCoroutineNetworkTest, AccountBridgeRejectsUnverifiedAndUnavailableSessions)
{
    Fixture f;
    auto adapter = pg::makeCoroutinePostgresAccountSessionAdapter(
        f.service, f.fallback, f.fallback, f.limiter);
    gwHttp::BeastHttpServer listener{
        *adapter, gwHttp::ServerConfig::create(
            "127.0.0.1", 0U, 8192U, 4096U, 2s, 2s, 16U, 2U).value()};
    ASSERT_TRUE(listener.start());

    const auto anonymous = send(listener.boundPort(), wire::verb::get,
        "/account/sessions");
    EXPECT_EQ(anonymous.result_int(), 401);
    const auto unavailable = send(listener.boundPort(), wire::verb::get,
        "/account/sessions", "Bearer token");
    EXPECT_EQ(unavailable.result_int(), 503);
    EXPECT_EQ(unavailable.base()[wire::field::cache_control], "no-store");
    EXPECT_EQ(f.forwarded.load(), 0);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
    listener.stop();
}

TEST(PostgresCoroutineNetworkTest, DisabledFallbackIsRejectedAtComposition)
{
    Fixture f;
    f.fallback.enabled.store(false, std::memory_order_release);
    EXPECT_THROW(
        (pg::CoroutineSessionListenerStack{f.service, f.limiter, f.fallback}),
        std::invalid_argument);
    EXPECT_EQ(f.forwarded.load(), 0);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, DisabledFallbackFailsClosedOnLiveSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    // Dynamic capabilities can be withdrawn after listener construction.
    f.fallback.enabled.store(false, std::memory_order_release);
    const auto result = send(
        f.listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(result.result_int(), 503);
    EXPECT_EQ(result.base()[wire::field::cache_control], "no-store");
    EXPECT_NE(result.body().find("UNAVAILABLE"), std::string::npos);
    EXPECT_EQ(f.forwarded.load(), 0);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, DisabledRequestSpecificFallbackFailsClosed)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    f.fallback.denySelectedRoute.store(true, std::memory_order_release);

    const auto denied = send(
        f.listener.boundPort(), wire::verb::get, "/disabled/native");
    EXPECT_EQ(denied.result_int(), 503);
    EXPECT_EQ(denied.base()[wire::field::cache_control], "no-store");
    EXPECT_NE(denied.body().find("UNAVAILABLE"), std::string::npos);
    EXPECT_EQ(f.forwarded.load(), 0);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);

    const auto accepted = send(
        f.listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(accepted.result_int(), 209);
    EXPECT_EQ(accepted.body(), "async-route");
    EXPECT_EQ(f.forwarded.load(), 1);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, ExplicitPartialNativeRefusesBlockingCompatibility)
{
    Fixture f;
    f.fallback.denySelectedRoute.store(true, std::memory_order_release);
    pg::CoroutineSessionListenerStack hybrid{
        f.service, f.limiter, f.fallback, true};
    gwHttp::BeastHttpServer listener{
        hybrid.handler(), gwHttp::ServerConfig::create(
            "127.0.0.1", 0U, 8192U, 4096U, 2s, 2s, 16U, 2U).value()};
    ASSERT_TRUE(listener.start());

    const auto legacy = send(
        listener.boundPort(), wire::verb::get, "/disabled/native");
    EXPECT_EQ(legacy.result_int(), 503);
    EXPECT_NE(legacy.body().find("UNAVAILABLE"), std::string::npos);
    EXPECT_EQ(legacy.base()[wire::field::cache_control], "no-store");
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
    EXPECT_EQ(f.forwarded.load(), 0);

    const auto native = send(
        listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(native.result_int(), 209);
    EXPECT_EQ(native.body(), "async-route");
    EXPECT_EQ(f.forwarded.load(), 1);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);

    // Even explicitly partial-native composition never sends a session
    // mutation to the synchronous compatibility fallback.
    const auto rotate = send(
        listener.boundPort(), wire::verb::post, "/auth/session/rotate");
    EXPECT_EQ(rotate.result_int(), 401);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);

    for (const std::string_view route : {"/auth/logout", "/auth/logout-all"}) {
        const auto logout = send(
            listener.boundPort(), wire::verb::post, std::string{route});
        EXPECT_EQ(logout.result_int(), 204);
        const auto header = logout.base()[wire::field::set_cookie];
        const std::string_view cookie{header.data(), header.size()};
        EXPECT_NE(cookie.find("__Host-openproof-session="),
                  std::string_view::npos);
        EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
    }
    listener.stop();
}

TEST(PostgresCoroutineNetworkTest, ExplicitPartialNativeCanComposeDisabledGlobalFallback)
{
    Fixture f;
    f.fallback.enabled.store(false, std::memory_order_release);
    pg::CoroutineSessionListenerStack hybrid{
        f.service, f.limiter, f.fallback, true};
    gwHttp::BeastHttpServer listener{
        hybrid.handler(), gwHttp::ServerConfig::create(
            "127.0.0.1", 0U, 8192U, 4096U, 2s, 2s, 16U, 2U).value()};
    ASSERT_TRUE(listener.start());
    const auto legacy = send(
        listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(legacy.result_int(), 503);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
    EXPECT_EQ(f.forwarded.load(), 0);
    const auto rotate = send(
        listener.boundPort(), wire::verb::post, "/auth/session/rotate");
    EXPECT_EQ(rotate.result_int(), 401);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
    listener.stop();
}

TEST(PostgresCoroutineNetworkTest, PartialNativeRunsSelectedRouteWithGlobalNativeDisabled)
{
    Fixture f;
    f.fallback.enabled.store(false, std::memory_order_release);
    f.fallback.allowNativeRouteWithoutGlobalCapability.store(
        true, std::memory_order_release);
    pg::CoroutineSessionListenerStack hybrid{
        f.service, f.limiter, f.fallback, true};
    gwHttp::BeastHttpServer listener{
        hybrid.handler(), gwHttp::ServerConfig::create(
            "127.0.0.1", 0U, 8192U, 4096U, 2s, 2s, 16U, 2U).value()};
    ASSERT_TRUE(listener.start());

    const auto native = send(
        listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(native.result_int(), 209);
    EXPECT_EQ(native.body(), "async-route");
    EXPECT_EQ(f.forwarded.load(), 1);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);

    const auto legacy = send(
        listener.boundPort(), wire::verb::get, "/legacy");
    EXPECT_EQ(legacy.result_int(), 503);
    EXPECT_NE(legacy.body().find("UNAVAILABLE"), std::string::npos);
    EXPECT_EQ(legacy.base()[wire::field::cache_control], "no-store");
    EXPECT_EQ(f.forwarded.load(), 1);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
    listener.stop();
}

TEST(PostgresCoroutineNetworkTest, RevokedCapabilityBetweenChecksFailsClosed)
{
    Fixture f;
    f.fallback.revokeCapabilityAfterFirstCheck.store(
        true, std::memory_order_release);
    ASSERT_TRUE(f.listener.start());

    const auto response = send(
        f.listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(response.result_int(), 503);
    EXPECT_EQ(response.base()[wire::field::cache_control], "no-store");
    EXPECT_NE(response.body().find("UNAVAILABLE"), std::string::npos);
    EXPECT_EQ(f.forwarded.load(), 0);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, SocketRoutesThroughAwaitableForNonSession)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto result = send(
        f.listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(result.result_int(), 209);
    EXPECT_EQ(result.body(), "async-route");
    EXPECT_EQ(f.forwarded.load(), 1);
}

TEST(PostgresCoroutineNetworkTest, SuspendedFallbackExceptionIsSanitized)
{
    Fixture f;
    f.fallback.throwAfterSuspend.store(true);
    ASSERT_TRUE(f.listener.start());
    const auto failed = send(
        f.listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(failed.result_int(), 500);
    EXPECT_EQ(failed.base()[wire::field::cache_control], "no-store");
    EXPECT_EQ(failed.body().find("test-only-private-provider-diagnostic"),
              std::string::npos);
    f.fallback.throwAfterSuspend.store(false);
    const auto recovered = send(
        f.listener.boundPort(), wire::verb::get, "/other/api");
    EXPECT_EQ(recovered.result_int(), 209);
    EXPECT_EQ(recovered.body(), "async-route");
    EXPECT_EQ(f.forwarded.load(), 2);
}

TEST(PostgresCoroutineNetworkTest, RotationMissingBearerIsDeniedOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto result = send(
        f.listener.boundPort(), wire::verb::post, "/auth/session/rotate");
    EXPECT_EQ(result.result_int(), 401);
    EXPECT_EQ(result.base()[wire::field::www_authenticate], "Bearer");
    EXPECT_EQ(result.base()[wire::field::cache_control], "no-store");
    EXPECT_EQ(result.base().count(wire::field::set_cookie), 0U);
    EXPECT_EQ(f.forwarded.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, AnonymousLogoutClearsCookieOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto result = send(
        f.listener.boundPort(), wire::verb::post, "/auth/logout");
    EXPECT_EQ(result.result_int(), 204);
    const auto cookie = result.base()[wire::field::set_cookie];
    const std::string_view cookieText{cookie.data(), cookie.size()};
    EXPECT_NE(cookieText.find("__Host-openproof-session="),
              std::string_view::npos);
    EXPECT_NE(cookieText.find("Max-Age=0"), std::string_view::npos);
}

TEST(PostgresCoroutineNetworkTest, DatabaseOutagePreservesCookieOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto rotate = send(
        f.listener.boundPort(), wire::verb::post, "/auth/session/rotate",
        std::string{"Bearer test-only-invalid-token"});
    EXPECT_EQ(rotate.result_int(), 503);
    EXPECT_EQ(rotate.base().count(wire::field::set_cookie), 0U);
    const auto logout = send(
        f.listener.boundPort(), wire::verb::post, "/auth/logout-all",
        std::string{"Bearer test-only-invalid-token"});
    EXPECT_EQ(logout.result_int(), 503);
    EXPECT_EQ(logout.base().count(wire::field::set_cookie), 0U);
}

TEST(PostgresCoroutineNetworkTest, AmbiguousCredentialsRejectedOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto result = send(
        f.listener.boundPort(), wire::verb::post, "/auth/session/rotate",
        std::string{"Bearer test-one"},
        std::string{"__Host-openproof-session=test-two"});
    EXPECT_EQ(result.result_int(), 401);
    EXPECT_EQ(result.base().count(wire::field::set_cookie), 0U);
}

TEST(PostgresCoroutineNetworkTest, WrongMethodNeverMutatesOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto result = send(
        f.listener.boundPort(), wire::verb::get, "/auth/logout");
    EXPECT_EQ(result.result_int(), 404);
    EXPECT_EQ(result.base().count(wire::field::set_cookie), 0U);
    EXPECT_EQ(f.forwarded.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, DuplicateCookiesAreDeniedOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    const auto result = send(
        f.listener.boundPort(), wire::verb::post, "/auth/session/rotate",
        std::nullopt,
        std::string{"__Host-openproof-session=one; "
                    "__Host-openproof-session=two"});
    EXPECT_EQ(result.result_int(), 401);
    EXPECT_EQ(result.base().count(wire::field::set_cookie), 0U);
    EXPECT_EQ(f.forwarded.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, RateLimiterRejectsBeforeDatabaseOverSocket)
{
    Fixture f;
    ASSERT_TRUE(f.listener.start());
    ASSERT_TRUE(f.limiter.allow("auth-ip:127.0.0.1", 20.0));
    const auto result = send(
        f.listener.boundPort(), wire::verb::post, "/auth/logout");
    EXPECT_EQ(result.result_int(), 429);
    EXPECT_EQ(result.base().count(wire::field::set_cookie), 0U);
    EXPECT_EQ(f.forwarded.load(), 0);
}

TEST(PostgresCoroutineNetworkTest, SynchronousCompatibilityEntryFailsClosed)
{
    Fixture f;
    auto original = gw::HttpRequest::create(
        gw::HttpMethod::Post, "/auth/logout", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"listener-sync-misuse"});
    ASSERT_TRUE(original);
    const auto denied = f.stack.handler().handle(std::move(original).value());
    EXPECT_EQ(denied.status(), 503);
    EXPECT_EQ(denied.headers().at("cache-control"), "no-store");
    EXPECT_FALSE(denied.headers().contains("set-cookie"));

    auto unsupported = gw::HttpRequest::create(
        gw::HttpMethod::Get, "/legacy", {}, {}, "127.0.0.1",
        fnd::CorrelationId{"listener-sync-unsupported"});
    ASSERT_TRUE(unsupported);
    const auto rejected = f.stack.handler().handle(std::move(unsupported).value());
    EXPECT_EQ(rejected.status(), 503);
    EXPECT_EQ(rejected.headers().at("cache-control"), "no-store");
    EXPECT_NE(rejected.body().find("UNAVAILABLE"), std::string::npos);
    EXPECT_EQ(f.forwarded.load(), 0);
    EXPECT_EQ(f.fallback.blockingCalls.load(), 0);
}

} // namespace
