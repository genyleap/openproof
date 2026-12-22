#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <chrono>
#include <optional>
#include <string>
#include <utility>

import openproof.application.http.native_management;
import openproof.enterprise.scim.http.native_read;
import openproof.application;
import openproof.enterprise.scim;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.session;

namespace {

namespace asio = boost::asio;
namespace fnd = openproof::foundation;
namespace gw = openproof::gateway;
namespace app = openproof::application;
namespace scim = openproof::enterprise::scim;
namespace core = openproof::identity::core;
namespace ses = openproof::session;

struct Fallback final : gw::http::CoroutineHttpHandler {
    bool nativeEnabled() const noexcept override { return false; }
    bool nativeEnabledFor(const gw::HttpRequest& request) const noexcept override {
        return request.path() == "/other";
    }
    gw::HttpResponse handle(gw::HttpRequest) override {
        ++sync;
        return gw::HttpResponse{500, {}, {}};
    }
    asio::awaitable<gw::HttpResponse> handleAsync(gw::HttpRequest) override {
        ++async;
        co_return gw::HttpResponse{204, {}, {}};
    }
    int sync{}, async{};
};

gw::HttpRequest request(std::string path) {
    return gw::HttpRequest::create(gw::HttpMethod::Get, std::move(path), {}, {},
        "127.0.0.1", fnd::CorrelationId{"native-admin-scim-boundary"}).value();
}

asio::awaitable<std::optional<gw::HttpResponse>> dispatch(gw::http::CoroutineHttpHandler& handler, gw::HttpRequest req) {
    co_return std::optional<gw::HttpResponse>{co_await handler.handleAsync(std::move(req))};
}

struct Fixture final {
    fnd::ManualClockSource clock{fnd::Instant{std::chrono::milliseconds{1770000000000}}};
    gw::TokenBucketRateLimiter limiter{gw::TokenBucketRateLimiter::create(clock, 100.0, 100.0, 256U).value()};
    Fallback fallback;
    gw::HttpResponse run(gw::http::CoroutineHttpHandler& handler, gw::HttpRequest req) {
        asio::io_context io;
        auto result = asio::co_spawn(io, dispatch(handler, std::move(req)), asio::use_future);
        io.run();
        return std::move(result.get().value());
    }
};

TEST(NativeManagementScimBoundary, ManagementOwnedRouteDeniesMissingCredentialBeforeCallbacks)
{
    Fixture f;
    int authenticated{}, read{};
    app::http::CoroutineManagementReadAdapter adapter{f.fallback, f.limiter,
        [&](fnd::SecretString) -> asio::awaitable<fnd::Result<ses::Session>> {
            ++authenticated;
            co_return fnd::fail(fnd::ErrorCode::AuthenticationRequired);
        },
        [&](app::ManagementRead, core::IdentityId, ses::SessionId, std::optional<std::string>)
            -> asio::awaitable<fnd::Result<std::string>> {
            ++read;
            co_return fnd::fail(fnd::ErrorCode::Unavailable);
        }};
    EXPECT_TRUE(adapter.nativeEnabledFor(request("/admin/applications")));
    EXPECT_EQ(f.run(adapter, request("/admin/applications")).status(), 401);
    EXPECT_EQ(authenticated, 0);
    EXPECT_EQ(read, 0);
    EXPECT_EQ(f.fallback.async, 0);
    EXPECT_EQ(adapter.handle(request("/admin/applications")).status(), 503);
    EXPECT_EQ(f.run(adapter, request("/other")).status(), 204);
    EXPECT_EQ(f.fallback.async, 1);
    EXPECT_EQ(f.fallback.sync, 0);
}

TEST(NativeManagementScimBoundary, ScimOwnedRouteDeniesMissingBearerBeforeCallbacks)
{
    Fixture f;
    int read{}, mutate{};
    scim::http::CoroutineReadAdapter adapter{f.fallback, f.limiter, fnd::SecretString{std::string(32U, 's')},
        [&](scim::ReadRequest) -> asio::awaitable<fnd::Result<scim::ReadResult>> {
            ++read;
            co_return fnd::fail(fnd::ErrorCode::Unavailable);
        },
        [&](scim::MutationRequest) -> asio::awaitable<fnd::Result<scim::ReadResult>> {
            ++mutate;
            co_return fnd::fail(fnd::ErrorCode::Unavailable);
        }};
    EXPECT_TRUE(adapter.nativeEnabledFor(request("/scim/v2/Users")));
    EXPECT_EQ(f.run(adapter, request("/scim/v2/Users")).status(), 401);
    EXPECT_EQ(read, 0);
    EXPECT_EQ(mutate, 0);
    EXPECT_EQ(f.fallback.async, 0);
    EXPECT_EQ(adapter.handle(request("/scim/v2/Users")).status(), 503);
    EXPECT_EQ(f.run(adapter, request("/other")).status(), 204);
    EXPECT_EQ(f.fallback.async, 1);
    EXPECT_EQ(f.fallback.sync, 0);
}

} // namespace
