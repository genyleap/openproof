#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <chrono>
#include <optional>
#include <string>
#include <utility>
#include <vector>

import openproof.authentication.http.native_passkey;
import openproof.evidence.http.native_evidence;
import openproof.evidence;
import openproof.evidence.verifiers;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.provider.passkey;
import openproof.session;
import openproof.trust;

namespace {

namespace asio = boost::asio;
namespace fnd = openproof::foundation;
namespace gw = openproof::gateway;
namespace core = openproof::identity::core;
namespace idp = openproof::identity::provider;
namespace ses = openproof::session;
namespace auth = openproof::authentication::http;
namespace pk = openproof::provider::passkey;
namespace evidence = openproof::evidence;
namespace trust = openproof::trust;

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
        "127.0.0.1", fnd::CorrelationId{"native-passkey-evidence-boundary"}).value();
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

auto passkeyConfig() {
    return pk::PasskeyConfig::create("identity.example.test", "OpenProof Test",
        "https://identity.example.test", fnd::SecretString{std::string(32U,'k')},
        std::chrono::minutes{5});
}

TEST(NativePasskeyEvidenceBoundary, PasskeyOwnedRouteDeniesMissingCredentialBeforeCallbacks)
{
    Fixture f;
    auto config = passkeyConfig();
    ASSERT_TRUE(config);
    int authenticated{}, read{};
    auth::CoroutinePasskeyAccountAdapter adapter{f.fallback, f.limiter, f.clock, config.value(),
        [&](fnd::SecretString) -> asio::awaitable<fnd::Result<ses::Session>> {
            ++authenticated;
            co_return fnd::fail(fnd::ErrorCode::AuthenticationRequired);
        },
        [&](core::IdentityId, ses::SessionId, fnd::Instant, std::optional<pk::RegistrationCeremony>)
            -> asio::awaitable<fnd::Result<std::vector<pk::CredentialSummary>>> {
            ++read;
            co_return fnd::fail(fnd::ErrorCode::Unavailable);
        }};
    EXPECT_TRUE(adapter.nativeEnabledFor(request("/account/passkeys")));
    EXPECT_EQ(f.run(adapter, request("/account/passkeys")).status(), 401);
    EXPECT_EQ(authenticated, 0);
    EXPECT_EQ(read, 0);
    EXPECT_EQ(f.fallback.async, 0);
    EXPECT_EQ(adapter.handle(request("/account/passkeys")).status(), 503);
    EXPECT_EQ(f.run(adapter, request("/other")).status(), 204);
    EXPECT_EQ(f.fallback.async, 1);
    EXPECT_EQ(f.fallback.sync, 0);
}

asio::awaitable<std::optional<fnd::Result<idp::AuthenticationOutcome>>> malformedAssertion(auth::CoroutinePasskeyProvider& provider) {
    co_return std::optional<fnd::Result<idp::AuthenticationOutcome>>{
        co_await provider.completeAuthenticationAsync(idp::AuthenticationResponse{idp::ChallengeId{"synthetic"}, idp::ClientContext{}})};
}

TEST(NativePasskeyEvidenceBoundary, PasskeyMalformedAssertionCannotInvokeVerifier)
{
    Fixture f;
    auto config = passkeyConfig();
    ASSERT_TRUE(config);
    int verified{};
    auth::CoroutinePasskeyProvider provider{config.value(), f.clock,
        [&](idp::ChallengeId, pk::AssertionResponse, fnd::Instant) -> asio::awaitable<fnd::Result<core::IdentityId>> {
            ++verified;
            co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        }};
    idp::AuthenticationResponse malformed{idp::ChallengeId{"synthetic"}, idp::ClientContext{}};
    const auto sync = provider.completeAuthentication(malformed);
    ASSERT_FALSE(sync);
    EXPECT_EQ(sync.error().code(), fnd::ErrorCode::Unavailable);
    asio::io_context io;
    auto pending = asio::co_spawn(io, malformedAssertion(provider), asio::use_future);
    io.run();
    const auto result = pending.get();
    ASSERT_TRUE(result);
    ASSERT_FALSE(result.value());
    EXPECT_EQ(result.value().error().code(), fnd::ErrorCode::AuthenticationFailed);
    EXPECT_EQ(verified, 0);
}

TEST(NativePasskeyEvidenceBoundary, EvidenceOwnedRouteDeniesMissingCredentialBeforeCallbacks)
{
    Fixture f;
    int authenticated{}, stored{};
    evidence::http::CoroutineEvidenceAdapter adapter{f.fallback, f.limiter, f.clock, {}, trust::TrustPolicy{},
        [&](fnd::SecretString) -> asio::awaitable<fnd::Result<ses::Session>> {
            ++authenticated;
            co_return fnd::fail(fnd::ErrorCode::AuthenticationRequired);
        },
        [&](core::IdentityId, ses::SessionId, fnd::Instant, evidence::verification::AccountCommand)
            -> asio::awaitable<fnd::Result<std::vector<evidence::Evidence>>> {
            ++stored;
            co_return fnd::fail(fnd::ErrorCode::Unavailable);
        }};
    EXPECT_TRUE(adapter.nativeEnabledFor(request("/evidence")));
    EXPECT_EQ(f.run(adapter, request("/evidence")).status(), 401);
    EXPECT_EQ(authenticated, 0);
    EXPECT_EQ(stored, 0);
    EXPECT_EQ(f.fallback.async, 0);
    EXPECT_EQ(adapter.handle(request("/evidence")).status(), 503);
    EXPECT_EQ(f.run(adapter, request("/other")).status(), 204);
    EXPECT_EQ(f.fallback.async, 1);
    EXPECT_EQ(f.fallback.sync, 0);
}

} // namespace
