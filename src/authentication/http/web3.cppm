/*!
 * @file        src/authentication/http/web3.cppm
 * @brief       Web3 authentication HTTP interface.
 *
 * @details
 * Handles wallet proof ceremonies and first-party account connection flows.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <functional>

export module openproof.authentication.web3.http;

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

export namespace openproof::authentication::http {

/** @brief Same-origin SIWE challenge/response surface for Ethereum and Farcaster login. */
class Web3AuthenticationHttpApi final : public gateway::http::CoroutineHttpHandler {
public:
    using Authenticate=std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;

    Web3AuthenticationHttpApi(AuthenticationService& authentication,
                              identity::provider::ProviderRegistry& providers,
                              session::SessionService& sessions,
                              gateway::TokenBucketRateLimiter& rateLimiter,
                              gateway::HttpHandler& fallback,
                              session::DelegatedAccessAuthenticator* delegated = nullptr,
                              session::CoroutineSessionIssuer* asyncSessions = nullptr,
                              Authenticate authenticate = {});
    Web3AuthenticationHttpApi(AuthenticationService& authentication,
                              identity::provider::ProviderRegistry& providers,
                              gateway::TokenBucketRateLimiter& rateLimiter,
                              gateway::HttpHandler& fallback,
                              session::CoroutineSessionIssuer& asyncSessions,
                              Authenticate authenticate);

    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    [[nodiscard]] bool nativeEnabled() const noexcept override {
        // The legacy browser-handoff and connection routes are not yet native.
        // Whole-handler capability therefore remains false; request-specific
        // dispatch selects only completed login routes.
        return false;
    }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    startAsync(gateway::HttpRequest request, bool connection);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    completeAsync(gateway::HttpRequest request, bool connection);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    issueAuthenticationHandoffAsync(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    redeemAuthenticationHandoffAsync(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse issueAuthenticationHandoff(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse redeemAuthenticationHandoff(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    issueConnectionHandoffAsync(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse issueConnectionHandoff(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse start(gateway::HttpRequest request, bool connection);
    [[nodiscard]] gateway::HttpResponse complete(gateway::HttpRequest request, bool connection);
    [[nodiscard]] gateway::HttpResponse error(const foundation::Error& failure,
                                              const gateway::HttpRequest& request,
                                              bool clearState = false) const;

    AuthenticationService* m_authentication;
    identity::provider::ProviderRegistry* m_providers;
    session::SessionService* m_sessions{};
    session::DelegatedAccessAuthenticator* m_delegated{};
    session::CoroutineSessionIssuer* m_asyncSessions;
    Authenticate m_authenticate;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    gateway::HttpHandler* m_fallback;
};

} // namespace openproof::authentication::http
