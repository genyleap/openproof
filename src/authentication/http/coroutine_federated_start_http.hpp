/*!
 * @file        src/authentication/http/coroutine_federated_start_http.hpp
 * @brief       Native federation initiation routes.
 *
 * @details
 * Starts provider authentication and connection ceremonies through the native
 * path.
 *
 * @author      Kambiz Asadzadeh
 * @since       19 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Native OAuth2 login and connection start, including single-use browser
// handoff. Explicit account-scoped Bearer uses a separate verifier and
// never starts a browser-bound provider ceremony without a one-time ticket.
#include <functional>
#include <optional>
#include <string>
#include <boost/asio/awaitable.hpp>

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.provider;
import openproof.identity.core;
import openproof.session;

namespace openproof::authentication::http {

/** Routes federated start operations through the asynchronous handler path. */
class CoroutineFederatedStartAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;
    /**
     * Initialize the coroutine federated start adapter with the supplied dependencies.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param providers Providers. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param authenticateBearer Authenticate bearer.
     */
    CoroutineFederatedStartAdapter(
        AuthenticationService& authentication,
        identity::provider::ProviderRegistry& providers,
        gateway::TokenBucketRateLimiter& limiter,
        gateway::http::CoroutineHttpHandler& fallback, Authenticate authenticate = {},
        Authenticate authenticateBearer = {});

    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> startPrepared(
        gateway::HttpRequest request, identity::provider::ProviderId provider,
        std::string returnTarget, std::optional<identity::core::IdentityId> connectionTarget);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> issueHandoff(gateway::HttpRequest request);
    AuthenticationService* m_authentication;
    identity::provider::ProviderRegistry* m_providers;
    gateway::TokenBucketRateLimiter* m_limiter;
    gateway::http::CoroutineHttpHandler* m_fallback;
    Authenticate m_authenticate;
    Authenticate m_authenticateBearer;
};

} // namespace openproof::authentication::http
