/*!
 * @file        src/authentication/http/http.cppm
 * @brief       Authentication HTTP interface.
 *
 * @details
 * Maps first-party authentication transactions and session issuance to HTTP.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

export module openproof.authentication.http;

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.provider;
import openproof.session;

export namespace openproof::authentication::http {

/** HTTP auth plane mounted under /auth with a gateway fallback. */
class AuthenticationHttpApi final : public gateway::http::CoroutineHttpHandler {
public:
    // Runtime constructor: no synchronous credential, recovery or session
    // service is accepted. Other auth routes are mounted by native adapters.
    /**
     * Initialize the authentication HTTP API with the supplied dependencies.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param provider Identity provider involved in this exchange.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    AuthenticationHttpApi(AuthenticationService& authentication,
                          session::CoroutineReplacingSessionIssuer& sessions,
                          gateway::TokenBucketRateLimiter& rateLimiter,
                          identity::provider::ProviderId provider,
                          gateway::HttpHandler& fallback);

    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    // This leaf owns only login/verify. Session mutations and recovery
    // are separately composed native handlers, not implicit capabilities.
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    loginAsync(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    verifyAsync(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse error(const foundation::Error& failure,
                                              const gateway::HttpRequest& request,
                                              bool clearPreauth = false) const;

    AuthenticationService* m_authentication;
    session::CoroutineReplacingSessionIssuer* m_asyncSessions;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    identity::provider::ProviderId m_provider;
    gateway::HttpHandler* m_fallback;
};

}

