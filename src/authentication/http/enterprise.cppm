/*!
 * @file        src/authentication/http/enterprise.cppm
 * @brief       Enterprise authentication HTTP boundary.
 *
 * @details
 * Handles enterprise provider authentication requests and credential-bearing
 * responses.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

export module openproof.authentication.enterprise.http;

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.provider;
import openproof.session;

export namespace openproof::authentication::http {

/** @brief Browser/API login surface for enterprise challenge-response providers such as LDAP. */
class EnterpriseAuthenticationHttpApi final : public gateway::http::CoroutineHttpHandler {
public:
    /**
     * Initialize the enterprise authentication HTTP API with the supplied dependencies.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param asyncSessions Asynchronous sessions. Keep the referenced object alive while in use.
     */
    EnterpriseAuthenticationHttpApi(AuthenticationService& authentication,
                                    session::SessionService& sessions,
                                    gateway::TokenBucketRateLimiter& rateLimiter,
                                    gateway::HttpHandler& fallback,
                                    session::CoroutineReplacingSessionIssuer* asyncSessions = nullptr);
    /**
     * Initialize the enterprise authentication HTTP API with the supplied dependencies.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param asyncSessions Asynchronous sessions. Keep the referenced object alive while in use.
     */
    EnterpriseAuthenticationHttpApi(AuthenticationService& authentication,
                                    gateway::TokenBucketRateLimiter& rateLimiter,
                                    gateway::HttpHandler& fallback,
                                    session::CoroutineReplacingSessionIssuer& asyncSessions);

    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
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
    startLdapAsync(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    completeLdapAsync(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse startLdap(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse completeLdap(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse error(const foundation::Error& failure,
                                              const gateway::HttpRequest& request,
                                              bool clearState = false) const;

    AuthenticationService* m_authentication;
    session::CoroutineReplacingSessionIssuer* m_asyncSessions;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    gateway::HttpHandler* m_fallback;
};

} // namespace openproof::authentication::http
