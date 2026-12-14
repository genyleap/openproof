/*!
 * @file        src/authentication/http/coroutine_federated_callback_http.hpp
 * @brief       Native federated authentication callbacks.
 *
 * @details
 * Processes provider callback state and proof completion through asynchronous
 * authentication.
 *
 * @author      Kambiz Asadzadeh
 * @since       19 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Native OAuth2 browser callback. This adapter never falls back to blocking
// provider, canonical identity or session repositories on the reactor.
#include <boost/asio/awaitable.hpp>

import openproof.authentication;
import openproof.gateway;
import openproof.gateway.http;
import openproof.session;

namespace openproof::authentication::http {

/** Routes federated callback operations through the asynchronous handler path. */
class CoroutineFederatedCallbackAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    /**
     * Initialize the coroutine federated callback adapter with the supplied dependencies.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    CoroutineFederatedCallbackAdapter(
        AuthenticationService& authentication,
        session::CoroutineReplacingSessionIssuer& sessions,
        gateway::http::CoroutineHttpHandler& fallback);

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
    AuthenticationService* m_authentication;
    session::CoroutineReplacingSessionIssuer* m_sessions;
    gateway::http::CoroutineHttpHandler* m_fallback;
};

} // namespace openproof::authentication::http
