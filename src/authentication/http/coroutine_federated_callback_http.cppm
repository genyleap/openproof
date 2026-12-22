/*!
 * @file        src/authentication/http/coroutine_federated_callback_http.cppm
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

module;


// Native OAuth2 browser callback. This adapter never falls back to blocking
// provider, canonical identity or session repositories on the reactor.
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

export module openproof.authentication.http.federated_callback;

import openproof.authentication;
import openproof.gateway;
import openproof.gateway.http;
import openproof.session;

export namespace openproof::authentication::http::federated_callback {

class CoroutineFederatedCallbackAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    CoroutineFederatedCallbackAdapter(
        AuthenticationService& authentication,
        session::CoroutineReplacingSessionIssuer& sessions,
        gateway::http::CoroutineHttpHandler& fallback);

    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    AuthenticationService* m_authentication;
    session::CoroutineReplacingSessionIssuer* m_sessions;
    gateway::http::CoroutineHttpHandler* m_fallback;
};

} // namespace openproof::authentication::http::federated_callback
