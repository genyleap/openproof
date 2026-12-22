/*!
 * @file        src/authentication/http/coroutine_federated_start_http.cppm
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

module;


// Native OAuth2 login and connection start, including single-use browser
// handoff. Explicit account-scoped Bearer uses a separate verifier and
// never starts a browser-bound provider ceremony without a one-time ticket.
#include <functional>
#include <optional>
#include <string>
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

export module openproof.authentication.http.federated_start;

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.provider;
import openproof.identity.core;
import openproof.session;

export namespace openproof::authentication::http::federated_start {

class CoroutineFederatedStartAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;
    CoroutineFederatedStartAdapter(
        AuthenticationService& authentication,
        identity::provider::ProviderRegistry& providers,
        gateway::TokenBucketRateLimiter& limiter,
        gateway::http::CoroutineHttpHandler& fallback, Authenticate authenticate = {},
        Authenticate authenticateBearer = {});

    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> startPrepared(
        gateway::HttpRequest request, identity::provider::ProviderId provider,
        std::string returnTarget, std::optional<identity::core::IdentityId> connectionTarget,
        bool browserErrorRedirect = false);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> issueHandoff(gateway::HttpRequest request);
    AuthenticationService* m_authentication;
    identity::provider::ProviderRegistry* m_providers;
    gateway::TokenBucketRateLimiter* m_limiter;
    gateway::http::CoroutineHttpHandler* m_fallback;
    Authenticate m_authenticate;
    Authenticate m_authenticateBearer;
};

} // namespace openproof::authentication::http::federated_start
