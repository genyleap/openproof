/*!
 * @file        src/authentication/http/federated.cppm
 * @brief       Federation HTTP interface.
 *
 * @details
 * Defines browser-oriented external provider authentication and callback
 * handling.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <optional>
#include <string>

export module openproof.authentication.federated.http;

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

export namespace openproof::authentication::http {

/** @brief Browser redirect authentication surface for registered redirect providers. */
class FederatedAuthenticationHttpApi final : public gateway::HttpHandler {
public:
    FederatedAuthenticationHttpApi(AuthenticationService& authentication,
                                   identity::provider::ProviderRegistry& providers,
                                   session::SessionService& sessions,
                                   gateway::TokenBucketRateLimiter& rateLimiter,
                                   gateway::HttpHandler& fallback,
                                   session::DelegatedAccessAuthenticator* delegated = nullptr,
                                   bool nativeRedirectsRequired = false);

    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;

private:
    [[nodiscard]] gateway::HttpResponse providers();
    [[nodiscard]] gateway::HttpResponse connectionComplete();
    [[nodiscard]] gateway::HttpResponse start(gateway::HttpRequest request, bool connection);
    [[nodiscard]] gateway::HttpResponse issueHandoff(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse redeemHandoff(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse startPrepared(
        gateway::HttpRequest request,
        identity::provider::ProviderId providerId,
        std::string returnTarget,
        std::optional<identity::core::IdentityId> connectionTarget);
    [[nodiscard]] gateway::HttpResponse callback(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse error(const foundation::Error& failure,
                                              const gateway::HttpRequest& request,
                                              bool clearState = false) const;

    AuthenticationService* m_authentication;
    identity::provider::ProviderRegistry* m_providers;
    session::SessionService* m_sessions;
    session::DelegatedAccessAuthenticator* m_delegated;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    gateway::HttpHandler* m_fallback;
    bool m_nativeRedirectsRequired;
};

} // namespace openproof::authentication::http
