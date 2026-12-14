/*!
 * @file        src/authentication/http/passkey.cppm
 * @brief       Passkey HTTP interface.
 *
 * @details
 * Defines WebAuthn registration and assertion request handling.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>

export module openproof.authentication.passkey.http;

import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.identity.provider;
import openproof.provider.passkey;
import openproof.session;

export namespace openproof::authentication::http {

/** @brief Browser WebAuthn registration and assertion HTTP surface. */
class PasskeyAuthenticationHttpApi final : public gateway::HttpHandler {
public:
    /**
     * Initialize the passkey authentication HTTP API with the supplied dependencies.
     * @param passkeys Passkeys. Keep the referenced object alive while in use.
     * @param authentication Authentication. Keep the referenced object alive while in use.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    PasskeyAuthenticationHttpApi(::openproof::provider::passkey::PasskeyService& passkeys,
                                 AuthenticationService& authentication,
                                 session::SessionService& sessions,
                                 gateway::TokenBucketRateLimiter& rateLimiter,
                                 gateway::HttpHandler& fallback);

    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;

private:
    [[nodiscard]] gateway::HttpResponse registrationOptions(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse registerCredential(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse listCredentials(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse removeCredential(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse assertionOptions(gateway::HttpRequest request);
    [[nodiscard]] gateway::HttpResponse verifyAssertion(gateway::HttpRequest request);

    ::openproof::provider::passkey::PasskeyService* m_passkeys;
    AuthenticationService* m_authentication;
    session::SessionService* m_sessions;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    gateway::HttpHandler* m_fallback;
};

} // namespace openproof::authentication::http
