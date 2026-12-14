/*!
 * @file        src/account/http/http.cppm
 * @brief       Account HTTP interface.
 *
 * @details
 * Maps account lifecycle and verification operations to HTTP requests and
 * responses.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

export module openproof.account.http;

import openproof.account;
import openproof.authentication;
import openproof.foundation;
import openproof.gateway;
import openproof.session;

export namespace openproof::account::http {

/** Retired synchronous account HTTP ABI. Only namespace ownership remains.
 * All account operations must enter through the native coroutine dispatcher.
 */
class AccountHttpApi final : public gateway::HttpHandler {
public:
    /**
     * Initialize the account HTTP API with the supplied dependencies.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    AccountHttpApi(gateway::TokenBucketRateLimiter& limiter,gateway::HttpHandler& fallback);
    /**
     * Initialize the account HTTP API with the supplied dependencies.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    AccountHttpApi(AccountService&,authentication::AuthenticationService&,
                   session::SessionService&,gateway::TokenBucketRateLimiter& limiter,
                   gateway::HttpHandler& fallback,
                   session::DelegatedAccessAuthenticator* = nullptr);
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
private:
    gateway::TokenBucketRateLimiter* m_limiter;
    gateway::HttpHandler* m_fallback;
};

}
