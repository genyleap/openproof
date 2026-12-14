/*!
 * @file        src/authentication/http/admin.cppm
 * @brief       Organization administration HTTP interface.
 *
 * @details
 * Maps privileged member operations to HTTP endpoints.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>

export module openproof.administration.http;

import openproof.administration;
import openproof.foundation;
import openproof.gateway;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.organization;
import openproof.session;

export namespace openproof::administration::http {

/** Retired synchronous administrative HTTP ABI. All /admin requests deny
 *  without reading or mutating storage; use the native coroutine adapter.
 */
class AdministrationHttpApi final : public gateway::HttpHandler {
public:
    /**
     * Initialize the administration HTTP API with the supplied dependencies.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param members Members. Keep the referenced object alive while in use.
     * @param identities Identities. Keep the referenced object alive while in use.
     * @param memberships Memberships. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param organization Organization defining the tenant scope.
     * @param provider Identity provider involved in this exchange.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     */
    AdministrationHttpApi(
        session::SessionService& sessions,
        LocalMemberAdministrator& members,
        identity::core::IdentityRepository& identities,
        organization::MembershipRepository& memberships,
        gateway::TokenBucketRateLimiter& rateLimiter,
        identity::core::OrganizationId organization,
        identity::provider::ProviderId provider,
        const foundation::ClockSource& clock,
        gateway::HttpHandler& fallback);
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
private:
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    gateway::HttpHandler* m_fallback;
};
}
