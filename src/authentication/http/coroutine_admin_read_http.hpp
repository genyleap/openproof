/*!
 * @file        src/authentication/http/coroutine_admin_read_http.hpp
 * @brief       Native administration HTTP routes.
 *
 * @details
 * Adapts tenant administration operations to asynchronous request handling.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <functional>
#include <optional>
#include <variant>

import openproof.administration;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

namespace openproof::administration::http {

// The SQL adapter must check owner membership and return the same actor in
// one tenant-scoped snapshot. No synchronous storage SPI is accepted here.

/** Routes administration read operations through the asynchronous handler path. */
class CoroutineAdministrationReadAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;
    /** Callback for read operations. Keep captured dependencies alive through completion. */
    using Read = std::function<boost::asio::awaitable<
        foundation::Result<MemberListing>>(identity::core::IdentityId)>;

    /** Command type used by the coroutine administration read adapter interface. */
    using Command = std::variant<LocalMemberEnrollment, MemberRoleReplacement,
        MemberLifecycleChange, LocalCredentialReset>;
    // The HTTP coroutine owns the validated command until mutation completes.
    // Persistence must authorize and commit before returning success.
    /** Callback for mutate operations. Keep captured dependencies alive through completion. */
    using Mutate = std::function<boost::asio::awaitable<foundation::Status>(
        identity::core::IdentityId, const Command&)>;
    /** Actor and scope used to authorize an administrative change. */
    struct MutationContext final {
        /** Organization for this mutation context. */
        identity::core::OrganizationId organization;
        /** Provider for this mutation context. */
        identity::provider::ProviderId provider;
        /** Clock for this mutation context. */
        const foundation::ClockSource* clock;
        /** Mutate for this mutation context. */
        Mutate mutate;
    };
    /**
     * Initialize the coroutine administration read adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param read Read.
     * @param mutation Optional mutation.
     */
    CoroutineAdministrationReadAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter, Authenticate authenticate, Read read,
        std::optional<MutationContext> mutation = std::nullopt);
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(const gateway::HttpRequest& request) const noexcept override;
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
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    list(gateway::HttpRequest request);
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    mutate(gateway::HttpRequest request, identity::core::IdentityId actor);
    [[nodiscard]] static gateway::HttpResponse fail(
        const foundation::Error& failure, const gateway::HttpRequest& request);
    gateway::http::CoroutineHttpHandler* m_fallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    Authenticate m_authenticate;
    Read m_read;
    std::optional<MutationContext> m_mutation;
};

} // namespace openproof::administration::http
