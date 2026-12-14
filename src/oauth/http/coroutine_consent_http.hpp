/*!
 * @file        src/oauth/http/coroutine_consent_http.hpp
 * @brief       Native OAuth consent routes.
 *
 * @details
 * Adapts consent management to asynchronous authorization and persistence.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <functional>
#include <vector>

import openproof.consent;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.session;

namespace openproof::oauth::http {

/** First-party browser consent management only. No delegated bearer access.
 * The callbacks must perform native storage I/O and tenant checks.
 */
class CoroutineConsentAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;
    /** Callback for list operations. Keep captured dependencies alive through completion. */
    using List = std::function<boost::asio::awaitable<
        foundation::Result<std::vector<consent::ConsentGrant>>>(identity::core::IdentityId)>;
    /** Callback for revoke operations. Keep captured dependencies alive through completion. */
    using Revoke = std::function<boost::asio::awaitable<foundation::Status>(
        consent::ConsentId, identity::core::IdentityId, foundation::Instant)>;

    /**
     * Initialize the coroutine consent adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param list List.
     * @param revoke Revoke.
     */
    CoroutineConsentAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter, const foundation::ClockSource& clock,
        Authenticate authenticate, List list, Revoke revoke);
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
    gateway::http::CoroutineHttpHandler* m_fallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    const foundation::ClockSource* m_clock;
    Authenticate m_authenticate;
    List m_list;
    Revoke m_revoke;
};

}
