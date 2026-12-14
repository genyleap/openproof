/*!
 * @file        src/authentication/http/coroutine_recovery_code_http.hpp
 * @brief       Native recovery-code HTTP routes.
 *
 * @details
 * Adapts recovery-code operations to asynchronous session and credential
 * services.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Provider/storage-neutral native /auth/recovery-codes route. Inject ONLY
// actual awaitable session-authentication and fenced repository operations: synchronous
// SPI callbacks must never be wrapped in co_return on the I/O executor.
#include <boost/asio/awaitable.hpp>

#include <functional>

#include "../../credentials/coroutine_recovery_codes.hpp"

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.session;

namespace openproof::authentication::http {

/** Routes recovery code HTTP operations through the asynchronous handler path. */
class CoroutineRecoveryCodeHttpAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;

    /**
     * Initialize the coroutine recovery code HTTP adapter with the supplied dependencies.
     * @param nativeFallback Native fallback. Keep the referenced object alive while in use.
     * @param rateLimiter Rate limiter. Keep the referenced object alive while in use.
     * @param recoveryCodes Recovery codes. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     */
    CoroutineRecoveryCodeHttpAdapter(
        gateway::http::CoroutineHttpHandler& nativeFallback,
        gateway::TokenBucketRateLimiter& rateLimiter,
        credentials::CoroutineRecoveryCodeService& recoveryCodes,
        Authenticate authenticate);

    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }

    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;

    // There is no synchronous recovery-code compatibility path.
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse
    handle(gateway::HttpRequest request) override;

    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    issue(gateway::HttpRequest request);

    [[nodiscard]] static gateway::HttpResponse fail(
        const foundation::Error& reason, const gateway::HttpRequest& request);

    gateway::http::CoroutineHttpHandler* m_nativeFallback;
    gateway::TokenBucketRateLimiter* m_rateLimiter;
    credentials::CoroutineRecoveryCodeService* m_recoveryCodes;
    Authenticate m_authenticate;
};

} // namespace openproof::authentication::http
