/*!
 * @file        src/authentication/http/coroutine_recovery_code_http.cppm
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

module;

// Provider/storage-neutral native /auth/recovery-codes route. Inject ONLY
// actual awaitable session-authentication and fenced repository operations: synchronous
// SPI callbacks must never be wrapped in co_return on the I/O executor.
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

#include <functional>


export module openproof.authentication.http.recovery_async;

import openproof.credentials.recovery_async;
import openproof.credentials;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.session;

export namespace openproof::authentication::http {

class CoroutineRecoveryCodeHttpAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    using Authenticate = std::function<boost::asio::awaitable<
        foundation::Result<session::Session>>(foundation::SecretString)>;

    CoroutineRecoveryCodeHttpAdapter(
        gateway::http::CoroutineHttpHandler& nativeFallback,
        gateway::TokenBucketRateLimiter& rateLimiter,
        credentials::CoroutineRecoveryCodeService& recoveryCodes,
        Authenticate authenticate);

    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }

    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;

    // There is no synchronous recovery-code compatibility path.
    [[nodiscard]] gateway::HttpResponse
    handle(gateway::HttpRequest request) override;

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
