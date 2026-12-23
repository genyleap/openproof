/*!
 * @file        src/storage/postgres/coroutine_session_http.cppm
 * @brief       Native session HTTP handler.
 *
 * @details
 * Maps first-party session routes to asynchronous session operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <functional>
#include <string_view>
#include <utility>

export module openproof.storage.postgres.session_http;
import openproof.storage.postgres.session_service;

import openproof.gateway;

export namespace openproof::storage::postgres {

/**
 * Transport-independent async HTTP session routes. The full network listener
 * adapter is pending; no synchronous fallback is permitted.
 * This component is NOT installed in the live application.
 */
class CoroutineSessionHttpHandler final {
public:
    using AsyncFallback = std::function<
        boost::asio::awaitable<gateway::HttpResponse>(gateway::HttpRequest)>;

    CoroutineSessionHttpHandler(CoroutinePostgresSessionService& sessions,
                                gateway::TokenBucketRateLimiter& limiter,
                                AsyncFallback fallback);

    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request);

    /** Shared route predicate for both native dispatch and compatibility.
     * Never let a synchronous handler receive one of these session mutations.
     */
    [[nodiscard]] static bool isSessionRoute(std::string_view path) noexcept;

private:
    CoroutinePostgresSessionService* m_sessions;
    gateway::TokenBucketRateLimiter* m_limiter;
    AsyncFallback m_fallback;
};

} // namespace openproof::storage::postgres
