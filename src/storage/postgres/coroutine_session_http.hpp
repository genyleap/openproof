/*!
 * @file        src/storage/postgres/coroutine_session_http.hpp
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

#pragma once
#include <boost/asio/awaitable.hpp>
#include <functional>
#include <string_view>
#include <utility>

#include "coroutine_session_service.hpp"

import openproof.gateway;

namespace openproof::storage::postgres {

/**
 * Transport-independent async HTTP session routes. The full network listener
 * adapter is pending; no synchronous fallback is permitted.
 * This component is NOT installed in the live application.
 */
class CoroutineSessionHttpHandler final {
public:
    /**
     * Callback for asynchronous fallback operations. Keep captured dependencies alive through completion.
     */
    using AsyncFallback = std::function<
        boost::asio::awaitable<gateway::HttpResponse>(gateway::HttpRequest)>;

    /**
     * Initialize the coroutine session HTTP handler with the supplied dependencies.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope.
     */
    CoroutineSessionHttpHandler(CoroutinePostgresSessionService& sessions,
                                gateway::TokenBucketRateLimiter& limiter,
                                AsyncFallback fallback);

    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request);

    /** Shared route predicate for both native dispatch and compatibility.
     * Never let a synchronous handler receive one of these session mutations.
     * @param path Path. Borrows the underlying storage.
     * @return True when the request targets a session handler.
     */
    [[nodiscard]] static bool isSessionRoute(std::string_view path) noexcept;

private:
    CoroutinePostgresSessionService* m_sessions;
    gateway::TokenBucketRateLimiter* m_limiter;
    AsyncFallback m_fallback;
};

} // namespace openproof::storage::postgres
