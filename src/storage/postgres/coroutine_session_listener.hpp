/*!
 * @file        src/storage/postgres/coroutine_session_listener.hpp
 * @brief       Native session listener adapter.
 *
 * @details
 * Connects native session request handling to the HTTP listener boundary.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/awaitable.hpp>

#include "coroutine_session_http.hpp"

import openproof.gateway;
import openproof.gateway.http;

namespace openproof::storage::postgres {

/**
 * Opt-in adapter at the listener boundary. The live Beast server dispatches
 * this CoroutineHttpHandler through its existing native async path.
 *
 * The application fallback inside CoroutineSessionHttpHandler MUST itself
 * be awaitable for native requests. The synchronous HttpHandler method
 * always rejects requests; even explicit partial-native composition cannot
 * route any operation to a blocking handler worker.
 *
 * The application handler, its rate limiter, session service, repository,
 * executor and fallback must outlive any request currently in flight.
 */
class CoroutineSessionListenerAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    /**
     * Initialize the coroutine session listener adapter with the supplied dependencies.
     * @param handler Handler. Keep the referenced object alive while in use.
     */
    explicit CoroutineSessionListenerAdapter(
        CoroutineSessionHttpHandler& handler);
    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;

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
    CoroutineSessionHttpHandler* m_handler;
};

/** Owns both adapters in the correct destruction order so a live listener
 * cannot accidentally retain a pointer to a moved application handler.
 * The caller must stop and join Beast workers before destroying this object.
 * By default the non-session fallback must have whole-handler native
 * readiness; callers may explicitly opt into request-scoped partial native
 * readiness. Unsupported routes always fail closed, never run sync storage.
 */
class CoroutineSessionListenerStack final {
public:
    /**
     * Initialize the coroutine session listener stack with the supplied dependencies.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param allowPartialNativeFallback Allow partial native fallback.
     */
    CoroutineSessionListenerStack(
        CoroutinePostgresSessionService& sessions,
        gateway::TokenBucketRateLimiter& limiter,
        gateway::http::CoroutineHttpHandler& fallback,
        bool allowPartialNativeFallback = false);
    CoroutineSessionListenerStack(const CoroutineSessionListenerStack&) = delete;
    CoroutineSessionListenerStack& operator=(const CoroutineSessionListenerStack&) = delete;
    CoroutineSessionListenerStack(CoroutineSessionListenerStack&&) = delete;
    CoroutineSessionListenerStack& operator=(CoroutineSessionListenerStack&&) = delete;

    /** @return A reference to the handler. Keep its owner alive while using it. */
    [[nodiscard]] gateway::http::CoroutineHttpHandler& handler() noexcept;

private:
    CoroutineSessionHttpHandler m_application;
    CoroutineSessionListenerAdapter m_network;
};

} // namespace openproof::storage::postgres
