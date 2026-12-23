/*!
 * @file        src/storage/postgres/coroutine_session_listener.cppm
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

module;
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"

#include <boost/asio/awaitable.hpp>

export module openproof.storage.postgres.session_listener;
import openproof.storage.postgres.session_http;
import openproof.storage.postgres.session_service;

import openproof.gateway;
import openproof.gateway.http;

export namespace openproof::storage::postgres {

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
    explicit CoroutineSessionListenerAdapter(
        CoroutineSessionHttpHandler& handler);
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;

    [[nodiscard]] gateway::HttpResponse
    handle(gateway::HttpRequest request) override;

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
    CoroutineSessionListenerStack(
        CoroutinePostgresSessionService& sessions,
        gateway::TokenBucketRateLimiter& limiter,
        gateway::http::CoroutineHttpHandler& fallback,
        bool allowPartialNativeFallback = false);
    CoroutineSessionListenerStack(const CoroutineSessionListenerStack&) = delete;
    CoroutineSessionListenerStack& operator=(const CoroutineSessionListenerStack&) = delete;
    CoroutineSessionListenerStack(CoroutineSessionListenerStack&&) = delete;
    CoroutineSessionListenerStack& operator=(CoroutineSessionListenerStack&&) = delete;

    [[nodiscard]] gateway::http::CoroutineHttpHandler& handler() noexcept;

private:
    CoroutineSessionHttpHandler m_application;
    CoroutineSessionListenerAdapter m_network;
};

} // namespace openproof::storage::postgres
