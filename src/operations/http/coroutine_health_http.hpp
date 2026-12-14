/*!
 * @file        src/operations/http/coroutine_health_http.hpp
 * @brief       Native runtime health HTTP routes.
 *
 * @details
 * Adapts readiness and liveness probes to asynchronous runtime checks.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <functional>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;

namespace openproof::operations::http {

// A readiness probe must exercise the native database pool; liveness
// remains independent of storage. No synchronous readiness fallback.

/** Routes health operations through the asynchronous handler path. */
class CoroutineHealthAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for check operations. Keep captured dependencies alive through completion. */
    using Check=std::function<boost::asio::awaitable<foundation::Status>()>;
    /**
     * Initialize the coroutine health adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param check Check.
     */
    CoroutineHealthAdapter(gateway::http::CoroutineHttpHandler& fallback,Check check);
    [[nodiscard]] bool nativeEnabledFor(const gateway::HttpRequest&) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Incoming HTTP request, passed by value.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Incoming HTTP request, passed by value.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> handleAsync(gateway::HttpRequest request) override;
private:
    gateway::http::CoroutineHttpHandler* m_fallback;
    Check m_check;
};
}
