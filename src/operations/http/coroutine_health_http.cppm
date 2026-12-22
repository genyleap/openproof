/*!
 * @file        src/operations/http/coroutine_health_http.cppm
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

module;
#include <functional>
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

export module openproof.operations.http.native_health;

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;

export namespace openproof::operations::http::native_health {

// A readiness probe must exercise the native database pool; liveness
// remains independent of storage. No synchronous readiness fallback.

class CoroutineHealthAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    using Check=std::function<boost::asio::awaitable<foundation::Status>()>;
    CoroutineHealthAdapter(gateway::http::CoroutineHttpHandler& fallback,Check check);
    [[nodiscard]] bool nativeEnabledFor(const gateway::HttpRequest&) const noexcept override;
    [[nodiscard]] gateway::HttpResponse handle(gateway::HttpRequest) override;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse> handleAsync(gateway::HttpRequest) override;
private:
    gateway::http::CoroutineHttpHandler* m_fallback;
    Check m_check;
};
}
