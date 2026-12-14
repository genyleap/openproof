/*!
 * @file        src/enterprise/scim/http/coroutine_read_http.hpp
 * @brief       Native SCIM HTTP routes.
 *
 * @details
 * Adapts enterprise provisioning requests to asynchronous storage operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <functional>
#include <boost/asio/detail/call_stack.hpp>
#include "../../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.enterprise.scim;

namespace openproof::enterprise::scim::http {

/** Routes read operations through the asynchronous handler path. */
class CoroutineReadAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for read operations. Keep captured dependencies alive through completion. */
    using Read=std::function<boost::asio::awaitable<foundation::Result<ReadResult>>(ReadRequest)>;
    /** Callback for mutate operations. Keep captured dependencies alive through completion. */
    using Mutate=std::function<boost::asio::awaitable<foundation::Result<ReadResult>>(MutationRequest)>;
    /**
     * Initialize the coroutine read adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param bearer Bearer.
     * @param read Read.
     * @param mutate Mutate.
     */
    CoroutineReadAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter,foundation::SecretString bearer,Read read,Mutate mutate);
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
    gateway::TokenBucketRateLimiter* m_limiter;
    foundation::SecretString m_bearer;
    Read m_read;
    Mutate m_mutate;
};
}
