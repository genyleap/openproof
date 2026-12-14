/*!
 * @file        src/oauth/http/coroutine_discovery_http.hpp
 * @brief       Native OAuth discovery routes.
 *
 * @details
 * Serves authorization server metadata on the asynchronous HTTP path.
 *
 * @author      Kambiz Asadzadeh
 * @since       17 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Read-only OAuth/OIDC discovery entry point for the native HTTP listener.
// The documents are snapshotted from the configured OpenIdProvider at server
// startup, before any request can be dispatched onto an Asio reactor.
#include <boost/asio/awaitable.hpp>

#include <string>
#include <string_view>

import openproof.gateway;
import openproof.gateway.http;

namespace openproof::oauth::http {

/** Routes OIDC discovery operations through the asynchronous handler path. */
class CoroutineOidcDiscoveryAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    /**
     * Initialize the coroutine OIDC discovery adapter with the supplied dependencies.
     * @param nativeFallback Native fallback. Keep the referenced object alive while in use.
     * @param discoveryJson Discovery JSON.
     * @param jwksJson Jwks JSON.
     */
    CoroutineOidcDiscoveryAdapter(
        gateway::http::CoroutineHttpHandler& nativeFallback,
        std::string discoveryJson, std::string jwksJson);

    /**
     * Check whether native dispatch is available for this adapter.
     * @return True when the native handler is available.
     */
    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    /**
     * Process the incoming request and produce an HTTP response.
     * @param request Request data supplied by the caller.
     * @return An owned HTTP response.
     */
    [[nodiscard]] gateway::HttpResponse handle(
        gateway::HttpRequest request) override;
    /**
     * Process the HTTP request asynchronously. Keep the handler alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding the HTTP response.
     */
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    [[nodiscard]] static bool readOnlyRoute(
        const gateway::HttpRequest& request) noexcept;
    [[nodiscard]] static gateway::HttpResponse denied();

    gateway::http::CoroutineHttpHandler* m_fallback;
    std::string m_discoveryJson;
    std::string m_jwksJson;
};

} // namespace openproof::oauth::http
