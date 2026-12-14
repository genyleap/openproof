/*!
 * @file        src/authentication/http/coroutine_provider_catalog_http.hpp
 * @brief       Native provider catalog HTTP routes.
 *
 * @details
 * Exposes configured authentication provider capabilities to clients.
 *
 * @author      Kambiz Asadzadeh
 * @since       18 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Read-only public federated provider discovery. Data is snapshotted after
// registry construction and before HTTP workers start; the reactor never
// enters provider registry locks, authentication, SQL, or an HTTPS facade.
#include <boost/asio/awaitable.hpp>
#include <string>

import openproof.gateway;
import openproof.gateway.http;

namespace openproof::authentication::http {

/** Routes provider catalog operations through the asynchronous handler path. */
class CoroutineProviderCatalogAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    /**
     * Initialize the coroutine provider catalog adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param catalogJson Catalog JSON.
     */
    CoroutineProviderCatalogAdapter(
        gateway::http::CoroutineHttpHandler& fallback,
        std::string catalogJson);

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
    gateway::http::CoroutineHttpHandler* m_fallback;
    std::string m_catalogJson;
};

} // namespace openproof::authentication::http
