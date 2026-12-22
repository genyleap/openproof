/*!
 * @file        src/authentication/http/coroutine_provider_catalog_http.cppm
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

module;

// Read-only public federated provider discovery. Data is snapshotted after
// registry construction and before HTTP workers start; the reactor never
// enters provider registry locks, authentication, SQL, or an HTTPS facade.
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <string>

export module openproof.authentication.http.provider_catalog;

import openproof.gateway;
import openproof.gateway.http;

export namespace openproof::authentication::http::provider_catalog {

class CoroutineProviderCatalogAdapter final
    : public gateway::http::CoroutineHttpHandler {
public:
    CoroutineProviderCatalogAdapter(
        gateway::http::CoroutineHttpHandler& fallback,
        std::string catalogJson);

    [[nodiscard]] bool nativeEnabled() const noexcept override { return false; }
    [[nodiscard]] bool nativeEnabledFor(
        const gateway::HttpRequest& request) const noexcept override;
    [[nodiscard]] gateway::HttpResponse
    handle(gateway::HttpRequest request) override;
    [[nodiscard]] boost::asio::awaitable<gateway::HttpResponse>
    handleAsync(gateway::HttpRequest request) override;

private:
    gateway::http::CoroutineHttpHandler* m_fallback;
    std::string m_catalogJson;
};

} // namespace openproof::authentication::http::provider_catalog
