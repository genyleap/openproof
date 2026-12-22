/*!
 * @file        src/authentication/http/coroutine_provider_catalog_http.cpp
 * @brief       Native provider catalog HTTP routes (implementation).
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

#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"

#include <boost/asio/awaitable.hpp>

#include <string>
#include <utility>

module openproof.authentication.http.provider_catalog;

import openproof.gateway;
import openproof.gateway.http;

namespace openproof::authentication::http::provider_catalog {

namespace asio = boost::asio;

namespace {

[[nodiscard]] bool isCatalogRoute(const gateway::HttpRequest& request) noexcept
{
    return request.method() == gateway::HttpMethod::Get
        && request.path() == "/auth/providers";
}

[[nodiscard]] gateway::HttpResponse denied()
{
    gateway::HttpResponse response{503, {}, {}};
    response.setHeader("cache-control", "no-store");
    response.setHeader("pragma", "no-cache");
    response.setHeader("x-content-type-options", "nosniff");
    return response;
}
} // namespace

CoroutineProviderCatalogAdapter::CoroutineProviderCatalogAdapter(
    gateway::http::CoroutineHttpHandler& fallback, std::string catalogJson)
    : m_fallback(&fallback), m_catalogJson(std::move(catalogJson))
{
}

bool CoroutineProviderCatalogAdapter::nativeEnabledFor(
    const gateway::HttpRequest& request) const noexcept
{
    return isCatalogRoute(request) || m_fallback->nativeEnabledFor(request);
}

gateway::HttpResponse CoroutineProviderCatalogAdapter::handle(
    gateway::HttpRequest request)
{
    // The listener's synchronous compatibility chain is separate; a direct
    // call to this native-only wrapper must never invoke it on the reactor.
    request.wipeBody();
    request.wipeAuthorizationHeader();
    request.wipeCookieHeader();
    request.wipeTargetQuery();
    return denied();
}

asio::awaitable<gateway::HttpResponse>
CoroutineProviderCatalogAdapter::handleAsync(gateway::HttpRequest request)
{
    if (isCatalogRoute(request)) {
        // Public discovery does not need client credentials or a request body.
        request.wipeBody();
        request.wipeAuthorizationHeader();
        request.wipeCookieHeader();
        request.wipeTargetQuery();
        gateway::HttpResponse response{
            200, gateway::Headers{{"content-type", "application/json"}},
            m_catalogJson};
        response.setHeader("cache-control", "no-store");
        response.setHeader("pragma", "no-cache");
        response.setHeader("x-content-type-options", "nosniff");
        response.setHeader("referrer-policy", "no-referrer");
        co_return response;
    }
    if (!m_fallback->nativeEnabledFor(request)) {
        request.wipeBody();
        request.wipeAuthorizationHeader();
        request.wipeCookieHeader();
        request.wipeTargetQuery();
        co_return denied();
    }
    // Provider/native login credentials must survive delegation unchanged.
    co_return co_await m_fallback->handleAsync(std::move(request));
}

} // namespace openproof::authentication::http::provider_catalog
