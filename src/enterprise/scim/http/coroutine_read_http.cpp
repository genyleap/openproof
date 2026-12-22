/*!
 * @file        src/enterprise/scim/http/coroutine_read_http.cpp
 * @brief       Native SCIM HTTP routes (implementation).
 *
 * @details
 * Adapts enterprise provisioning requests to asynchronous storage operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include "../../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <exception>
#include <string>
#include <string_view>
#include <utility>
module openproof.enterprise.scim.http.native_read;

import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.enterprise.scim;

import openproof.security;
import openproof.enterprise.scim.http;

namespace openproof::enterprise::scim::http {

namespace {

using E=foundation::ErrorCode;

bool owned(const gateway::HttpRequest& r) noexcept {
    return r.path()=="/scim/v2" || r.path().starts_with("/scim/v2/");
}

void scrub(gateway::HttpRequest& r) noexcept {
    r.wipeBody();r.wipeAuthorizationHeader();r.wipeCookieHeader();r.wipeTargetQuery();
}

struct Scrub final {gateway::HttpRequest& request;~Scrub(){scrub(request);}};

gateway::HttpResponse failure(E code) {
    auto out=renderScimError(foundation::Error{code});
    if (code==E::AuthenticationRequired) out.setHeader("www-authenticate","Bearer realm=\"OpenProof SCIM\"");
    return out;
}
}

CoroutineReadAdapter::CoroutineReadAdapter(gateway::http::CoroutineHttpHandler& fallback,
    gateway::TokenBucketRateLimiter& limiter,foundation::SecretString bearer,Read read,Mutate mutate)
    :m_fallback(&fallback),m_limiter(&limiter),m_bearer(std::move(bearer)),m_read(std::move(read)),m_mutate(std::move(mutate)) {}

bool CoroutineReadAdapter::nativeEnabledFor(const gateway::HttpRequest& r) const noexcept {
    return owned(r) || m_fallback->nativeEnabledFor(r);
}

gateway::HttpResponse CoroutineReadAdapter::handle(gateway::HttpRequest r) {
    scrub(r);
    return failure(E::Unavailable);
}

boost::asio::awaitable<gateway::HttpResponse> CoroutineReadAdapter::handleAsync(gateway::HttpRequest r) {
    if (!owned(r)) {
        if (m_fallback->nativeEnabledFor(r)) co_return co_await m_fallback->handleAsync(std::move(r));
        scrub(r);co_return failure(E::Unavailable);
    }
    Scrub wipe{r};
    if (!m_limiter->allow("scim-ip:"+std::string{r.remoteAddress()})) co_return failure(E::RateLimited);
    constexpr std::string_view prefix="Bearer ";
    const auto authorization=r.header("authorization");
    if (m_bearer.size()<32U || !authorization || !authorization->starts_with(prefix)
        || authorization->size()!=prefix.size()+m_bearer.size()
        || !security::constantTimeEquals(authorization->substr(prefix.size()),m_bearer.expose()))
        co_return failure(E::AuthenticationRequired);
    r.wipeAuthorizationHeader();r.wipeCookieHeader();
    if (r.method()!=gateway::HttpMethod::Get) {
        auto command=parseMutationRequest(r);
        scrub(r);
        if (!command) co_return failure(command.error().code());
        if (!m_mutate) co_return failure(E::Unavailable);
        try {
            // Preserve only response metadata across the await, not request fields.
            MutationRequest responseCommand{command->kind,command->operation,command->id,
                std::nullopt,std::nullopt,std::nullopt,std::nullopt,std::nullopt,std::nullopt,{}};
            auto changed=co_await m_mutate(std::move(command).value());
            if (!changed) co_return failure(changed.error().code());
            co_return renderMutationResult(responseCommand,std::move(changed).value());
        } catch (const std::exception&) {
            co_return failure(E::Unavailable);
        }
    }
    r.wipeBody();
    if (auto discovery=renderDiscovery(r)) co_return std::move(*discovery);
    auto requested=parseReadRequest(r);
    if (!requested) co_return failure(requested.error().code());
    if (!m_read) co_return failure(E::Unavailable);
    scrub(r);
    try {
        auto rows=co_await m_read(requested.value());
        if (!rows) co_return failure(rows.error().code());
        co_return renderReadResult(requested.value(),std::move(rows).value());
    } catch (const std::exception&) {
        co_return failure(E::Unavailable);
    }
}
}
