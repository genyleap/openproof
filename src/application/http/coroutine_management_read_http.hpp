/*!
 * @file        src/application/http/coroutine_management_read_http.hpp
 * @brief       Native application management routes.
 *
 * @details
 * Adapts application, client and resource management operations to
 * asynchronous HTTP.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <functional>
#include <optional>
#include <string>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

import openproof.application;
import openproof.client;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.session;
import openproof.resource;

namespace openproof::application::http {

/** Routes management read operations through the asynchronous handler path. */
class CoroutineManagementReadAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate=std::function<boost::asio::awaitable<foundation::Result<session::Session>>(foundation::SecretString)>;
    /** Callback for read operations. Keep captured dependencies alive through completion. */
    using Read=std::function<boost::asio::awaitable<foundation::Result<std::string>>(
        ManagementRead,identity::core::IdentityId,session::SessionId,std::optional<std::string>)>;
    /** Callback for mutate operations. Keep captured dependencies alive through completion. */
    using Mutate=std::function<boost::asio::awaitable<foundation::Result<Application>>(
        ApplicationMutationCommand,identity::core::IdentityId,session::SessionId)>;
    /** Callback for mutate client operations. Keep captured dependencies alive through completion. */
    using MutateClient=std::function<boost::asio::awaitable<foundation::Result<client::Client>>(
        client::ManagementMutationCommand,identity::core::IdentityId,session::SessionId)>;
    /** Callback for mutate jar key operations. Keep captured dependencies alive through completion. */
    using MutateJarKey=std::function<boost::asio::awaitable<foundation::Status>(
        client::ClientId,std::optional<std::string>,std::optional<std::string>,
        identity::core::IdentityId,session::SessionId)>;
    /** Client metadata associated with the current management operation. */
    struct ClientContext final {
        /** Key for this client context. */
        foundation::SecretString key;
        /** Mutate for this client context. */
        MutateClient mutate;
        /** Mutate jar key for this client context. */
        MutateJarKey mutateJarKey{};
    };
    /** Callback for mutate resource operations. Keep captured dependencies alive through completion. */
    using MutateResource=std::function<boost::asio::awaitable<foundation::Result<resource::ResourceServer>>(
        resource::ResourceMutationCommand,identity::core::IdentityId,session::SessionId)>;
    /** Callback for mutate service operations. Keep captured dependencies alive through completion. */
    using MutateService=std::function<boost::asio::awaitable<foundation::Result<resource::ServiceIdentity>>(
        resource::ServiceMutationCommand,identity::core::IdentityId,session::SessionId)>;
    /**
     * Initialize the coroutine management read adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param authenticate Callback for resolving the requesting principal.
     * @param read Read.
     * @param mutate Mutate.
     * @param clients Optional clients.
     * @param resources Resources.
     * @param services Services.
     */
    CoroutineManagementReadAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter,Authenticate authenticate,Read read,Mutate mutate={},
        std::optional<ClientContext> clients=std::nullopt,MutateResource resources={},MutateService services={});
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
    Authenticate m_authenticate;
    Read m_read;
    Mutate m_mutate;
    std::optional<ClientContext> m_clients;
    MutateResource m_resources;
    MutateService m_services;
};
}
