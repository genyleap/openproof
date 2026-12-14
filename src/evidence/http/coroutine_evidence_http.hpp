/*!
 * @file        src/evidence/http/coroutine_evidence_http.hpp
 * @brief       Native evidence HTTP adapter.
 *
 * @details
 * Coordinates evidence account operations and bounded verification work.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <functional>
#include <memory>
#include <vector>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

import openproof.evidence;
import openproof.evidence.verifiers;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.session;
import openproof.trust;

namespace openproof::evidence::http {

/** Routes evidence operations through the asynchronous handler path. */
class CoroutineEvidenceAdapter final : public gateway::http::CoroutineHttpHandler {
public:
    /** Callback for authenticate operations. Keep captured dependencies alive through completion. */
    using Authenticate=std::function<boost::asio::awaitable<foundation::Result<session::Session>>(foundation::SecretString)>;
    /** Callback for store operations. Keep captured dependencies alive through completion. */
    using Store=std::function<boost::asio::awaitable<foundation::Result<std::vector<Evidence>>>(
        identity::core::IdentityId,session::SessionId,foundation::Instant,verification::AccountCommand)>;
    /**
     * Initialize the coroutine evidence adapter with the supplied dependencies.
     * @param fallback Handler for requests outside this adapter's scope. Keep the referenced object alive while in use.
     * @param limiter Admission controller used to bound request traffic. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param verifiers Verifiers. Transfers ownership.
     * @param policy Rules governing this operation.
     * @param authenticate Callback for resolving the requesting principal.
     * @param store Store.
     */
    CoroutineEvidenceAdapter(gateway::http::CoroutineHttpHandler& fallback,
        gateway::TokenBucketRateLimiter& limiter,const foundation::ClockSource& clock,
        std::vector<std::unique_ptr<EvidenceVerifier>> verifiers,trust::TrustPolicy policy,
        Authenticate authenticate,Store store);
    /** Release the resources held by this coroutine evidence adapter. */
    ~CoroutineEvidenceAdapter() override;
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
    class Impl;
    std::unique_ptr<Impl> m_impl;
    gateway::http::CoroutineHttpHandler* m_fallback;
    gateway::TokenBucketRateLimiter* m_limiter;
    const foundation::ClockSource* m_clock;
    trust::TrustPolicy m_policy;
    Authenticate m_authenticate;
    Store m_store;
};
}
