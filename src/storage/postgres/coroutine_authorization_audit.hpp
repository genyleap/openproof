/*!
 * @file        src/storage/postgres/coroutine_authorization_audit.hpp
 * @brief       Native authorization decision audit sink.
 *
 * @details
 * Persists authorization audit records through asynchronous storage.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>

import openproof.audit;
import openproof.foundation;
import openproof.identity.core;
import openproof.policy;
import openproof.session;

namespace openproof::storage::postgres {

/** Native counterpart to PostgresAuthorizationDecisionSink. It appends the
 * existing global HMAC chain and security outbox in a single transaction
 * under the same advisory lock as every legacy audit writer.
 * Own all request data across suspension; keep this sink and clock alive
 * until outstanding operations finish.
 */
class CoroutineAuthorizationDecisionSink final {
public:
    /**
     * Initialize the coroutine authorization decision sink with the supplied dependencies.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param key Key selected by the caller for this operation.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param maxConnections Max connections.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutineAuthorizationDecisionSink(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString, audit::AuditKey key,
        const foundation::ClockSource& clock, std::size_t maxConnections,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    CoroutineAuthorizationDecisionSink(const CoroutineAuthorizationDecisionSink&) = delete;
    CoroutineAuthorizationDecisionSink& operator=(const CoroutineAuthorizationDecisionSink&) = delete;
    /** Release the resources held by this coroutine authorization decision sink. */
    ~CoroutineAuthorizationDecisionSink();

    /**
     * Record asynchronously. Keep the receiver alive through completion.
     * @param authenticated Authenticated.
     * @param tenant Tenant.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @param decision Decision.
     * @param correlation Identifier linking events for the same request.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    recordAsync(session::AuthenticatedSession authenticated,
        identity::core::OrganizationId tenant, policy::Action action,
        policy::Resource resource, policy::AuthorizationDecision decision,
        foundation::CorrelationId correlation);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
