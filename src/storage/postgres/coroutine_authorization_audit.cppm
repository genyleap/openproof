/*!
 * @file        src/storage/postgres/coroutine_authorization_audit.cppm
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

module;

#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>

export module openproof.storage.postgres.authorization_audit;

import openproof.audit;
import openproof.foundation;
import openproof.identity.core;
import openproof.policy;
import openproof.session;

export namespace openproof::storage::postgres {

/** Native counterpart to PostgresAuthorizationDecisionSink. It appends the
 * existing global HMAC chain and security outbox in a single transaction
 * under the same advisory lock as every legacy audit writer.
 * Own all request data across suspension; keep this sink and clock alive
 * until outstanding operations finish.
 */
class CoroutineAuthorizationDecisionSink final {
public:
    CoroutineAuthorizationDecisionSink(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString, audit::AuditKey key,
        const foundation::ClockSource& clock, std::size_t maxConnections,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    CoroutineAuthorizationDecisionSink(const CoroutineAuthorizationDecisionSink&) = delete;
    CoroutineAuthorizationDecisionSink& operator=(const CoroutineAuthorizationDecisionSink&) = delete;
    ~CoroutineAuthorizationDecisionSink();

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
