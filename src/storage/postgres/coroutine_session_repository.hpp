/*!
 * @file        src/storage/postgres/coroutine_session_repository.hpp
 * @brief       Native PostgreSQL session repository.
 *
 * @details
 * Maps session domain persistence to asynchronous SQL operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// C++26 application adapter, not part of the exported OpenProof protocol
// module. Keep Boost.Asio declarations in ordinary header translation units
// to avoid GCC 16 C++ Modules ODR duplication of Asio thread-context TLS.
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <vector>

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

namespace openproof::storage::postgres {

namespace async_detail { class AsyncConnectionPool; }

class CoroutinePostgresCanonicalFinalizer;

/**
 * Validate and restore the actual Session domain object from libpq-owned
 * columns; malformed rows cannot escape as authenticated sessions.
 */
class PostgresSessionDomainAdapter final {
public:
    /**
     * @param fields Fields accompanying this event.
     * @return @c Session on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<session::Session> restore(
        const std::vector<std::optional<std::string>>& fields);
};

/**
 * Async PostgreSQL session repository, independent of the legacy blocking
 * SessionRepository SPI. The owner must outlive all in-flight awaitables.
 * Each operation consumes one monotonic queryTimeout budget across pool
 * admission, physical connection/session reset and SQL; overload does not
 * silently restart its query clock after waiting for a lease.
 */
class CoroutinePostgresSessionRepository final {
public:
    /**
     * Construct the coroutine postgres session repository from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param maxConnections Max connections.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutinePostgresSessionRepository(
        boost::asio::any_io_executor executor,
        foundation::SecretString connectionString,
        std::size_t maxConnections,
        foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    CoroutinePostgresSessionRepository(const CoroutinePostgresSessionRepository&) = delete;
    CoroutinePostgresSessionRepository& operator=(const CoroutinePostgresSessionRepository&) = delete;
    /** Release the resources held by this coroutine postgres session repository. */
    ~CoroutinePostgresSessionRepository();

    /**
     * Use asynchronously. Keep the receiver alive through completion.
     * @param token Token presented for this operation.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c Session or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    use(session::TokenDigest token, foundation::Instant now);

    /**
     * Look up the requested coroutine postgres session record. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine postgres session.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::optional<session::Session>>>
    find(session::SessionId id);

    /**
     * Add coroutine postgres session data. Keep the receiver alive through completion.
     * @param value Input @c Session.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    add(session::Session value);

    /** Credential version used to detect a concurrent password change. */
    struct PasswordFence final {
        /** Subject for this password fence. */
        identity::provider::ExternalSubject subject;
        /** Generation for this password fence. */
        foundation::Instant generation;
    };
    // Persist under the same canonical owner/password locks as native reset.
    /**
     * Add fenced asynchronously. Keep the receiver alive through completion.
     * @param value Input @c Session.
     * @param fence Fence.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    addFenced(session::Session value,PasswordFence fence);

    // One-statement, cancellation-safe replacement of a previously verified
    // active session; stale/unknown cookies must use add() instead.
    /**
     * Replace asynchronously. Keep the receiver alive through completion.
     * @param value Input @c Session.
     * @param previousId Previous ID.
     * @param previousDigest Previous digest.
     * @param now Reference time used for this decision.
     * @param fence Optional fence.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replace(session::Session value, session::SessionId previousId,
            session::TokenDigest previousDigest, foundation::Instant now,
            std::optional<PasswordFence> fence=std::nullopt);

    /**
     * Rotate asynchronously. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine postgres session.
     * @param expected Reference value for the comparison.
     * @param replacement New value to store in place of the old one.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    rotate(session::SessionId id, session::TokenDigest expected,
           session::TokenDigest replacement, foundation::Instant now);

    /**
     * Revoke coroutine postgres session data. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine postgres session.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revoke(session::SessionId id, foundation::Instant now);

    /** Identity-scoped revocation performed atomically in the native SQL
     * UPDATE. Never look up the owner in a separate suspended operation.
     * @param identity Canonical identity to which the operation applies.
     * @param id Identifier of the coroutine postgres session.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revokeOwned(identity::core::IdentityId identity, session::SessionId id,
                foundation::Instant now);

    /**
     * Revoke all asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    revokeAll(identity::core::IdentityId identity, foundation::Instant now);

    /**
     * List coroutine postgres session data. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable. A list of @c Session values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::vector<session::Session>>>
    list(identity::core::IdentityId identity);

    // Native account listing must not count an identity's inactive history
    // against its bounded ACTIVE session response.
    /**
     * List active asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return An awaitable. A list of @c Session values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::vector<session::Session>>>
    listActive(identity::core::IdentityId identity, foundation::Instant now);

    /**
     * Purge expired asynchronously. Keep the receiver alive through completion.
     * @param now Reference time used for this decision.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    purgeExpired(foundation::Instant now);

    /** @return An awaitable. The value on success, or an error describing the failure. */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    size();

private:
    friend class CoroutinePostgresCanonicalFinalizer;
    [[nodiscard]] bool permitsSharedLease(const async_detail::AsyncConnectionPool& pool,
        foundation::Duration queryTimeout) const noexcept;
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
