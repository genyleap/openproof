/*!
 * @file        src/storage/postgres/coroutine_session_authority.cppm
 * @brief       Native PostgreSQL first-party session authority.
 *
 * @details
 * Owns persisted session verification and the complete gateway access transaction.
 *
 * @author      Kambiz Asadzadeh
 * @since       23 Dec 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

export module openproof.storage.postgres.session_authority;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;
import openproof.storage.postgres.async_detail;

export namespace openproof::storage::postgres {

class GatewaySessionAuthority;

/**
 * Validate and restore the actual Session domain object from libpq-owned
 * columns; malformed rows cannot escape as authenticated sessions.
 */
class PostgresSessionDomainAdapter final {
public:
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
    CoroutinePostgresSessionRepository(
        boost::asio::any_io_executor executor,
        foundation::SecretString connectionString,
        std::size_t maxConnections,
        foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    CoroutinePostgresSessionRepository(const CoroutinePostgresSessionRepository&) = delete;
    CoroutinePostgresSessionRepository& operator=(const CoroutinePostgresSessionRepository&) = delete;
    ~CoroutinePostgresSessionRepository();

    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    use(session::TokenDigest token, foundation::Instant now);

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::optional<session::Session>>>
    find(session::SessionId id);

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    add(session::Session value);

    struct PasswordFence final {
        identity::provider::ExternalSubject subject;
        foundation::Instant generation;
    };
    // Persist under the same canonical owner/password locks as native reset.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    addFenced(session::Session value,PasswordFence fence);

    // One-statement, cancellation-safe replacement of a previously verified
    // active session; stale/unknown cookies must use add() instead.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replace(session::Session value, session::SessionId previousId,
            session::TokenDigest previousDigest, foundation::Instant now,
            std::optional<PasswordFence> fence=std::nullopt);

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    rotate(session::SessionId id, session::TokenDigest expected,
           session::TokenDigest replacement, foundation::Instant now);

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revoke(session::SessionId id, foundation::Instant now);

    /** Identity-scoped revocation performed atomically in the native SQL
     * UPDATE. Never look up the owner in a separate suspended operation.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revokeOwned(identity::core::IdentityId identity, session::SessionId id,
                foundation::Instant now);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    revokeAll(identity::core::IdentityId identity, foundation::Instant now);

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::vector<session::Session>>>
    list(identity::core::IdentityId identity);

    // Native account listing must not count an identity's inactive history
    // against its bounded ACTIVE session response.
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::vector<session::Session>>>
    listActive(identity::core::IdentityId identity, foundation::Instant now);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    purgeExpired(foundation::Instant now);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    size();

private:
    friend class GatewaySessionAuthority;
    [[nodiscard]] bool permitsSharedLease(const async_detail::AsyncConnectionPool& pool,
        foundation::Duration queryTimeout) const noexcept;
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

/** @brief Native first-party bearer verification backed by PostgreSQL.
 * @note Repository, clock and authenticator must outlive pending awaitables.
 * @warning Never send raw bearers or HMAC keys to SQL or client errors.
 */
class CoroutineSessionAuthenticator final : private session::SessionVerificationSource {
public:
    /** @brief Binds repository and clock and takes ownership of the HMAC key.
     * @throws std::invalid_argument The key contains fewer than 32 bytes.
     */
    CoroutineSessionAuthenticator(
        CoroutinePostgresSessionRepository& repository,
        const foundation::ClockSource& clock,
        foundation::SecretString sessionKey);
    CoroutineSessionAuthenticator(const CoroutineSessionAuthenticator&) = delete;
    CoroutineSessionAuthenticator& operator=(const CoroutineSessionAuthenticator&) = delete;
    CoroutineSessionAuthenticator(CoroutineSessionAuthenticator&&) = delete;
    CoroutineSessionAuthenticator& operator=(CoroutineSessionAuthenticator&&) = delete;

    /** @brief Fingerprints a bearer before suspension and validates its live session.
     * @param bearer Owned secret, destroyed before asynchronous SQL lookup.
     * @return Validated domain session or typed authentication, crypto or storage error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    authenticate(foundation::SecretString bearer) const;

    /** Preserve the authoritative first-party verification boundary for
     * native policy callers. No raw bearer is retained across suspension.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::AuthenticatedSession>>
    verifyAsync(foundation::SecretString bearer) const;

private:
    friend class GatewaySessionAuthority;
    [[nodiscard]] foundation::Result<session::TokenDigest>
    fingerprintForGateway(const foundation::SecretString& bearer) const;
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::AuthenticatedSession>>
    verifyOnLease(async_detail::AsyncConnection& connection, session::TokenDigest digest,
                  foundation::Instant now, std::chrono::milliseconds timeout) const;
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::AuthenticatedSession>>
    wrapVerified(boost::asio::awaitable<foundation::Result<session::Session>> pending) const;

    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    authorizeDigest(session::TokenDigest digest,
                    foundation::Instant now) const;

    CoroutinePostgresSessionRepository* m_repository;
    const foundation::ClockSource* m_clock;
    foundation::SecretString m_key;
};

/** @brief Complete first-party and delegated gateway verification on one exclusive lease.
 * @details The caller supplies the trusted configured pool and tenant; raw bearers
 * are consumed before suspension. The repository identity and deadline policy
 * must match, and delegated lookup is permitted only after authentication rejection.
 * No digest, borrowed connection or unverified session entrypoint is exported.
 */
class GatewaySessionAuthority final {
public:
    using ProtectedCredential = std::pair<session::AuthenticatedSession,
        std::optional<session::DelegatedAccess>>;
    [[nodiscard]] static boost::asio::awaitable<foundation::Result<ProtectedCredential>>
    verifyProtectedAccessAsync(const CoroutineSessionAuthenticator& verifier,
        async_detail::AsyncConnectionPool& pool, identity::core::OrganizationId tenant,
        foundation::Duration queryTimeout, foundation::SecretString credential,
        const foundation::SecretString& delegatedKey, const foundation::ClockSource& clock);

private:
    [[nodiscard]] static boost::asio::awaitable<foundation::Result<ProtectedCredential>>
    verifyProtectedDigestsAsync(const CoroutineSessionAuthenticator& verifier,
        async_detail::AsyncConnectionPool& pool, identity::core::OrganizationId tenant,
        foundation::Duration queryTimeout, foundation::Result<session::TokenDigest> sessionDigest,
        foundation::Result<std::string> delegatedDigest, foundation::Instant now,
        const foundation::ClockSource& clock);
};

} // namespace openproof::storage::postgres
