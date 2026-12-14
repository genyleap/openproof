/*!
 * @file        src/storage/postgres/async_session.hpp
 * @brief       Native session SQL.
 *
 * @details
 * Provides asynchronous session row operations and decoding.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include "async_connection.hpp"
#include <boost/asio/awaitable.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace openproof::storage::postgres::async_detail {

// Native async implementation of the session token SQL critical section.
// The caller owns an exclusive AsyncConnectionPool::Lease throughout each call;
// there is no sync compatibility wait, borrowed PGresult, or thread offload.
// Domain-level Session::restore and AuthenticationService wiring remain
// separate pending migrations. Only approved fixed table identifiers exist.

/** PostgreSQL queries and updates used by the native session path. */
class AsyncSessionSql final {
public:
    /** Logical table selected by this storage operation. */
    enum class Table { Production, TemporaryTest };
    /**
     * Construct the asynchronous session SQL from the supplied values.
     * @param table Table selected for this operation.
     */
    explicit AsyncSessionSql(Table table = Table::Production) noexcept : m_table(table) {}

    /** Session fields type used by the asynchronous session SQL interface. */
    using SessionFields = std::vector<std::optional<std::string>>;

    // Strict, owned row representation at the storage-to-domain boundary.
    // A future coroutine repository converts this into session::Session only
    // after shape, enum values, timestamps and digest have been validated.
    /** Session state read at one point in time for subsequent evaluation. */
    struct SessionSnapshot final {
        /** ID for this session snapshot. */
        std::string id;
        /** Identity ID for this session snapshot. */
        std::string identityId;
        /** Provider for this session snapshot. */
        std::string provider;
        /** Token digest hex for this session snapshot. */
        std::string tokenDigestHex;
        /** Assurance for this session snapshot. */
        unsigned int assurance{};
        /** Factors for this session snapshot. */
        unsigned int factors{};
        /** Phishing resistant for this session snapshot. */
        bool phishingResistant{};
        /** State for this session snapshot. */
        unsigned int state{};
        /** Authenticated at ms for this session snapshot. */
        std::int64_t authenticatedAtMs{};
        /** Issued at ms for this session snapshot. */
        std::int64_t issuedAtMs{};
        /** Last seen at ms for this session snapshot. */
        std::int64_t lastSeenAtMs{};
        /** Absolute expires at ms for this session snapshot. */
        std::int64_t absoluteExpiresAtMs{};
        /** Idle timeout ms for this session snapshot. */
        std::int64_t idleTimeoutMs{};
        /** Revoked at ms for this session snapshot. */
        std::optional<std::int64_t> revokedAtMs;
        /** User agent for this session snapshot. */
        std::optional<std::string> userAgent;
        /** Remote address for this session snapshot. */
        std::optional<std::string> remoteAddress;
    };
    /**
     * @param fields Fields accompanying this event.
     * @return The resulting @c SessionSnapshot.
     */
    [[nodiscard]] static SessionSnapshot decodeRow(const SessionFields& fields);

    /** Values required to persist a newly issued session. */
    struct NewSession final {
        /** ID for this new session. */
        std::string id;
        /** Identity ID for this new session. */
        std::string identityId;
        /** Provider for this new session. */
        std::string provider;
        /** Token digest hex for this new session. */
        std::string tokenDigestHex;
        /** Assurance for this new session. */
        unsigned int assurance{};
        /** Factors for this new session. */
        unsigned int factors{};
        /** Phishing resistant for this new session. */
        bool phishingResistant{};
        /** Authenticated at ms for this new session. */
        std::int64_t authenticatedAtMs{};
        /** Issued at ms for this new session. */
        std::int64_t issuedAtMs{};
        /** Last seen at ms for this new session. */
        std::int64_t lastSeenAtMs{};
        /** Absolute expires at ms for this new session. */
        std::int64_t absoluteExpiresAtMs{};
        /** Idle timeout ms for this new session. */
        std::int64_t idleTimeoutMs{};
        /** User agent for this new session. */
        std::optional<std::string> userAgent;
        /** Remote address for this new session. */
        std::optional<std::string> remoteAddress;
    };

    // Persist a new active session with the same 16-column contract as the
    // existing sync repository, without storing the raw bearer secret.
    /**
     * Add asynchronous session SQL data. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param session Session.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable for completion.
     */
    [[nodiscard]] boost::asio::awaitable<void> add(
        AsyncConnection& connection, NewSession session,
        std::chrono::milliseconds deadline);

    // One PostgreSQL statement atomically revokes the expected active prior
    // session and inserts its replacement. A missing, rotated or expired prior
    // returns false and never persists the new bearer. No explicit transaction
    // crosses a coroutine suspension; libpq cancellation cannot expose a
    // partially issued/revoked pair. A stale cookie is handled by the service
    // as a separate initial issuance, not by this method.
    /**
     * Replace asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param session Session.
     * @param priorId Prior ID.
     * @param priorDigestHex Prior digest hex.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable yielding true when the replacement was applied.
     */
    [[nodiscard]] boost::asio::awaitable<bool> replace(
        AsyncConnection& connection, NewSession session,
        std::string priorId, std::string priorDigestHex,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // Atomic update+return; nullopt means unknown, revoked or expired.
    /**
     * Use token asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param digestHex Digest hex.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. The use token when available, otherwise an empty optional.
     */
    [[nodiscard]] boost::asio::awaitable<std::optional<SessionFields>> useToken(
        AsyncConnection& connection, std::string digestHex,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // Changes a token digest only if the expected previous digest still owns
    // an active unexpired session. False is the generic denied/replayed result.
    /**
     * Rotate token asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param sessionId Identifier of the session being addressed.
     * @param oldDigestHex Old digest hex.
     * @param newDigestHex New digest hex.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable yielding true when the token was rotated.
     */
    [[nodiscard]] boost::asio::awaitable<bool> rotateToken(
        AsyncConnection& connection, std::string sessionId,
        std::string oldDigestHex, std::string newDigestHex,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    /** Selects the revoke status used by asynchronous session SQL. */
    enum class RevokeStatus { Revoked, AlreadyRevoked, NotFound, Expired };

    // Idempotent revocation, retaining the legacy distinction between an
    // unknown session, an already-revoked session and an expired session.
    /**
     * Revoke asynchronous session SQL data. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param sessionId Identifier of the session being addressed.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. The resulting @c RevokeStatus.
     */
    [[nodiscard]] boost::asio::awaitable<RevokeStatus> revoke(
        AsyncConnection& connection, std::string sessionId,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // The owner predicate is part of the UPDATE itself, not a preliminary
    // SELECT followed by an unrestricted revocation. A denied or wrong-owner
    // request never modifies the row, even if concurrent changes occur.
    // A follow-up SELECT (if necessary) is also owner-scoped and only
    // distinguishes AlreadyRevoked from Expired/NotFound.
    /**
     * Revoke owned asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param identityId Internal identifier of the subject.
     * @param sessionId Identifier of the session being addressed.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. The resulting @c RevokeStatus.
     */
    [[nodiscard]] boost::asio::awaitable<RevokeStatus> revokeOwned(
        AsyncConnection& connection, std::string identityId,
        std::string sessionId, std::int64_t nowMilliseconds,
        std::chrono::milliseconds deadline);

    // Atomically revoke all still-active sessions for an identity. No caller
    // can observe a partially revoked batch; result is the affected count.
    /**
     * Revoke all asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param identityId Internal identifier of the subject.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. Number of affected entries.
     */
    [[nodiscard]] boost::asio::awaitable<std::size_t> revokeAll(
        AsyncConnection& connection, std::string identityId,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // A direct lookup must not renew last-seen or mark an expired row active.
    /**
     * Look up the requested asynchronous session SQL record. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param sessionId Identifier of the session being addressed.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. The find when available, otherwise an empty optional.
     */
    [[nodiscard]] boost::asio::awaitable<std::optional<SessionFields>> find(
        AsyncConnection& connection, std::string sessionId,
        std::chrono::milliseconds deadline);

    // Bound identity-scoped listing *inside* PostgreSQL: never fetch an
    // unbounded result into a coroutine, or silently return a truncated list.
    // A full pagination contract is required before deployment to identities
    // with more than this many historical sessions.
    /** K maximum listed sessions for this asynchronous session SQL. */
    static constexpr std::size_t kMaximumListedSessions = 256U;
    /**
     * List asynchronous session SQL data. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param identityId Internal identifier of the subject.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. A snapshot of matching entries.
     */
    [[nodiscard]] boost::asio::awaitable<std::vector<SessionFields>> list(
        AsyncConnection& connection, std::string identityId,
        std::chrono::milliseconds deadline);

    // The account API enumerates ACTIVE, unexpired sessions, not historical
    // revoked/expired rows. Filter in SQL BEFORE the 256+1 cardinality bound:
    // years of revoked sessions must not lock an identity out of its active
    // session list. Preserve the all-state list() for audit/legacy callers.
    /**
     * List active asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param identityId Internal identifier of the subject.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. A snapshot of the active entries.
     */
    [[nodiscard]] boost::asio::awaitable<std::vector<SessionFields>> listActive(
        AsyncConnection& connection, std::string identityId,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    /**
     * Purge expired asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param nowMilliseconds Now milliseconds.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. Number of expired records removed.
     */
    [[nodiscard]] boost::asio::awaitable<std::size_t> purgeExpired(
        AsyncConnection& connection, std::int64_t nowMilliseconds,
        std::chrono::milliseconds deadline);

    /**
     * Size asynchronously. Keep the receiver alive through completion.
     * @param connection Database connection used by the operation. Keep this reference valid through completion.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable. Number of matching entries.
     */
    [[nodiscard]] boost::asio::awaitable<std::size_t> size(
        AsyncConnection& connection, std::chrono::milliseconds deadline);

private:
    Table m_table;
};
} // namespace openproof::storage::postgres::async_detail
