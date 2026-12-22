/*!
 * @file        src/storage/postgres/async_session.cppm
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

module;
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

export module openproof.storage.postgres.async_detail:session;

import :connection;

export namespace openproof::storage::postgres::async_detail {

// Native async implementation of the session token SQL critical section.
// The caller owns an exclusive AsyncConnectionPool::Lease throughout each call;
// there is no sync compatibility wait, borrowed PGresult, or thread offload.
// Domain-level Session::restore and AuthenticationService wiring remain
// separate pending migrations. Only approved fixed table identifiers exist.

class AsyncSessionSql final {
public:
    enum class Table { Production, TemporaryTest };
    explicit AsyncSessionSql(Table table = Table::Production) noexcept : m_table(table) {}

    using SessionFields = std::vector<std::optional<std::string>>;

    // Strict, owned row representation at the storage-to-domain boundary.
    // A future coroutine repository converts this into session::Session only
    // after shape, enum values, timestamps and digest have been validated.
    struct SessionSnapshot final {
        std::string id;
        std::string identityId;
        std::string provider;
        std::string tokenDigestHex;
        unsigned int assurance{};
        unsigned int factors{};
        bool phishingResistant{};
        unsigned int state{};
        std::int64_t authenticatedAtMs{};
        std::int64_t issuedAtMs{};
        std::int64_t lastSeenAtMs{};
        std::int64_t absoluteExpiresAtMs{};
        std::int64_t idleTimeoutMs{};
        std::optional<std::int64_t> revokedAtMs;
        std::optional<std::string> userAgent;
        std::optional<std::string> remoteAddress;
    };
    [[nodiscard]] static SessionSnapshot decodeRow(const SessionFields& fields);

    struct NewSession final {
        std::string id;
        std::string identityId;
        std::string provider;
        std::string tokenDigestHex;
        unsigned int assurance{};
        unsigned int factors{};
        bool phishingResistant{};
        std::int64_t authenticatedAtMs{};
        std::int64_t issuedAtMs{};
        std::int64_t lastSeenAtMs{};
        std::int64_t absoluteExpiresAtMs{};
        std::int64_t idleTimeoutMs{};
        std::optional<std::string> userAgent;
        std::optional<std::string> remoteAddress;
    };

    // Persist a new active session with the same 16-column contract as the
    // existing sync repository, without storing the raw bearer secret.
    [[nodiscard]] boost::asio::awaitable<void> add(
        AsyncConnection& connection, NewSession session,
        std::chrono::milliseconds deadline);

    // One PostgreSQL statement atomically revokes the expected active prior
    // session and inserts its replacement. A missing, rotated or expired prior
    // returns false and never persists the new bearer. No explicit transaction
    // crosses a coroutine suspension; libpq cancellation cannot expose a
    // partially issued/revoked pair. A stale cookie is handled by the service
    // as a separate initial issuance, not by this method.
    [[nodiscard]] boost::asio::awaitable<bool> replace(
        AsyncConnection& connection, NewSession session,
        std::string priorId, std::string priorDigestHex,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // Atomic update+return; nullopt means unknown, revoked or expired.
    [[nodiscard]] boost::asio::awaitable<std::optional<SessionFields>> useToken(
        AsyncConnection& connection, std::string digestHex,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // Changes a token digest only if the expected previous digest still owns
    // an active unexpired session. False is the generic denied/replayed result.
    [[nodiscard]] boost::asio::awaitable<bool> rotateToken(
        AsyncConnection& connection, std::string sessionId,
        std::string oldDigestHex, std::string newDigestHex,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    enum class RevokeStatus { Revoked, AlreadyRevoked, NotFound, Expired };

    // Idempotent revocation, retaining the legacy distinction between an
    // unknown session, an already-revoked session and an expired session.
    [[nodiscard]] boost::asio::awaitable<RevokeStatus> revoke(
        AsyncConnection& connection, std::string sessionId,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // The owner predicate is part of the UPDATE itself, not a preliminary
    // SELECT followed by an unrestricted revocation. A denied or wrong-owner
    // request never modifies the row, even if concurrent changes occur.
    // A follow-up SELECT (if necessary) is also owner-scoped and only
    // distinguishes AlreadyRevoked from Expired/NotFound.
    [[nodiscard]] boost::asio::awaitable<RevokeStatus> revokeOwned(
        AsyncConnection& connection, std::string identityId,
        std::string sessionId, std::int64_t nowMilliseconds,
        std::chrono::milliseconds deadline);

    // Atomically revoke all still-active sessions for an identity. No caller
    // can observe a partially revoked batch; result is the affected count.
    [[nodiscard]] boost::asio::awaitable<std::size_t> revokeAll(
        AsyncConnection& connection, std::string identityId,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    // A direct lookup must not renew last-seen or mark an expired row active.
    [[nodiscard]] boost::asio::awaitable<std::optional<SessionFields>> find(
        AsyncConnection& connection, std::string sessionId,
        std::chrono::milliseconds deadline);

    // Bound identity-scoped listing *inside* PostgreSQL: never fetch an
    // unbounded result into a coroutine, or silently return a truncated list.
    // A full pagination contract is required before deployment to identities
    // with more than this many historical sessions.
    static constexpr std::size_t kMaximumListedSessions = 256U;
    [[nodiscard]] boost::asio::awaitable<std::vector<SessionFields>> list(
        AsyncConnection& connection, std::string identityId,
        std::chrono::milliseconds deadline);

    // The account API enumerates ACTIVE, unexpired sessions, not historical
    // revoked/expired rows. Filter in SQL BEFORE the 256+1 cardinality bound:
    // years of revoked sessions must not lock an identity out of its active
    // session list. Preserve the all-state list() for audit/legacy callers.
    [[nodiscard]] boost::asio::awaitable<std::vector<SessionFields>> listActive(
        AsyncConnection& connection, std::string identityId,
        std::int64_t nowMilliseconds, std::chrono::milliseconds deadline);

    [[nodiscard]] boost::asio::awaitable<std::size_t> purgeExpired(
        AsyncConnection& connection, std::int64_t nowMilliseconds,
        std::chrono::milliseconds deadline);

    [[nodiscard]] boost::asio::awaitable<std::size_t> size(
        AsyncConnection& connection, std::chrono::milliseconds deadline);

private:
    Table m_table;
};
} // namespace openproof::storage::postgres::async_detail
