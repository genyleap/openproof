/*!
 * @file        src/session/repository.cppm
 * @brief       Session persistence boundary.
 *
 * @details
 * Defines storage operations for first-party session lifecycle.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

export module openproof.session:repository;

import openproof.foundation;
import openproof.identity.core;

import :model;

export namespace openproof::session {

/**
 * @brief Atomic persistence contract for revocable sessions.
 *
 * Token lookup and last-seen update are one operation. Rotation invalidates the
 * old digest and installs the new one under the same lock/transaction.
 */
class SessionRepository {
public:
    SessionRepository(const SessionRepository&) = delete;
    SessionRepository& operator=(const SessionRepository&) = delete;
    SessionRepository(SessionRepository&&) = delete;
    SessionRepository& operator=(SessionRepository&&) = delete;
    /** Release the resources held by this session repository. */
    virtual ~SessionRepository() = default;

    /**
     * Add session data.
     * @param session Session.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(Session session) = 0;
    /**
     * @param token Token presented for this operation.
     * @param now Reference time used for this decision.
     * @return @c Session on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<Session>
    use(const TokenDigest& token, foundation::Instant now) = 0;
    /**
     * @param id Identifier of the session.
     * @param expected Reference value for the comparison.
     * @param replacement New value to store in place of the old one.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status
    rotate(const SessionId& id, const TokenDigest& expected, TokenDigest replacement, foundation::Instant now) = 0;
    /**
     * Revoke session data.
     * @param id Identifier of the session.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status revoke(const SessionId& id, foundation::Instant now) = 0;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return The value on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::size_t>
    revokeAll(const identity::core::IdentityId& identity, foundation::Instant now) = 0;
    /**
     * Look up the requested session record.
     * @param id Identifier of the session.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<Session>> find(const SessionId& id) const = 0;
    /**
     * List session data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c Session values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<Session>>
    list(const identity::core::IdentityId& identity) const = 0;
    /**
     * @param now Reference time used for this decision.
     * @return Number of expired records removed.
     */
    [[nodiscard]] virtual std::size_t purgeExpired(foundation::Instant now) = 0;
    /** @return Number of elements currently stored. */
    [[nodiscard]] virtual std::size_t size() const = 0;

protected:
    /** Construct the session repository in its initial state. */
    SessionRepository() = default;
};

/** Keeps session records in memory for the lifetime of this instance. */
class InMemorySessionRepository final : public SessionRepository {
public:
    /**
     * Add in memory session data.
     * @param session Session.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(Session session) override;
    /**
     * @param token Token presented for this operation.
     * @param now Reference time used for this decision.
     * @return @c Session on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Session>
    use(const TokenDigest& token, foundation::Instant now) override;
    /**
     * @param id Identifier of the in memory session.
     * @param expected Reference value for the comparison.
     * @param replacement New value to store in place of the old one.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status
    rotate(const SessionId& id, const TokenDigest& expected, TokenDigest replacement, foundation::Instant now) override;
    /**
     * Revoke in memory session data.
     * @param id Identifier of the in memory session.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(const SessionId& id, foundation::Instant now) override;
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param now Reference time used for this decision.
     * @return The value on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::size_t>
    revokeAll(const identity::core::IdentityId& identity, foundation::Instant now) override;
    /**
     * Look up the requested in memory session record.
     * @param id Identifier of the in memory session.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<Session>>
    find(const SessionId& id) const override;
    /**
     * List in memory session data.
     * @param identity Canonical identity to which the operation applies.
     * @return A list of @c Session values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Session>>
    list(const identity::core::IdentityId& identity) const override;
    /**
     * @param now Reference time used for this decision.
     * @return Number of expired records removed.
     */
    [[nodiscard]] std::size_t purgeExpired(foundation::Instant now) override;
    /** @return Number of elements currently stored. */
    [[nodiscard]] std::size_t size() const override;

private:
    mutable std::mutex m_mutex;
    std::map<SessionId, Session> m_sessions;
    std::map<TokenDigest, SessionId> m_tokens;
};

}
