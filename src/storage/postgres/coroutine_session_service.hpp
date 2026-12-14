/*!
 * @file        src/storage/postgres/coroutine_session_service.hpp
 * @brief       Native first-party session lifecycle.
 *
 * @details
 * Coordinates persisted session grants, bearer validation, rotation and
 * revocation.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// Transitional coroutine application service, deliberately outside the
// protocol's portable C++ modules. Never call legacy blocking PostgreSQL
// repositories from an Asio worker.
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#include "coroutine_session_authenticator.hpp"

import openproof.authentication;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.session;

namespace openproof::storage::postgres {

/** @brief Move-only first-party session grant with an owned bearer secret. */
class CoroutineSessionGrant final {
public:
    /**
     * Construct the coroutine session grant from the supplied values.
     * @param id Identifier of the coroutine session grant.
     * @param bearer Bearer.
     */
    CoroutineSessionGrant(session::SessionId id,
                          foundation::SecretString bearer);
    CoroutineSessionGrant(const CoroutineSessionGrant&) = delete;
    CoroutineSessionGrant& operator=(const CoroutineSessionGrant&) = delete;
    /** Transfer state from the source object. */
    CoroutineSessionGrant(CoroutineSessionGrant&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    CoroutineSessionGrant& operator=(CoroutineSessionGrant&&) noexcept = default;

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const session::SessionId& id() const noexcept;
    /** @return A reference to the token. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& token() const noexcept;
    /** Transfers the persisted bearer exactly once into the native HTTP
     * grant without cloning secret bytes into another allocation.
     * @return Take token associated with this coroutine session grant.
     */
    [[nodiscard]] foundation::SecretString takeToken() && noexcept;

private:
    session::SessionId m_id;
    foundation::SecretString m_bearer;
};

/**
 * @brief Nonblocking first-party session service backed by the native libpq
 * coroutine repository. Mirrors the security-relevant legacy SessionService
 * behavior, without implementing the delegated OAuth fallback.
 *
 * Repository, clock and this service must outlive every outstanding coroutine.
 */
class CoroutinePostgresSessionService final : public session::CoroutineReplacingSessionIssuer {
public:
    /**
     * Initialize the coroutine postgres session service with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param policy Rules governing this operation.
     */
    CoroutinePostgresSessionService(
        CoroutinePostgresSessionRepository& repository,
        const foundation::ClockSource& clock,
        foundation::SecretString key,
        session::SessionPolicy policy);
    CoroutinePostgresSessionService(const CoroutinePostgresSessionService&) = delete;
    CoroutinePostgresSessionService& operator=(const CoroutinePostgresSessionService&) = delete;
    CoroutinePostgresSessionService(CoroutinePostgresSessionService&&) = delete;
    CoroutinePostgresSessionService& operator=(CoroutinePostgresSessionService&&) = delete;

    /** @brief Persists a verified session before transferring its bearer to HTTP.
     * @param verification Verification. Keep this reference valid through completion.
     * @param client Client context associated with the request.
     * @return An awaitable yielding @c CoroutineIssuedSession or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<session::CoroutineIssuedSession>>
    issueAsync(const authentication::VerifiedAuthentication& verification,
               identity::provider::ClientContext client) override;

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<session::CoroutineIssuedSession>>
    issueReplacingAsync(const authentication::VerifiedAuthentication& verification,
                        identity::provider::ClientContext client,
                        std::optional<foundation::SecretString> previousToken) override;

    /**
     * Issue coroutine postgres session data. Keep the receiver alive through completion.
     * @param verification Verification. Keep this reference valid through completion.
     * @param client Client context associated with the request. Keep this reference valid through completion.
     * @return An awaitable yielding @c CoroutineSessionGrant or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<CoroutineSessionGrant>>
    issue(const authentication::VerifiedAuthentication& verification,
          const identity::provider::ClientContext& client);

    /**
     * Issue replacing asynchronously. Keep the receiver alive through completion.
     * @param verification Verification. Keep this reference valid through completion.
     * @param client Client context associated with the request. Keep this reference valid through completion.
     * @param previousToken Previous token.
     * @return An awaitable yielding @c CoroutineSessionGrant or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<CoroutineSessionGrant>>
    issueReplacing(const authentication::VerifiedAuthentication& verification,
                   const identity::provider::ClientContext& client,
                   const foundation::SecretString* previousToken);

    /** @brief Validates an owned first-party bearer against the live repository.
     * @param bearer Bearer.
     * @return An awaitable yielding @c Session or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    authenticate(foundation::SecretString bearer);

    /** @brief Rotates a live bearer using its keyed digest, not its raw bytes in SQL.
     * @param bearer Bearer.
     * @return An awaitable yielding @c CoroutineSessionGrant or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<CoroutineSessionGrant>>
    rotate(foundation::SecretString bearer);

    /** @brief Revokes a session by ID; callers enforce the appropriate authorization.
     * @param id Identifier of the coroutine postgres session.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revoke(session::SessionId id);

    /**
     * Revoke all asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    revokeAll(identity::core::IdentityId identity);

    /**
     * List coroutine postgres session data. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable. A list of @c Session values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<session::Session>>>
    list(identity::core::IdentityId identity);

    /** @brief Atomically revokes only a session owned by the supplied identity.
     * @param identity Canonical identity to which the operation applies.
     * @param id Identifier of the coroutine postgres session.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revokeOwned(identity::core::IdentityId identity, session::SessionId id);

private:
    CoroutinePostgresSessionRepository* m_repository;
    const foundation::ClockSource* m_clock;
    foundation::SecretString m_key;
    session::SessionPolicy m_policy;
    CoroutineSessionAuthenticator m_authenticator;
};

} // namespace openproof::storage::postgres
