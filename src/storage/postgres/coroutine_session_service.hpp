/*!
 * @file        src/storage/postgres/coroutine_session_service.hpp
 * @brief       Native first-party session lifecycle.
 *
 * @details
 * Coordinates persisted session grants, bearer validation, rotation and
 * revocation.
 *
 * @author      OpenProof contributors
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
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
    CoroutineSessionGrant(session::SessionId id,
                          foundation::SecretString bearer);
    CoroutineSessionGrant(const CoroutineSessionGrant&) = delete;
    CoroutineSessionGrant& operator=(const CoroutineSessionGrant&) = delete;
    CoroutineSessionGrant(CoroutineSessionGrant&&) noexcept = default;
    CoroutineSessionGrant& operator=(CoroutineSessionGrant&&) noexcept = default;

    [[nodiscard]] const session::SessionId& id() const noexcept;
    [[nodiscard]] const foundation::SecretString& token() const noexcept;
    /** Transfers the persisted bearer exactly once into the native HTTP
     * grant without cloning secret bytes into another allocation. */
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
    CoroutinePostgresSessionService(
        CoroutinePostgresSessionRepository& repository,
        const foundation::ClockSource& clock,
        foundation::SecretString key,
        session::SessionPolicy policy);
    CoroutinePostgresSessionService(const CoroutinePostgresSessionService&) = delete;
    CoroutinePostgresSessionService& operator=(const CoroutinePostgresSessionService&) = delete;
    CoroutinePostgresSessionService(CoroutinePostgresSessionService&&) = delete;
    CoroutinePostgresSessionService& operator=(CoroutinePostgresSessionService&&) = delete;

    /** @brief Persists a verified session before transferring its bearer to HTTP. */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<session::CoroutineIssuedSession>>
    issueAsync(const authentication::VerifiedAuthentication& verification,
               identity::provider::ClientContext client) override;

    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<session::CoroutineIssuedSession>>
    issueReplacingAsync(const authentication::VerifiedAuthentication& verification,
                        identity::provider::ClientContext client,
                        std::optional<foundation::SecretString> previousToken) override;

    [[nodiscard]] boost::asio::awaitable<foundation::Result<CoroutineSessionGrant>>
    issue(const authentication::VerifiedAuthentication& verification,
          const identity::provider::ClientContext& client);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<CoroutineSessionGrant>>
    issueReplacing(const authentication::VerifiedAuthentication& verification,
                   const identity::provider::ClientContext& client,
                   const foundation::SecretString* previousToken);

    /** @brief Validates an owned first-party bearer against the live repository. */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<session::Session>>
    authenticate(foundation::SecretString bearer);

    /** @brief Rotates a live bearer using its keyed digest, not its raw bytes in SQL. */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<CoroutineSessionGrant>>
    rotate(foundation::SecretString bearer);

    /** @brief Revokes a session by ID; callers enforce the appropriate authorization. */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revoke(session::SessionId id);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    revokeAll(identity::core::IdentityId identity);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<session::Session>>>
    list(identity::core::IdentityId identity);

    /** @brief Atomically revokes only a session owned by the supplied identity. */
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
