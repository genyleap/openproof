/*!
 * @file        src/storage/postgres/coroutine_session_authenticator.hpp
 * @brief       Native bearer authentication boundary.
 *
 * @details
 * Fingerprints first-party bearer secrets before asynchronous session
 * validation.
 *
 * @author      OpenProof contributors
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

#pragma once

// Native asynchronous bearer-to-session boundary. No raw bearer or HMAC key
// enters libpq, structured error messages, or public protocol serialization.
// The caller must keep repository, clock and this authenticator alive until
// every awaitable returned by authenticate() has completed.
#include <chrono>
#include "coroutine_session_repository.hpp"

namespace openproof::storage::postgres {
namespace async_detail { class AsyncConnection; }
class CoroutinePostgresCanonicalFinalizer;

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
    friend class CoroutinePostgresCanonicalFinalizer;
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

} // namespace openproof::storage::postgres
