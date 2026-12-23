/*!
 * @file        src/storage/postgres/coroutine_session_authenticator.cpp
 * @brief       Native bearer authentication boundary (implementation).
 *
 * @details
 * Fingerprints first-party bearer secrets before asynchronous session
 * validation.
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
#include <stdexcept>
#include <string>
#include <utility>

// Keep transitive standard/Asio includes before C++ module imports.
module openproof.storage.postgres.session_authority;

import openproof.storage.postgres.async_detail;

import openproof.foundation;
import openproof.security;
import openproof.session;

namespace openproof::storage::postgres {

namespace asio = boost::asio;

namespace {

asio::awaitable<foundation::Result<session::Session>> rejectBearer()
{
    co_return foundation::fail(
        foundation::ErrorCode::AuthenticationFailed,
        "The session token is invalid.");
}

asio::awaitable<foundation::Result<session::Session>> rejectCryptoFailure()
{
    // A crypto-provider failure is not evidence that a bearer was invalid.
    // It is an internal service failure, not an authentication decision.
    co_return foundation::fail(
        foundation::ErrorCode::Internal,
        "The session fingerprint could not be calculated.");
}
} // namespace

CoroutineSessionAuthenticator::CoroutineSessionAuthenticator(
    CoroutinePostgresSessionRepository& repository,
    const foundation::ClockSource& clock,
    foundation::SecretString sessionKey)
    : m_repository(&repository),
      m_clock(&clock),
      m_key(std::move(sessionKey))
{
    // Same minimum key strength required by session::SessionKey::create().
    if (m_key.expose().size() < 32U) {
        throw std::invalid_argument{"A session key must contain at least 32 bytes"};
    }
}

asio::awaitable<foundation::Result<session::Session>>
CoroutineSessionAuthenticator::authenticate(foundation::SecretString bearer) const
{
    if (bearer.empty()) {
        return rejectBearer();
    }

    // The synchronous cryptographic calculation intentionally runs before
    // entering the coroutine. The raw bearer never survives an I/O suspend.
    const auto fingerprint = security::hmacSha256(m_key, bearer.expose());
    if (!fingerprint) {
        return rejectCryptoFailure();
    }
    return authorizeDigest(session::TokenDigest{fingerprint.value()},
                           m_clock->now());
}

foundation::Result<session::TokenDigest>
CoroutineSessionAuthenticator::fingerprintForGateway(const foundation::SecretString& bearer) const
{
    if (bearer.empty()) return foundation::fail(foundation::ErrorCode::AuthenticationFailed);
    const auto fingerprint=security::hmacSha256(m_key,bearer.expose());
    if (!fingerprint) return foundation::fail(foundation::ErrorCode::Internal);
    return session::TokenDigest{fingerprint.value()};
}

asio::awaitable<foundation::Result<session::AuthenticatedSession>>
CoroutineSessionAuthenticator::verifyOnLease(async_detail::AsyncConnection& connection,
    session::TokenDigest digest, foundation::Instant now, std::chrono::milliseconds timeout) const
{
    try {
        async_detail::AsyncSessionSql sql;
        auto fields=co_await sql.useToken(connection,foundation::toHex(digest.bytes()),
            now.time_since_epoch().count(),timeout);
        if (!fields) co_return foundation::fail(foundation::ErrorCode::AuthenticationFailed,
            "The session token is unknown, revoked or expired.");
        auto restored=PostgresSessionDomainAdapter::restore(*fields);
        if (!restored) co_return foundation::fail(restored.error());
        co_return acceptVerifiedSession(std::move(restored).value(),m_clock->now());
    } catch (const std::exception&) {
        co_return foundation::fail(foundation::ErrorCode::Unavailable,
            "The session database is unavailable.");
    }
}

asio::awaitable<foundation::Result<session::AuthenticatedSession>>
CoroutineSessionAuthenticator::verifyAsync(foundation::SecretString bearer) const
{
    // authenticate() performs the HMAC synchronously and returns an
    // awaitable containing only the digest; this wrapper is not a coroutine.
    return wrapVerified(authenticate(std::move(bearer)));
}

asio::awaitable<foundation::Result<session::AuthenticatedSession>>
CoroutineSessionAuthenticator::wrapVerified(
    asio::awaitable<foundation::Result<session::Session>> pending) const
{
    auto verified = co_await std::move(pending);
    if (!verified) co_return foundation::fail(verified.error());
    co_return acceptVerifiedSession(std::move(verified).value(), m_clock->now());
}

asio::awaitable<foundation::Result<session::Session>>
CoroutineSessionAuthenticator::authorizeDigest(
    session::TokenDigest digest, foundation::Instant now) const
{
    // This awaits the real nonblocking pool and libpq transport. Unlike a
    // posted synchronous callback, no repository worker is blocked on SQL.
    co_return co_await m_repository->use(std::move(digest), now);
}

} // namespace openproof::storage::postgres
