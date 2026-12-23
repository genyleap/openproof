/*!
 * @file        src/storage/postgres/coroutine_gateway_session_authority.cpp
 * @brief       Complete native gateway credential verification.
 *
 * @details
 * Preserves first-party precedence and one fixed PostgreSQL lease for delegated fallback.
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
#include <boost/asio/awaitable.hpp>
#include <chrono>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

module openproof.storage.postgres.session_authority;

import openproof.foundation;
import openproof.identity.core;
import openproof.security;
import openproof.session;
import openproof.storage.postgres.async_detail;
import openproof.storage.postgres.delegated_access_row;

namespace openproof::storage::postgres {

namespace asio = boost::asio;
namespace core = identity::core;

namespace {
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;

[[nodiscard]] std::chrono::milliseconds remaining(Deadline deadline)
{
    const auto duration=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-Clock::now());
    if (duration<=std::chrono::milliseconds::zero())
        throw std::runtime_error{"Canonical SQL deadline exceeded"};
    return duration;
}
} // namespace

asio::awaitable<foundation::Result<GatewaySessionAuthority::ProtectedCredential>>
GatewaySessionAuthority::verifyProtectedAccessAsync(
    const CoroutineSessionAuthenticator& verifier,async_detail::AsyncConnectionPool& pool,
    core::OrganizationId tenant,foundation::Duration queryTimeout,foundation::SecretString credential,
    const foundation::SecretString& delegatedKey,const foundation::ClockSource& clock)
{
    auto first=verifier.fingerprintForGateway(credential);
    const auto now=clock.now();
    foundation::Result<std::string> delegated=foundation::fail(foundation::ErrorCode::AuthenticationFailed);
    if (first && !credential.empty() && credential.expose().size()<=256U) {
        auto digest=security::hmacSha256(delegatedKey,credential.expose());
        if (digest) delegated=foundation::toHex(digest.value());
        else delegated=foundation::fail(digest.error());
    }
    // Non-coroutine wrapper: only digests survive suspension. A delegated
    // fingerprint failure is observed only after first-party rejection.
    return verifyProtectedDigestsAsync(verifier,pool,std::move(tenant),queryTimeout,
        std::move(first),std::move(delegated),now,clock);
}

asio::awaitable<foundation::Result<GatewaySessionAuthority::ProtectedCredential>>
GatewaySessionAuthority::verifyProtectedDigestsAsync(
    const CoroutineSessionAuthenticator& verifier,async_detail::AsyncConnectionPool& pool,
    core::OrganizationId tenant,foundation::Duration queryTimeout,
    foundation::Result<session::TokenDigest> sessionDigest,
    foundation::Result<std::string> delegatedDigest,foundation::Instant now,
    const foundation::ClockSource& clock)
{
    using E=foundation::ErrorCode;
    if (!sessionDigest) co_return foundation::fail(sessionDigest.error());
    if (tenant.empty() || tenant.value().size()>200U || queryTimeout<=foundation::Duration::zero())
        co_return foundation::fail(E::Unavailable);
    // Require the same immutable connection and deadline policy before
    // borrowing the canonical pool for first-party authentication.
    if (!verifier.m_repository->permitsSharedLease(pool,queryTimeout))
        co_return foundation::fail(E::Unavailable);
    try {
        const Deadline deadline=Clock::now()+queryTimeout;
        auto lease=co_await pool.acquireFixed(deadline);
        auto first=co_await verifier.verifyOnLease(lease.connection(),
            std::move(sessionDigest).value(),now,remaining(deadline));
        if (first) co_return ProtectedCredential{std::move(first).value(),std::nullopt};
        if (first.error().code()!=E::AuthenticationFailed)
            co_return foundation::fail(first.error());
        if (!delegatedDigest) co_return foundation::fail(delegatedDigest.error());
        const auto delegatedNow=clock.now();
        std::vector<std::optional<std::string>> params{
            std::move(delegatedDigest).value(),std::to_string(delegatedNow.time_since_epoch().count()),
            std::string{tenant.value()}};
        const auto result=co_await lease.connection().queryFixed(
            async_detail::FixedOperation::Access,std::move(params),remaining(deadline));
        if (result.rows.empty()) co_return foundation::fail(E::AuthenticationFailed);
        if (result.rows.size()!=1U || result.rows.front().size()!=13U)
            co_return foundation::fail(E::Unavailable);
        auto decoded=decodeDelegatedAccessRow(result.rows.front(),delegatedNow);
        if (!decoded) co_return foundation::fail(decoded.error());
        auto authenticated=decoded->access.authenticated();
        co_return ProtectedCredential{std::move(authenticated),std::move(decoded->access)};
    } catch (const std::exception&) {
        co_return foundation::fail(E::Unavailable);
    }
}

} // namespace openproof::storage::postgres
