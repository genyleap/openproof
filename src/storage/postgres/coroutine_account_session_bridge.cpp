/*!
 * @file        src/storage/postgres/coroutine_account_session_bridge.cpp
 * @brief       Native account session composition adapter (implementation).
 *
 * @details
 * Connects PostgreSQL session services to the transport-neutral account HTTP
 * boundary.
 *
 * @author      Kambiz Asadzadeh
 * @since       04 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <utility>

module openproof.storage.postgres.account_session_bridge;
import openproof.storage.postgres.session_service;
import openproof.account.http.native_session;
import openproof.gateway;
import openproof.gateway.http;
import openproof.foundation;
import openproof.identity.core;
import openproof.session;

namespace openproof::storage::postgres {

std::unique_ptr<account::http::CoroutineAccountSessionAdapter>
makeCoroutinePostgresAccountSessionAdapter(
    CoroutinePostgresSessionService& sessions,
    gateway::HttpHandler& legacyAccount,
    gateway::http::CoroutineHttpHandler& asyncFallback,
    gateway::TokenBucketRateLimiter& limiter)
{
    // The native session service already applies token fingerprinting,
    // bounded asynchronous PostgreSQL operations and identity ownership.
    // Never wrap its synchronous SessionService counterpart in a co_spawn:
    // such a bridge would still occupy a handler worker during SQL I/O.
    return std::make_unique<account::http::CoroutineAccountSessionAdapter>(
        legacyAccount, asyncFallback, limiter,
        [&sessions](foundation::SecretString bearer) {
            return sessions.authenticate(std::move(bearer));
        },
        [&sessions](identity::core::IdentityId identity) {
            return sessions.list(std::move(identity));
        },
        [&sessions](identity::core::IdentityId identity, session::SessionId id) {
            return sessions.revokeOwned(std::move(identity), std::move(id));
        });
}

} // namespace openproof::storage::postgres
