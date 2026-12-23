/*!
 * @file        src/storage/postgres/coroutine_account_session_bridge.cppm
 * @brief       Native account session composition adapter.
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

export module openproof.storage.postgres.account_session_bridge;
import openproof.storage.postgres.session_service;
import openproof.account.http.native_session;
import openproof.gateway;
import openproof.gateway.http;

export namespace openproof::storage::postgres {

/** Explicit dependency-injection boundary for native account session routes.
 * The Account HTTP package never imports libpq or names PostgreSQL.
 * The session service, legacy handler, downstream handler and limiter must
 * outlive all in-flight coroutine requests. This is NOT production wiring.
 */
[[nodiscard]] std::unique_ptr<account::http::CoroutineAccountSessionAdapter>
makeCoroutinePostgresAccountSessionAdapter(
    CoroutinePostgresSessionService& sessions,
    gateway::HttpHandler& legacyAccount,
    gateway::http::CoroutineHttpHandler& asyncFallback,
    gateway::TokenBucketRateLimiter& limiter);

} // namespace openproof::storage::postgres
