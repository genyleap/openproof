/*!
 * @file        src/storage/postgres/coroutine_account_session_bridge.hpp
 * @brief       Native account session composition adapter.
 *
 * @details
 * Connects PostgreSQL session services to the transport-neutral account HTTP
 * boundary.
 *
 * @author      OpenProof contributors
 * @since       04 Nov 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

#pragma once

#include <memory>

#include "coroutine_session_service.hpp"
#include "../../account/http/coroutine_session_http.hpp"

namespace openproof::storage::postgres {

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
