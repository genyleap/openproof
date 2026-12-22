/*!
 * @file        src/storage/postgres/async_fixed_catalog.cppm
 * @brief       Fixed PostgreSQL operation catalog.
 *
 * @details
 * Defines the closed set of SQL operations available to fixed-mode
 * connections.
 *
 * @author      Kambiz Asadzadeh
 * @since       29 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <string>
#include <string_view>

module openproof.storage.postgres.async_detail:catalog;

import :connection;

namespace openproof::storage::postgres::async_detail {

inline constexpr std::string_view sessionFields =
    "id, identity_id, provider, assurance, factors, phishing_resistant, state, "
    "encode(token_digest, 'hex'), authenticated_at_ms, issued_at_ms, "
    "last_seen_at_ms, absolute_expires_at_ms, idle_timeout_ms, revoked_at_ms, "
    "user_agent, remote_address";

struct FixedSpec final {
    const char* name;
    std::string sql;
    std::size_t params;
};

std::string sessionUseSql(std::string_view table);

std::string accessSql(bool selectedProfile);

const FixedSpec& fixedSpec(FixedOperation operation);

} // namespace openproof::storage::postgres::async_detail
