/*!
 * @file        src/storage/postgres/coroutine_delegated_access_row.cppm
 * @brief       Shared delegated access row decoding.
 *
 * @details
 * Validates storage-result values; performs no I/O or credential authentication.
 *
 * @author      Kambiz Asadzadeh
 * @since       23 Dec 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <span>
#include <string>

export module openproof.storage.postgres.delegated_access_row;

import openproof.foundation;
import openproof.session;

export namespace openproof::storage::postgres {

struct DecodedDelegatedAccess final {
    session::DelegatedAccess access;
    foundation::Instant issuedAt;
};

/** @brief Converts the required thirteen fields from a trusted fixed SQL result.
 * @warning Row values are not credential proof. The caller must obtain the row
 * through the authoritative tenant-scoped fixed query, never from HTTP input.
 */
[[nodiscard]] foundation::Result<DecodedDelegatedAccess> decodeDelegatedAccessRow(
    std::span<const std::optional<std::string>> row, foundation::Instant now);

} // namespace openproof::storage::postgres
