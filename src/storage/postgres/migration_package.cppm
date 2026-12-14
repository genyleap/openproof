/*!
 * @file        src/storage/postgres/migration_package.cppm
 * @brief       Migration package metadata and validation.
 *
 * @details
 * Defines the migration artifact inventory and schema package handling.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

export module openproof.storage.migration_package;

import openproof.foundation;

export namespace openproof::storage::postgres::migration {

/** One schema revision and the evidence used to identify its contents. */
struct Migration final {
    /** Version for this migration. */
    std::string version;
    /** SQL for this migration. */
    std::string sql;
    /** Checksum for this migration. */
    std::string checksum;
    /** Archived for this migration. */
    bool archived{};
    /** Recorded for this migration. */
    bool recorded{};
};

/** Ordered schema revisions available to the migration runner. */
struct Package final {
    /** Migrations for this package. */
    std::vector<Migration> migrations;
    /** Baseline SQL for this package. */
    std::optional<std::string> baselineSql;
};

/**
 * @param directory Directory.
 * @return @c Package on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<Package> loadPackage(const std::filesystem::path& directory);
}
