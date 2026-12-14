/*!
 * @file        src/storage/postgres/coroutine_startup.hpp
 * @brief       Native PostgreSQL startup preflight.
 *
 * @details
 * Coordinates migration and startup validation of database-backed runtime
 * dependencies.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <cstddef>
#include <filesystem>
#include <boost/asio/awaitable.hpp>

import openproof.foundation;
import openproof.security;
import openproof.identity.core;

namespace openproof::storage::postgres {

/** Progress and outcome of applying the migration package. */
struct NativeMigrationReport final {
    /** Applied for this native migration report. */
    std::size_t applied{};
    /** Already applied for this native migration report. */
    std::size_t alreadyApplied{};
    /** Used baseline for this native migration report. */
    bool usedBaseline{};
};

/**
 * Migrate schema asynchronously.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param directory Directory.
 * @param timeout Time budget for this operation.
 * @return The migration report on success, or a database error.
 */
[[nodiscard]] boost::asio::awaitable<foundation::Result<NativeMigrationReport>>
migrateSchemaAsync(foundation::SecretString dsn,std::filesystem::path directory,
    foundation::Duration timeout);
// Finite startup boundary; no listener or request worker exists yet.

/**
 * Migrate schema before listener.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param directory Directory.
 * @return @c NativeMigrationReport on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<NativeMigrationReport> migrateSchemaBeforeListener(
    foundation::SecretString dsn,std::filesystem::path directory);

/**
 * Verify master key before listener.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param masterVersion Version used by the operation.
 * @param fingerprint Fingerprint.
 * @return Success or the error that prevented completion.
 */
[[nodiscard]] foundation::Status verifyMasterKeyBeforeListener(foundation::SecretString dsn,
    unsigned int masterVersion,security::Sha256Digest fingerprint);

/** Summary of the master-key rotation operation. */
struct NativeMasterRotationReport final {
    std::size_t authenticationTransactions{}, ///< Affected authentication transactions.
                sessions{}, ///< Affected sessions.
                accountChallenges{}, ///< Affected account challenges.
                passkeyRegistrations{}, ///< Affected passkey registrations.
                authorizationCodes{}, ///< Affected authorization codes.
                tokenFamilies{}, ///< Affected token families.
                deviceAuthorizations{}, ///< Affected device authorizations.
                pushedRequests{}; ///< Affected pushed requests.
    /** Dry run for this native master rotation report. */
    bool dryRun{};
    /** @return Total number of affected records across the reported categories. */
    [[nodiscard]] std::size_t invalidated() const noexcept {
        return authenticationTransactions+sessions+accountChallenges+passkeyRegistrations+
            authorizationCodes+tokenFamilies+deviceAuthorizations+pushedRequests;
    }
};

/**
 * Rotate master key offline.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param currentVersion Current version.
 * @param currentFingerprint Current fingerprint.
 * @param replacementVersion Replacement version.
 * @param replacementFingerprint Replacement fingerprint.
 * @param dryRun Dry run.
 * @return @c NativeMasterRotationReport on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<NativeMasterRotationReport> rotateMasterKeyOffline(
    foundation::SecretString dsn,unsigned int currentVersion,security::Sha256Digest currentFingerprint,
    unsigned int replacementVersion,security::Sha256Digest replacementFingerprint,bool dryRun);

/** Summary of the records processed during credential rekeying. */
struct NativeCredentialRekeyReport final {
    std::size_t rekeyed{}, ///< Records moved to the replacement key.
                alreadyCurrent{}; ///< Records already using the current key.
    /** Dry run for this native credential rekey report. */
    bool dryRun{};
};

/**
 * Rekey TOTP offline.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param currentKey Current key.
 * @param currentVersion Current version.
 * @param replacementKey Replacement key.
 * @param replacementVersion Replacement version.
 * @param dryRun Dry run.
 * @return @c NativeCredentialRekeyReport on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<NativeCredentialRekeyReport> rekeyTotpOffline(
    foundation::SecretString dsn,const security::AeadKey& currentKey,unsigned int currentVersion,
    const security::AeadKey& replacementKey,unsigned int replacementVersion,bool dryRun);

/**
 * Native database preflight.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param directory Directory.
 * @param tenant Tenant.
 * @param masterVersion Master version.
 * @param fingerprint Fingerprint.
 * @return Success or the error that prevented completion.
 */
[[nodiscard]] foundation::Status nativeDatabasePreflight(foundation::SecretString dsn,
    std::filesystem::path directory,identity::core::OrganizationId tenant,
    unsigned int masterVersion,security::Sha256Digest fingerprint);
}
