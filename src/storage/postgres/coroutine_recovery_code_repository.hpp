/*!
 * @file        src/storage/postgres/coroutine_recovery_code_repository.hpp
 * @brief       Native recovery-code repository.
 *
 * @details
 * Adapts recovery-code domain storage to asynchronous PostgreSQL.
 *
 * @author      Kambiz Asadzadeh
 * @since       08 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

// PostgreSQL implementation of the storage-neutral coroutine recovery-code
// repository SPI. Never inherit or invoke the blocking legacy SPI.
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <vector>

#include "coroutine_recovery_codes.hpp"

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

namespace openproof::storage::postgres {

/** Asynchronous PostgreSQL recovery-code persistence and redemption. */
class CoroutinePostgresRecoveryCodeRepository final
    : public credentials::CoroutineRecoveryCodeRepository {
public:
    /**
     * Construct the coroutine postgres recovery code repository from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param maxConnections Max connections.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     * @param tenant Tenant.
     * @param localProvider Local provider.
     */
    CoroutinePostgresRecoveryCodeRepository(
        boost::asio::any_io_executor executor,
        foundation::SecretString connectionString,
        std::size_t maxConnections,
        foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout,
        foundation::Duration queryTimeout,identity::core::OrganizationId tenant,
        identity::provider::ProviderId localProvider);
    CoroutinePostgresRecoveryCodeRepository(
        const CoroutinePostgresRecoveryCodeRepository&) = delete;
    CoroutinePostgresRecoveryCodeRepository& operator=(
        const CoroutinePostgresRecoveryCodeRepository&) = delete;
    /** Release the resources held by this coroutine postgres recovery code repository. */
    ~CoroutinePostgresRecoveryCodeRepository() override;

    /**
     * Replace asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param digests Digests.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replaceAsync(identity::core::IdentityId identity,
                 std::vector<credentials::RecoveryCodeDigest> digests) override;

    /**
     * Capture issuance asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable yielding @c RecoveryIssuanceFence or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<credentials::RecoveryIssuanceFence>>
    captureIssuanceAsync(identity::core::IdentityId identity) override;
    /**
     * Replace fenced asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param digests Digests.
     * @param fence Fence.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replaceFencedAsync(identity::core::IdentityId identity,
        std::vector<credentials::RecoveryCodeDigest> digests,credentials::RecoveryIssuanceFence fence) override;

    /**
     * Consume asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param digest Digest used to identify or compare the stored value.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeAsync(identity::core::IdentityId identity,
                 credentials::RecoveryCodeDigest digest) override;

    /**
     * Remaining asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    remainingAsync(identity::core::IdentityId identity) override;

    // Vendor-specific eligibility query; exposed only as an awaitable so the
    // HTTP layer can inject a provider-neutral Eligible callback.
    /**
     * Eligible asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param configuredLocalProvider Configured local provider.
     * @return An awaitable. The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<bool>>
    eligibleAsync(identity::core::IdentityId identity,
                  identity::provider::ProviderId configuredLocalProvider);

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
