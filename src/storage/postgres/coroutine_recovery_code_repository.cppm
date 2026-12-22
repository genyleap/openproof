/*!
 * @file        src/storage/postgres/coroutine_recovery_code_repository.cppm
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

module;

// PostgreSQL implementation of the storage-neutral coroutine recovery-code
// repository SPI. Never inherit or invoke the blocking legacy SPI.
#include <boost/asio/any_io_executor.hpp>
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <vector>


export module openproof.storage.postgres.recovery_async;

import openproof.credentials.recovery_async;
import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::storage::postgres {

class CoroutinePostgresRecoveryCodeRepository final
    : public credentials::CoroutineRecoveryCodeRepository {
public:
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
    ~CoroutinePostgresRecoveryCodeRepository() override;

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replaceAsync(identity::core::IdentityId identity,
                 std::vector<credentials::RecoveryCodeDigest> digests) override;

    [[nodiscard]] boost::asio::awaitable<foundation::Result<credentials::RecoveryIssuanceFence>>
    captureIssuanceAsync(identity::core::IdentityId identity) override;
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    replaceFencedAsync(identity::core::IdentityId identity,
        std::vector<credentials::RecoveryCodeDigest> digests,credentials::RecoveryIssuanceFence fence) override;

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeAsync(identity::core::IdentityId identity,
                 credentials::RecoveryCodeDigest digest) override;

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    remainingAsync(identity::core::IdentityId identity) override;

    // Vendor-specific eligibility query; exposed only as an awaitable so the
    // HTTP layer can inject a provider-neutral Eligible callback.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<bool>>
    eligibleAsync(identity::core::IdentityId identity,
                  identity::provider::ProviderId configuredLocalProvider);

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
