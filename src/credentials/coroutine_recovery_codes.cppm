/*!
 * @file        src/credentials/coroutine_recovery_codes.cppm
 * @brief       Native recovery-code service.
 *
 * @details
 * Coordinates recovery-code issuance and consumption with asynchronous
 * persistence.
 *
 * @author      Kambiz Asadzadeh
 * @since       08 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

// Protocol-neutral coroutine SPI for recovery codes. A repository may use
// PostgreSQL, another database or an in-memory test implementation: the
// credential domain has no dependency on the storage vendor.
#include "../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

export module openproof.credentials.recovery_async;

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;

export namespace openproof::credentials {

// Non-secret snapshot of the exact local credential/factor generation.

struct RecoveryIssuanceFence final {
    std::string subject;
    std::string credentialGeneration;
    std::string factorGeneration;
};

class CoroutineRecoveryCodeRepository {
public:
    CoroutineRecoveryCodeRepository(const CoroutineRecoveryCodeRepository&) = delete;
    CoroutineRecoveryCodeRepository& operator=(
        const CoroutineRecoveryCodeRepository&) = delete;
    virtual ~CoroutineRecoveryCodeRepository() = default;

    // All parameters are owned by the coroutine frame, never borrowed from
    // a mutable HTTP request or a plaintext secret's transient storage.
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    replaceAsync(identity::core::IdentityId identity,
                 std::vector<RecoveryCodeDigest> digests) = 0;

    // Default implementations fail closed for repositories that have not
    // implemented atomic eligibility and generation fencing.
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<RecoveryIssuanceFence>>
    captureIssuanceAsync(identity::core::IdentityId) {
        co_return foundation::fail(foundation::ErrorCode::Unavailable);
    }
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    replaceFencedAsync(identity::core::IdentityId,
        std::vector<RecoveryCodeDigest>,RecoveryIssuanceFence) {
        co_return foundation::fail(foundation::ErrorCode::Unavailable);
    }

    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    consumeAsync(identity::core::IdentityId identity,
                 RecoveryCodeDigest digest) = 0;

    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<std::size_t>>
    remainingAsync(identity::core::IdentityId identity) = 0;

protected:
    CoroutineRecoveryCodeRepository() = default;
};

class CoroutineRecoveryCodeService final {
public:
    [[nodiscard]] static foundation::Result<CoroutineRecoveryCodeService>
    create(CoroutineRecoveryCodeRepository& repository,
           foundation::SecretString pepper);

    CoroutineRecoveryCodeService(const CoroutineRecoveryCodeService&) = delete;
    CoroutineRecoveryCodeService& operator=(const CoroutineRecoveryCodeService&) = delete;
    CoroutineRecoveryCodeService(CoroutineRecoveryCodeService&&) noexcept = default;
    CoroutineRecoveryCodeService& operator=(CoroutineRecoveryCodeService&&) = delete;

    // The client may display these freshly generated codes exactly once
    // after their digests have been durably replaced by the repository.
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::vector<foundation::SecretString>>>
    issue(identity::core::IdentityId identity, std::size_t count,
        std::optional<RecoveryIssuanceFence> fence=std::nullopt);
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<foundation::SecretString>>>
    issueFenced(identity::core::IdentityId identity,std::size_t count);

    // Constant-time keyed digest is calculated before any SQL read; repository
    // redemption is a single identity-scoped atomic DELETE.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consume(identity::core::IdentityId identity,
            foundation::SecretString presented);

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revoke(identity::core::IdentityId identity);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::size_t>>
    remaining(identity::core::IdentityId identity);

private:
    CoroutineRecoveryCodeService(CoroutineRecoveryCodeRepository& repository,
                                 foundation::SecretString pepper)
        : m_repository(&repository), m_pepper(std::move(pepper)) {}

    CoroutineRecoveryCodeRepository* m_repository;
    foundation::SecretString m_pepper;
};

} // namespace openproof::credentials
