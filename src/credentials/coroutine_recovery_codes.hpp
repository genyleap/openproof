/*!
 * @file        src/credentials/coroutine_recovery_codes.hpp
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

#pragma once

// Protocol-neutral coroutine SPI for recovery codes. A repository may use
// PostgreSQL, another database or an in-memory test implementation: the
// credential domain has no dependency on the storage vendor.
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;

namespace openproof::credentials {

// Non-secret snapshot of the exact local credential/factor generation.

/** Version observed before preparing a replacement batch of recovery codes. */
struct RecoveryIssuanceFence final {
    /** Subject for this recovery issuance fence. */
    std::string subject;
    /** Credential generation for this recovery issuance fence. */
    std::string credentialGeneration;
    /** Factor generation for this recovery issuance fence. */
    std::string factorGeneration;
};

/** Persistence boundary for coroutine recovery code records. */
class CoroutineRecoveryCodeRepository {
public:
    CoroutineRecoveryCodeRepository(const CoroutineRecoveryCodeRepository&) = delete;
    CoroutineRecoveryCodeRepository& operator=(
        const CoroutineRecoveryCodeRepository&) = delete;
    /** Release the resources held by this coroutine recovery code repository. */
    virtual ~CoroutineRecoveryCodeRepository() = default;

    // All parameters are owned by the coroutine frame, never borrowed from
    // a mutable HTTP request or a plaintext secret's transient storage.
    /**
     * Replace asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param digests Digests.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    replaceAsync(identity::core::IdentityId identity,
                 std::vector<RecoveryCodeDigest> digests) = 0;

    // Default implementations fail closed for repositories that have not
    // implemented atomic eligibility and generation fencing.
    /**
     * Capture issuance asynchronously. Keep the receiver alive through completion.
     * @return An awaitable yielding @c RecoveryIssuanceFence or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<RecoveryIssuanceFence>>
    captureIssuanceAsync(identity::core::IdentityId) {
        co_return foundation::fail(foundation::ErrorCode::Unavailable);
    }
    /**
     * Replace fenced asynchronously. Keep the receiver alive through completion.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    replaceFencedAsync(identity::core::IdentityId,
        std::vector<RecoveryCodeDigest>,RecoveryIssuanceFence) {
        co_return foundation::fail(foundation::ErrorCode::Unavailable);
    }

    /**
     * Consume asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param digest Digest used to identify or compare the stored value.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Status>
    consumeAsync(identity::core::IdentityId identity,
                 RecoveryCodeDigest digest) = 0;

    /**
     * Remaining asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<std::size_t>>
    remainingAsync(identity::core::IdentityId identity) = 0;

protected:
    /** Construct the coroutine recovery code repository in its initial state. */
    CoroutineRecoveryCodeRepository() = default;
};

/** Asynchronous issuance and consumption of recovery codes. */
class CoroutineRecoveryCodeService final {
public:
    /**
     * Validate the inputs and construct the coroutine recovery code service.
     * @param repository Persistence interface used by the service.
     * @param pepper Pepper.
     * @return @c CoroutineRecoveryCodeService on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<CoroutineRecoveryCodeService>
    create(CoroutineRecoveryCodeRepository& repository,
           foundation::SecretString pepper);

    CoroutineRecoveryCodeService(const CoroutineRecoveryCodeService&) = delete;
    CoroutineRecoveryCodeService& operator=(const CoroutineRecoveryCodeService&) = delete;
    /** Transfer state from the source object. */
    CoroutineRecoveryCodeService(CoroutineRecoveryCodeService&&) noexcept = default;
    CoroutineRecoveryCodeService& operator=(CoroutineRecoveryCodeService&&) = delete;

    // The client may display these freshly generated codes exactly once
    // after their digests have been durably replaced by the repository.
    /**
     * Issue coroutine recovery code data. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param count Count.
     * @param fence Optional fence.
     * @return An awaitable. A list of @c SecretString values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<std::vector<foundation::SecretString>>>
    issue(identity::core::IdentityId identity, std::size_t count,
        std::optional<RecoveryIssuanceFence> fence=std::nullopt);
    /**
     * Issue fenced asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param count Count.
     * @return An awaitable. A list of @c SecretString values on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::vector<foundation::SecretString>>>
    issueFenced(identity::core::IdentityId identity,std::size_t count);

    // Constant-time keyed digest is calculated before any SQL read; repository
    // redemption is a single identity-scoped atomic DELETE.
    /**
     * Consume coroutine recovery code data. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @param presented Caller-supplied value to check.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consume(identity::core::IdentityId identity,
            foundation::SecretString presented);

    /**
     * Revoke coroutine recovery code data. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revoke(identity::core::IdentityId identity);

    /**
     * Remaining asynchronously. Keep the receiver alive through completion.
     * @param identity Canonical identity to which the operation applies.
     * @return An awaitable. The value on success, or an error describing the failure.
     */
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
