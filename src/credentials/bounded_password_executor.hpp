/*!
 * @file        src/credentials/bounded_password_executor.hpp
 * @brief       Bounded password work executor.
 *
 * @details
 * Separates expensive password operations from asynchronous request execution
 * using bounded admission.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <memory>
#include <optional>

import openproof.credentials;
import openproof.foundation;

namespace openproof::credentials {

// Password KDFs are CPU/memory-bound, not network I/O. Admit at most two
// operations and execute them on dedicated workers, never the I/O reactor.
// No unbounded queue of passwords. Callers must quiesce before destruction.

/** Dispatches password work to a worker pool with bounded admission. */
class BoundedPasswordExecutor final {
public:
    /**
     * Validate the inputs and construct the bounded password executor.
     * @param hasher Hasher.
     * @param workers Workers.
     * @return A handle to @c BoundedPasswordExecutor on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<std::unique_ptr<BoundedPasswordExecutor>>
    create(PasswordHasher hasher, std::size_t workers);
    /** Release the resources held by this bounded password executor. */
    ~BoundedPasswordExecutor();
    BoundedPasswordExecutor(const BoundedPasswordExecutor&) = delete;
    BoundedPasswordExecutor& operator=(const BoundedPasswordExecutor&) = delete;

    // Metadata-only policy inspection: no KDF, no password, no worker admission.
    /** @return True when Argon2id is the preferred algorithm. */
    [[nodiscard]] bool prefersArgon2id() const noexcept;
    /**
     * @param hash Hash.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] foundation::Result<bool> upgradeNeeded(const PasswordHash& hash) const;

    // New enrollment uses the same admission budget as login and upgrade.
    // No plaintext password is supplied to persistence.
    /**
     * Hash asynchronously. Keep the receiver alive through completion.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return An awaitable yielding @c PasswordHash or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<PasswordHash>>
    hashAsync(foundation::SecretString password);
    // Unknown accounts use a startup-generated dummy hash and always deny.
    /**
     * Verify asynchronously. Keep the receiver alive through completion.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param expected Reference value for the comparison.
     * @return An awaitable. The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<bool>>
    verifyAsync(foundation::SecretString password, std::optional<PasswordHash> expected);
    // Invoke only after full factor validation. Reverify the old password
    // before generating a replacement. Persistence uses a separate CAS.
    /**
     * Rehash asynchronously. Keep the receiver alive through completion.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param verified Verified.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<PasswordHash>>>
    rehashAsync(foundation::SecretString password, PasswordHash verified);
    // Explicit account upgrade must verify the password even when the hash
    // already satisfies policy. Both KDF operations share one permit.
    /**
     * Confirm upgrade asynchronously. Keep the receiver alive through completion.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param expected Reference value for the comparison.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<PasswordHash>>>
    confirmUpgradeAsync(foundation::SecretString password, PasswordHash expected);
private:
    class Impl;
    explicit BoundedPasswordExecutor(std::unique_ptr<Impl> implementation);
    std::unique_ptr<Impl> m_impl;
};

}
