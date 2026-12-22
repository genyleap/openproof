/*!
 * @file        src/credentials/bounded_password_executor.cppm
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

module;
#include "../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <memory>
#include <optional>

export module openproof.credentials.password_executor;

import openproof.credentials;
import openproof.foundation;

export namespace openproof::credentials {

// Password KDFs are CPU/memory-bound, not network I/O. Admit at most two
// operations and execute them on dedicated workers, never the I/O reactor.
// No unbounded queue of passwords. Callers must quiesce before destruction.

class BoundedPasswordExecutor final {
public:
    [[nodiscard]] static foundation::Result<std::unique_ptr<BoundedPasswordExecutor>>
    create(PasswordHasher hasher, std::size_t workers);
    ~BoundedPasswordExecutor();
    BoundedPasswordExecutor(const BoundedPasswordExecutor&) = delete;
    BoundedPasswordExecutor& operator=(const BoundedPasswordExecutor&) = delete;

    // Metadata-only policy inspection: no KDF, no password, no worker admission.
    [[nodiscard]] bool prefersArgon2id() const noexcept;
    [[nodiscard]] foundation::Result<bool> upgradeNeeded(const PasswordHash& hash) const;

    // New enrollment uses the same admission budget as login and upgrade.
    // No plaintext password is supplied to persistence.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<PasswordHash>>
    hashAsync(foundation::SecretString password);
    // Unknown accounts use a startup-generated dummy hash and always deny.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<bool>>
    verifyAsync(foundation::SecretString password, std::optional<PasswordHash> expected);
    // Invoke only after full factor validation. Reverify the old password
    // before generating a replacement. Persistence uses a separate CAS.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<PasswordHash>>>
    rehashAsync(foundation::SecretString password, PasswordHash verified);
    // Explicit account upgrade must verify the password even when the hash
    // already satisfies policy. Both KDF operations share one permit.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<PasswordHash>>>
    confirmUpgradeAsync(foundation::SecretString password, PasswordHash expected);
private:
    class Impl;
    explicit BoundedPasswordExecutor(std::unique_ptr<Impl> implementation);
    std::unique_ptr<Impl> m_impl;
};

}
