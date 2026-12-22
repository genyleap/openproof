/*!
 * @file        src/storage/postgres/async_recovery_code.cppm
 * @brief       Native recovery-code SQL.
 *
 * @details
 * Provides asynchronous persistence operations for recovery-code state.
 *
 * @author      Kambiz Asadzadeh
 * @since       08 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;


#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <string>
#include <optional>
#include <vector>

export module openproof.storage.postgres.async_detail:recovery_code;

import :connection;

export namespace openproof::storage::postgres::async_detail {

// Native, nonblocking SQL critical sections for single-use recovery codes.
// No raw recovery code, human identity or pepper is stored by this adapter.
// Every digest is a validated SHA-256 hex string and every SQL value is a
// libpq parameter. The only table names are compile-time approved constants.
//
// Each replace owns one exclusively leased AsyncConnection across
// BEGIN/DELETE/batched INSERT/COMMIT. If it throws, that connection is not
// reusable while in a transaction; the pool must dispose of it.

class AsyncRecoveryCodeSql final {
public:
    enum class Table { Production, TemporaryTest };
    explicit AsyncRecoveryCodeSql(Table table = Table::Production) noexcept
        : m_table(table) {}

    static constexpr std::size_t kMaximumRecoveryCodes = 64U;

    [[nodiscard]] boost::asio::awaitable<void> replace(
        AsyncConnection& conn, std::string identityId,
        std::vector<std::string> digestsHex,
        std::chrono::milliseconds timeout);

    struct IssuanceScope final {
        std::string tenant;
        std::string provider;
        std::string subject;
        std::string credentialGeneration;
        std::string factorGeneration;
    };
    // Lock the same owner and factor generation as MFA mutation, before
    // touching the old batch. False leaves that batch entirely unchanged.
    [[nodiscard]] boost::asio::awaitable<bool> replaceFenced(
        AsyncConnection& conn,std::string identityId,std::vector<std::string> digestsHex,
        IssuanceScope scope,std::chrono::milliseconds timeout);

    // Atomic DELETE ... RETURNING, false for missing, used or foreign codes.
    // A replay can never succeed, even with concurrent clients.
    [[nodiscard]] boost::asio::awaitable<bool> consume(
        AsyncConnection& conn, std::string identityId, std::string digestHex,
        std::chrono::milliseconds timeout);

    [[nodiscard]] boost::asio::awaitable<std::size_t> remaining(
        AsyncConnection& conn, std::string identityId,
        std::chrono::milliseconds timeout);

    // Native TOTP recovery eligibility: one parameterized SELECT EXISTS
    // checks that an active canonical identity owns a configured local
    // authentication connection plus password and enabled TOTP records.
    // No sensitive credential columns are selected or returned.
    [[nodiscard]] boost::asio::awaitable<bool> eligible(
        AsyncConnection& conn, std::string identityId,
        std::string localProviderId, std::chrono::milliseconds timeout);

private:
    [[nodiscard]] boost::asio::awaitable<bool> replaceImpl(
        AsyncConnection& conn,std::string identityId,std::vector<std::string> digestsHex,
        std::optional<IssuanceScope> scope,std::chrono::milliseconds timeout);
    Table m_table;
};
} // namespace openproof::storage::postgres::async_detail
