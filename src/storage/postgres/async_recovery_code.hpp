/*!
 * @file        src/storage/postgres/async_recovery_code.hpp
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

#pragma once

#include "async_connection.hpp"

#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <string>
#include <optional>
#include <vector>

namespace openproof::storage::postgres::async_detail {

// Native, nonblocking SQL critical sections for single-use recovery codes.
// No raw recovery code, human identity or pepper is stored by this adapter.
// Every digest is a validated SHA-256 hex string and every SQL value is a
// libpq parameter. The only table names are compile-time approved constants.
//
// Each replace owns one exclusively leased AsyncConnection across
// BEGIN/DELETE/batched INSERT/COMMIT. If it throws, that connection is not
// reusable while in a transaction; the pool must dispose of it.

/** PostgreSQL operations for recovery-code issuance and consumption. */
class AsyncRecoveryCodeSql final {
public:
    /** Logical table selected by this storage operation. */
    enum class Table { Production, TemporaryTest };
    /**
     * Construct the asynchronous recovery code SQL from the supplied values.
     * @param table Table selected for this operation.
     */
    explicit AsyncRecoveryCodeSql(Table table = Table::Production) noexcept
        : m_table(table) {}

    /** K maximum recovery codes for this asynchronous recovery code SQL. */
    static constexpr std::size_t kMaximumRecoveryCodes = 64U;

    /**
     * Replace asynchronously. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param identityId Internal identifier of the subject.
     * @param digestsHex Digests hex.
     * @param timeout Time budget for this operation.
     * @return An awaitable for completion.
     */
    [[nodiscard]] boost::asio::awaitable<void> replace(
        AsyncConnection& conn, std::string identityId,
        std::vector<std::string> digestsHex,
        std::chrono::milliseconds timeout);

    /** Scope in which a new batch of recovery codes replaces the previous batch. */
    struct IssuanceScope final {
        /** Tenant for this issuance scope. */
        std::string tenant;
        /** Provider for this issuance scope. */
        std::string provider;
        /** Subject for this issuance scope. */
        std::string subject;
        /** Credential generation for this issuance scope. */
        std::string credentialGeneration;
        /** Factor generation for this issuance scope. */
        std::string factorGeneration;
    };
    // Lock the same owner and factor generation as MFA mutation, before
    // touching the old batch. False leaves that batch entirely unchanged.
    /**
     * Replace fenced asynchronously. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param identityId Internal identifier of the subject.
     * @param digestsHex Digests hex.
     * @param scope Scope requested by the caller.
     * @param timeout Time budget for this operation.
     * @return An awaitable yielding true when the version matched and the replacement was applied.
     */
    [[nodiscard]] boost::asio::awaitable<bool> replaceFenced(
        AsyncConnection& conn,std::string identityId,std::vector<std::string> digestsHex,
        IssuanceScope scope,std::chrono::milliseconds timeout);

    // Atomic DELETE ... RETURNING, false for missing, used or foreign codes.
    // A replay can never succeed, even with concurrent clients.
    /**
     * Consume asynchronous recovery code SQL data. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param identityId Internal identifier of the subject.
     * @param digestHex Digest hex.
     * @param timeout Time budget for this operation.
     * @return An awaitable yielding true when the operation successfully consumes the requested item.
     */
    [[nodiscard]] boost::asio::awaitable<bool> consume(
        AsyncConnection& conn, std::string identityId, std::string digestHex,
        std::chrono::milliseconds timeout);

    /**
     * Remaining asynchronously. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param identityId Internal identifier of the subject.
     * @param timeout Time budget for this operation.
     * @return An awaitable. Remaining budget at the supplied time.
     */
    [[nodiscard]] boost::asio::awaitable<std::size_t> remaining(
        AsyncConnection& conn, std::string identityId,
        std::chrono::milliseconds timeout);

    // Native TOTP recovery eligibility: one parameterized SELECT EXISTS
    // checks that an active canonical identity owns a configured local
    // authentication connection plus password and enabled TOTP records.
    // No sensitive credential columns are selected or returned.
    /**
     * Eligible asynchronously. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param identityId Internal identifier of the subject.
     * @param localProviderId Local provider ID.
     * @param timeout Time budget for this operation.
     * @return An awaitable yielding true when the request meets the eligibility conditions.
     */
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
