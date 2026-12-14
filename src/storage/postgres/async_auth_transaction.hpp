/*!
 * @file        src/storage/postgres/async_auth_transaction.hpp
 * @brief       Native authentication transaction SQL.
 *
 * @details
 * Implements asynchronous persistence of proof transaction state.
 *
 * @author      Kambiz Asadzadeh
 * @since       30 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include "async_connection.hpp"
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace openproof::storage::postgres::async_detail {

// A tightly scoped, nonblocking SQL adapter for single-use identity proofs.
// Only fixed identifiers may be selected; no caller-supplied SQL table names.
// The temporary variant is for disposable per-connection PostgreSQL tests.

/** PostgreSQL operations on pending authentication transactions. */
class AsyncAuthenticationTransactionSql final {
public:
    /** Logical table selected by this storage operation. */
    enum class Table { Production, TemporaryTest };
    /**
     * Construct the asynchronous authentication transaction SQL from the supplied values.
     * @param table Table selected for this operation.
     */
    explicit AsyncAuthenticationTransactionSql(Table table = Table::Production)
        : m_table(table) {}

    /** Stored fields of a pending authentication transaction. */
    struct Record final {
        /** ID for this record. */
        std::string id;
        /** Provider for this record. */
        std::string provider;
        /** Interaction for this record. */
        unsigned int interaction{};
        /** Nonce digest hex for this record. */
        std::string nonceDigestHex;
        /** Binding digest hex for this record. */
        std::string bindingDigestHex;
        /** Correlation ID for this record. */
        std::string correlationId;
        /** State for this record. */
        unsigned int state{};
        /** Created ms for this record. */
        std::int64_t createdMs{};
        /** Expires ms for this record. */
        std::int64_t expiresMs{};
        /** Metadata for this record. */
        std::map<std::string, std::string, std::less<>> metadata;
    };

    // One exclusive libpq connection spans BEGIN, insertion, metadata and
    // COMMIT. A failure leaves the connection in a non-reusable transaction
    // state; the pool must discard it instead of leaking partial records.
    /**
     * Begin asynchronously. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param row Values for the database record.
     * @param timeout Time budget for this operation.
     * @return An awaitable yielding true when the operation can start.
     */
    [[nodiscard]] boost::asio::awaitable<bool> begin(
        AsyncConnection& conn, Record row, std::chrono::milliseconds timeout);

    // An atomic UPDATE (WHERE state=0) burns incorrect and expired proofs.
    // The returned snapshot includes immutable metadata under one PG
    // transaction. Missing / replayed identifiers return nullopt.
    /**
     * Consume asynchronous authentication transaction SQL data. Keep the receiver alive through completion.
     * @param conn Exclusive connection borrowed until the operation completes.
     * @param id Identifier of the asynchronous authentication transaction SQL.
     * @param nonceDigestHex Nonce digest hex.
     * @param bindingDigestHex Binding digest hex.
     * @param nowMs Now ms.
     * @param timeout Time budget for this operation.
     * @return An awaitable. The consume when available, otherwise an empty optional.
     */
    [[nodiscard]] boost::asio::awaitable<std::optional<Record>> consume(
        AsyncConnection& conn, std::string id,
        std::string nonceDigestHex, std::string bindingDigestHex,
        std::int64_t nowMs, std::chrono::milliseconds timeout);

private:
    Table m_table;
};

} // namespace openproof::storage::postgres::async_detail
