/*!
 * @file        src/storage/postgres/async_connection.hpp
 * @brief       Asynchronous libpq connection.
 *
 * @details
 * Coordinates nonblocking PostgreSQL connection and parameterized query
 * operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/any_io_executor.hpp>

#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Internal storage adapter, not a public OpenProof protocol or API.
// Its libpq session is single-owner and must be used from one Asio execution
// strand at a time. No operation is allowed to overlap another operation.
struct pg_conn;

namespace openproof::storage::postgres::async_detail {

/** @brief Closed set of operations permitted on a fixed-mode connection.
 * @warning Request-derived SQL, session commands and migration scripts are excluded.
 */
enum class FixedOperation { None, Access, UserInfo, Client, Membership, SessionUse, Readiness, Count };

/** @brief Owned SQL result projection; SQL NULL differs from an empty string. */
struct QueryRows final {
    // SQL NULL is semantically distinct from an empty string.
    /** Rows for this query rows. */
    std::vector<std::vector<std::optional<std::string>>> rows;
    /** Command tag for this query rows. */
    std::string commandTag;
};

/** @brief Single-owner asynchronous libpq session.
 * @pre No two operations may overlap on the same session.
 * @note Retain the connection until the pending awaitable completes.
 */
class AsyncConnection final {
public:
    AsyncConnection(const AsyncConnection&) = delete;
    AsyncConnection& operator=(const AsyncConnection&) = delete;
    AsyncConnection(AsyncConnection&&) = delete;
    AsyncConnection& operator=(AsyncConnection&&) = delete;
    /** Release the resources held by this asynchronous connection. */
    ~AsyncConnection();

    /** @brief Establishes a libpq session using nonblocking socket polling.
     * @param connectionString Owned parameters; may contain credentials.
     * @param timeout Positive establishment budget including asynchronous hostname resolution.
     * @return Exclusive ownership of the connected session on success.
     * @note Setup is serialized on an Asio strand. Conninfo scrubbing is best-effort.
     */
    static boost::asio::awaitable<std::unique_ptr<AsyncConnection>> connect(
        std::string connectionString, std::chrono::milliseconds timeout);

    /** @brief Executes parameterized SQL through nonblocking libpq I/O.
     * @param sql Trusted single statement; never concatenate untrusted input.
     * @param params Owned values, with nullopt representing SQL NULL.
     * @param timeout Positive operation budget.
     * @return Owned result rows and command tag.
     * @note Throws sanitized errors. Timeout or cancellation invalidates a
     * connection whose transaction state cannot safely be reused.
     */
    boost::asio::awaitable<QueryRows> query(
        std::string sql, std::vector<std::optional<std::string>> params,
        std::chrono::milliseconds timeout);

    /** @brief Executes a closed-catalog operation on a fixed-mode connection.
     * @details Statement identity and parameter arity are selected internally;
     * repository callers supply values only.
     * @param operation Operation.
     * @param params Params.
     * @param timeout Time budget for this operation.
     * @return An awaitable. The resulting @c QueryRows.
     */
    boost::asio::awaitable<QueryRows> queryFixed(
        FixedOperation operation, std::vector<std::optional<std::string>> params,
        std::chrono::milliseconds timeout);
    /** @return True when fixed mode is enabled. */
    [[nodiscard]] bool fixedMode() const noexcept;
    // Internal diagnostics, valid only while owning the exclusive lease.
    /** @return Prepared operation count associated with this asynchronous connection. */
    [[nodiscard]] std::size_t preparedOperationCount() const noexcept;

    /** @brief Executes trusted startup migration SQL, never request-derived SQL.
     * @pre Caller owns an open transaction and checks the final COMMIT command tag.
     * @warning Use query() for single-statement parameterized request work.
     * @param sql SQL.
     * @param timeout Time budget for this operation.
     * @return An awaitable for completion.
     */
    boost::asio::awaitable<void> executeMigrationScript(
        std::string sql,std::chrono::milliseconds timeout);

    /** @return True when the component reports a healthy state. */
    [[nodiscard]] bool healthy() const noexcept;
    /** @return True when a transaction is in progress. */
    [[nodiscard]] bool inTransaction() const noexcept;

    /** @brief Tests whether the session is healthy and transaction-idle for reuse.
     * @pre The caller has exclusive ownership; no concurrent lease sharing.
     * @return True when the connection may be returned to the reuse path.
     */
    [[nodiscard]] bool reusable() const noexcept;

private:
    friend class AsyncConnectionPool;
    void restrictToFixedOperations() noexcept;
    explicit AsyncConnection(pg_conn* handle);
    static boost::asio::awaitable<std::unique_ptr<AsyncConnection>> connectSerialized(
        std::string connectionString, std::chrono::steady_clock::time_point deadline);
    boost::asio::awaitable<QueryRows> querySerialized(
        std::string sql, std::vector<std::optional<std::string>> params,
        std::chrono::steady_clock::time_point deadline,bool migrationScript=false,
        FixedOperation operation=FixedOperation::None);
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres::async_detail
