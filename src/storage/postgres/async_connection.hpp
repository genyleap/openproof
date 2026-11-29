#pragma once

#include <boost/asio/awaitable.hpp>
#include <boost/asio/any_io_executor.hpp>

#include <array>
#include <chrono>
#include <cstdint>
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

// A closed set of SQL operations is the only capability on a fixed-mode
// connection. No request-derived SQL, session commands or migration scripts.
enum class FixedOperation { None, Access, UserInfo, Client, Membership, SessionUse, Readiness, Count };

struct QueryRows final {
    // SQL NULL is semantically distinct from an empty string.
    std::vector<std::vector<std::optional<std::string>>> rows;
    std::string commandTag;
};

class AsyncConnection final {
public:
    AsyncConnection(const AsyncConnection&) = delete;
    AsyncConnection& operator=(const AsyncConnection&) = delete;
    AsyncConnection(AsyncConnection&&) = delete;
    AsyncConnection& operator=(AsyncConnection&&) = delete;
    ~AsyncConnection();

    // PQconnectStart/PQconnectPoll use nonblocking socket polling. libpq's
    // hostname resolution may still be synchronous on some platforms; fully
    // async DNS must be verified separately before the release gate passes.
    // Connection string remains owned by the coroutine until it completes.
    static boost::asio::awaitable<std::unique_ptr<AsyncConnection>> connect(
        std::string connectionString, std::chrono::milliseconds timeout);

    // Implements the nonblocking libpq send/flush/consume/result protocol.
    // Throws sanitized errors; a timeout or cancellation invalidates the
    // connection rather than returning a PGconn with unknown transaction state.
    boost::asio::awaitable<QueryRows> query(
        std::string sql, std::vector<std::optional<std::string>> params,
        std::chrono::milliseconds timeout);

    // Fixed-mode operation: statement identity and parameter count are
    // selected internally. Only values are supplied by repository callers.
    boost::asio::awaitable<QueryRows> queryFixed(
        FixedOperation operation, std::vector<std::optional<std::string>> params,
        std::chrono::milliseconds timeout);
    // Typed token lookup: digest bytes and signed epoch milliseconds use
    // PostgreSQL binary bytea/int8 binding. Only tenant remains text.
    boost::asio::awaitable<QueryRows> queryFixedToken(
        FixedOperation operation,std::string digestHex,std::int64_t nowMilliseconds,
        std::optional<std::string> tenant,std::chrono::milliseconds timeout);
    [[nodiscard]] bool fixedMode() const noexcept;
    // Internal diagnostics, valid only while owning the exclusive lease.
    [[nodiscard]] std::size_t preparedOperationCount() const noexcept;

    // Startup-only trusted migration artifacts. Request data must always use
    // the single-statement parameterized query API above. The caller must
    // own an open transaction and check the final COMMIT command tag.
    boost::asio::awaitable<void> executeMigrationScript(
        std::string sql,std::chrono::milliseconds timeout);

    [[nodiscard]] bool healthy() const noexcept;
    [[nodiscard]] bool inTransaction() const noexcept;

    // Pool admission must require an idle transaction boundary, not merely
    // CONNECTION_OK. No caller may share the same lease concurrently.
    [[nodiscard]] bool reusable() const noexcept;

private:
    friend class AsyncConnectionPool;
    void restrictToFixedOperations() noexcept;
    explicit AsyncConnection(pg_conn* handle);
    static boost::asio::awaitable<std::unique_ptr<AsyncConnection>> connectSerialized(
        std::string connectionString, std::chrono::steady_clock::time_point deadline);
    struct TokenBinding final {
        std::array<unsigned char,32> digest;
        std::array<unsigned char,8> timestamp;
        std::optional<std::string> tenant;
    };
    boost::asio::awaitable<QueryRows> queryFixedImpl(
        FixedOperation operation,std::vector<std::optional<std::string>> params,
        std::chrono::milliseconds timeout,std::optional<TokenBinding> token={});
    boost::asio::awaitable<QueryRows> querySerialized(
        std::string sql, std::vector<std::optional<std::string>> params,
        std::chrono::steady_clock::time_point deadline,bool migrationScript=false,
        FixedOperation operation=FixedOperation::None,std::optional<TokenBinding> token={});
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres::async_detail
