#include <gtest/gtest.h>

#include <boost/asio.hpp>

#include "async_connection.hpp"

#include <chrono>
#include <cstdlib>
#include <exception>
#include <future>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <typeinfo>
#include <utility>
#include <vector>

namespace {
namespace asio = boost::asio;
namespace pg = openproof::storage::postgres::async_detail;
using namespace std::chrono_literals;

asio::awaitable<void> queryWithParameter(
    std::string connectionString, std::optional<pg::QueryRows>& rows)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    auto reply = co_await connection->query(
        "SELECT $1::text", {"native-async-pg"}, 2s);
    rows.emplace(std::move(reply));
}

asio::awaitable<void> queryWithNull(
    std::string connectionString, std::optional<pg::QueryRows>& rows)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    auto response = co_await connection->query(
        "SELECT $1::text, $2::text", {std::nullopt, std::string{}}, 2s);
    rows.emplace(std::move(response));
}

asio::awaitable<void> queryWithDeadline(
    std::string connectionString, bool& failedAsExpected, bool& safelyDiscarded)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    try {
        static_cast<void>(co_await connection->query(
            "SELECT pg_sleep(0.3)", {}, 15ms));
    } catch (const std::runtime_error&) {
        failedAsExpected = true;
    }
    safelyDiscarded = !connection->healthy();
}
asio::awaitable<void> transactionBoundary(
    std::string connectionString, bool& initialIdle,
    bool& blockedDuringTransaction, bool& returnedIdle)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    initialIdle = connection->reusable();
    static_cast<void>(co_await connection->query("BEGIN", {}, 2s));
    blockedDuringTransaction = !connection->reusable();
    static_cast<void>(co_await connection->query("ROLLBACK", {}, 2s));
    returnedIdle = connection->reusable();
}

asio::awaitable<void> transactionErrorInvalidatesConnection(
    std::string connectionString, bool& errorCaught, bool& rejectedLease)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    static_cast<void>(co_await connection->query("BEGIN", {}, 2s));
    try {
        static_cast<void>(co_await connection->query(
            "SELECT 1 / 0", {}, 2s));
    } catch (const std::runtime_error&) {
        errorCaught = true;
    }
    // A failed SQL statement inside a transaction must NEVER leave an
    // aborted PGconn available to another session or tenant.
    rejectedLease = !connection->healthy() && !connection->reusable();
}

asio::awaitable<void> slowQuery(
    std::string connectionString, bool& slowCompleted)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    static_cast<void>(co_await connection->query(
        "SELECT pg_sleep(0.5)", {}, 2s));
    slowCompleted = true;
}

asio::awaitable<void> independentQuery(
    std::string connectionString, const bool& slowCompleted,
    bool& fastFinishedFirst)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    const auto result = co_await connection->query(
        "SELECT 1", {}, 2s);
    fastFinishedFirst = !slowCompleted && result.rows.size() == 1U;
}

asio::awaitable<void> queryWithEmbeddedNul(
    std::string connectionString, bool& rejected, bool& remainsReusable)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    try {
        static_cast<void>(co_await connection->query(
            "SELECT $1::text", {std::string{"abc\0def", 7}}, 2s));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    remainsReusable = connection->reusable();
}

asio::awaitable<void> queryWithSqlNul(
    std::string connectionString, bool& rejected, bool& remainsReusable)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    std::string statement{"SELECT 1"};
    statement.push_back('\0');
    statement.append(" SELECT 2");
    try {
        static_cast<void>(co_await connection->query(
            std::move(statement), {}, 2s));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    remainsReusable = connection->reusable();
}

asio::awaitable<void> queryWithSqlError(
    std::string connectionString, bool& redacted, bool& discarded)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 2s);
    try {
        static_cast<void>(co_await connection->query(
            "SELECT FROM malformed_syntax", {}, 2s));
    } catch (const std::runtime_error& error) {
        // Neither statement content nor database server diagnostics should
        // appear in the exception observed by an application boundary.
        redacted = std::string{error.what()} ==
            "PostgreSQL query returned an error";
    }
    discarded = !connection->healthy();
}
asio::awaitable<void> streamingRowsPreserveResult(
    std::string connectionString, std::optional<pg::QueryRows>& rows)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 3s);
    auto result = co_await connection->query(
        "SELECT n::text FROM generate_series(1, 4) AS n", {}, 3s);
    rows.emplace(std::move(result));
}

asio::awaitable<void> partialStreamingFailureIsDiscarded(
    std::string connectionString, bool& errorCaught, bool& invalidated)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 3s);
    try {
        static_cast<void>(co_await connection->query(
            "SELECT 10 / (4 - n) FROM generate_series(1, 4) AS n", {}, 3s));
    } catch (const std::runtime_error&) {
        errorCaught = true;
    }
    invalidated = !connection->healthy() && !connection->reusable();
}

asio::awaitable<void> oversizedResultIsRejected(
    std::string connectionString, bool& bounded, bool& invalidated)
{
    auto connection = co_await pg::AsyncConnection::connect(
        std::move(connectionString), 3s);
    try {
        static_cast<void>(co_await connection->query(
            "SELECT repeat('x', 8388609)", {}, 8s));
    } catch (const std::runtime_error& error) {
        bounded = std::string_view{error.what()} ==
            "PostgreSQL result size limit exceeded";
    }
    invalidated = !connection->healthy() && !connection->reusable();
}

} // namespace

TEST(PostgresNativeCoroutineTest, ExtremeDeadlineDoesNotOverflowBeforeConninfoValidation)
{
    // A bad conninfo fails without contacting a database. The very large
    // deadline must saturate rather than overflow steady_clock arithmetic,
    // including before libpq validates its local connection parameters.
    asio::io_context context;
    auto future = asio::co_spawn(
        context,
        pg::AsyncConnection::connect(
            "openproof_intentionally_invalid_libpq_option=1",
            std::chrono::milliseconds::max()),
        asio::use_future);
    context.run();
    EXPECT_THROW(static_cast<void>(future.get()), std::runtime_error);
}

TEST(PostgresNativeCoroutineTest, ZeroDeadlineIsRejectedBeforeConnect)
{
    asio::io_context context;
    auto future = asio::co_spawn(
        context,
        pg::AsyncConnection::connect("dbname=unused", 0ms),
        asio::use_future);
    context.run();
    EXPECT_THROW(static_cast<void>(future.get()), std::invalid_argument);
}

TEST(PostgresNativeCoroutineTest, ParameterizedQueryHasRealAsyncLibpqTransport)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    std::optional<pg::QueryRows> rows;
    auto result = asio::co_spawn(context,
        queryWithParameter(connectionString, rows), asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    ASSERT_TRUE(rows.has_value());
    ASSERT_EQ(rows->rows.size(), 1U);
    ASSERT_EQ(rows->rows.front().size(), 1U);
    EXPECT_EQ(rows->rows.front().front(), "native-async-pg");
}

TEST(PostgresNativeCoroutineTest, SqlNullIsDistinctFromEmptyText)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    std::optional<pg::QueryRows> rows;
    auto result = asio::co_spawn(context,
        queryWithNull(connectionString, rows), asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    ASSERT_TRUE(rows.has_value());
    ASSERT_EQ(rows->rows.size(), 1U);
    ASSERT_EQ(rows->rows.front().size(), 2U);
    EXPECT_FALSE(rows->rows.front()[0].has_value());
    ASSERT_TRUE(rows->rows.front()[1].has_value());
    EXPECT_EQ(rows->rows.front()[1].value(), "");
}

TEST(PostgresNativeCoroutineTest, ParameterPointerTablePreservesInlineAndOverflowSemantics)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    auto exercise = [](std::string dsn) -> asio::awaitable<void> {
        auto connection = co_await pg::AsyncConnection::connect(std::move(dsn), 2s);
        for (const std::size_t count : {1U, 15U, 16U, 17U, 40U}) {
            std::string sql = "SELECT ";
            std::vector<std::optional<std::string>> params;
            for (std::size_t i = 0; i < count; ++i) {
                if (i != 0U) sql += ",";
                sql += "$" + std::to_string(i + 1U) + "::text";
                if (i % 3U == 0U) params.emplace_back(std::nullopt);
                else if (i % 3U == 1U) params.emplace_back(std::string{});
                else params.emplace_back("value-" + std::to_string(i));
            }
            const auto expected = params;
            auto reply = co_await connection->query(std::move(sql), std::move(params), 2s);
            EXPECT_EQ(reply.rows.size(), 1U);
            if (reply.rows.size() == 1U) {
                EXPECT_EQ(reply.rows.front(), expected);
            }
            EXPECT_TRUE(connection->reusable());
        }
    };
    auto result = asio::co_spawn(context, exercise(connectionString), asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
}

TEST(PostgresNativeCoroutineTest, RequestStrandPreservesQueryDeadlineAndConnectionIsolation)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    auto serialized = asio::make_strand(asio::any_io_executor{context.get_executor()});
    const auto exercise = [](std::string dsn) -> asio::awaitable<void> {
        auto executor = co_await asio::this_coro::executor;
        using RequestStrand = asio::strand<asio::any_io_executor>;
        const bool typed = executor.target_type() == typeid(RequestStrand);
        EXPECT_TRUE(typed);
        const auto* strand = typed ? executor.target<RequestStrand>() : nullptr;
        EXPECT_TRUE(strand && strand->running_in_this_thread());
        auto connection = co_await pg::AsyncConnection::connect(dsn, 2s);
        auto first = co_await connection->query("SELECT $1::text", {"strand-test"}, 250ms);
        EXPECT_EQ(first.rows.size(), 1U);
        if (first.rows.size()==1U && first.rows.front().size()==1U) {
            EXPECT_EQ(first.rows.front().front(), "strand-test");
        }
        // The first query's cancelled timer must not cancel a subsequent
        // query on the same physical connection when its old deadline passes.
        auto second = co_await connection->query("SELECT 1 FROM pg_sleep(0.4)", {}, 2s);
        EXPECT_EQ(second.rows.size(), 1U);
        EXPECT_TRUE(connection->reusable());
        bool timeout = false;
        try {
            static_cast<void>(co_await connection->query("SELECT pg_sleep(0.3)", {}, 15ms));
        } catch (const std::runtime_error&) {
            timeout = true;
        }
        EXPECT_TRUE(timeout);
        EXPECT_FALSE(connection->reusable());
        auto replacement = co_await pg::AsyncConnection::connect(std::move(dsn), 2s);
        auto result = co_await replacement->query("SELECT 1", {}, 2s);
        EXPECT_EQ(result.rows.size(), 1U);
        EXPECT_TRUE(replacement->reusable());
    };
    auto done = asio::co_spawn(serialized, exercise(connectionString), asio::use_future);
    // Exercise the strand with a genuinely multithreaded execution context.
    std::thread other([&context] { context.run(); });
    context.run();
    other.join();
    ASSERT_NO_THROW(done.get());
}

TEST(PostgresNativeCoroutineTest, QueryCancellationCancelsReadinessAndPoisonsConnection)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    auto serialized = asio::make_strand(asio::any_io_executor{context.get_executor()});
    asio::cancellation_signal signal;
    const auto exercise = [](std::string dsn, asio::cancellation_signal& cancelSignal)
        -> asio::awaitable<void> {
        auto connection = co_await pg::AsyncConnection::connect(std::move(dsn), 2s);
        auto executor = co_await asio::this_coro::executor;
        asio::steady_timer cancelTimer{executor, 20ms};
        cancelTimer.async_wait([&cancelSignal](boost::system::error_code error) {
            if (!error) cancelSignal.emit(asio::cancellation_type::terminal);
        });
        const auto start = std::chrono::steady_clock::now();
        bool cancelled = false;
        try {
            static_cast<void>(co_await connection->query("SELECT pg_sleep(2)", {}, 3s));
        } catch (const std::exception&) {
            cancelled = true;
        }
        EXPECT_TRUE(cancelled);
        EXPECT_FALSE(connection->reusable());
        EXPECT_LT(std::chrono::steady_clock::now() - start, 1s);
    };
    auto result = asio::co_spawn(serialized, exercise(connectionString, signal),
        asio::bind_cancellation_slot(signal.slot(), asio::use_future));
    std::thread other([&context] { context.run(); });
    context.run();
    other.join();
    ASSERT_NO_THROW(result.get());
}

TEST(PostgresNativeCoroutineTest, DeadlineInvalidatesBusyConnection)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool failedAsExpected = false;
    bool safelyDiscarded = false;
    auto result = asio::co_spawn(context,
        queryWithDeadline(connectionString, failedAsExpected, safelyDiscarded),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(failedAsExpected);
    EXPECT_TRUE(safelyDiscarded);
}

TEST(PostgresNativeCoroutineTest, TransactionIsNotReusableUntilRollback)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool initialIdle = false;
    bool blockedDuringTransaction = false;
    bool returnedIdle = false;
    auto result = asio::co_spawn(context,
        transactionBoundary(connectionString, initialIdle,
            blockedDuringTransaction, returnedIdle), asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(initialIdle);
    EXPECT_TRUE(blockedDuringTransaction)
        << "A leased transaction must never be returned to another tenant";
    EXPECT_TRUE(returnedIdle);
}

TEST(PostgresNativeCoroutineTest, MigrationScriptUsesExplicitTransactionAndKeepsRequestQueriesSingleStatement)
{
    const char* connectionString=std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL()<<"CI requires disposable PostgreSQL";
        }
        GTEST_SKIP()<<"No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool rejectedOutside=false,inside=false,committed=false,ordinaryRejected=false,failedDiscarded=false;
    const auto exercise=[&]()->asio::awaitable<void>{
        auto connection=co_await pg::AsyncConnection::connect(connectionString,2s);
        try {co_await connection->executeMigrationScript("SELECT 1; SELECT 2",2s);}
        catch (const std::invalid_argument&) {rejectedOutside=connection->reusable();}
        static_cast<void>(co_await connection->query("BEGIN",{},2s));
        co_await connection->executeMigrationScript(
            "CREATE TEMP TABLE native_migration_fixture(id integer);"
            "INSERT INTO native_migration_fixture VALUES (1),(2);"
            "SELECT count(*) FROM native_migration_fixture",2s);
        const auto rows=co_await connection->query("SELECT count(*)::text FROM native_migration_fixture",{},2s);
        inside=connection->inTransaction() && rows.rows.size()==1U && rows.rows.front().size()==1U
            && rows.rows.front()[0]==std::optional<std::string>{"2"};
        const auto commit=co_await connection->query("COMMIT",{},2s);
        committed=connection->reusable() && commit.commandTag=="COMMIT";
        try {static_cast<void>(co_await connection->query("SELECT 1; SELECT 2",{},2s));}
        catch (const std::runtime_error&) {ordinaryRejected=!connection->healthy();}
        auto failing=co_await pg::AsyncConnection::connect(connectionString,2s);
        static_cast<void>(co_await failing->query("BEGIN",{},2s));
        try {co_await failing->executeMigrationScript("CREATE TEMP TABLE native_failed_migration(id integer);SELECT 1/0",2s);}
        catch (const std::runtime_error&) {failedDiscarded=!failing->healthy() && !failing->reusable();}
    };
    auto result=asio::co_spawn(context,exercise(),asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(rejectedOutside);
    EXPECT_TRUE(inside);
    EXPECT_TRUE(committed);
    EXPECT_TRUE(ordinaryRejected);
    EXPECT_TRUE(failedDiscarded);
}

TEST(PostgresNativeCoroutineTest, FailedStatementCannotReturnAbortedLease)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool errorCaught = false;
    bool rejectedLease = false;
    auto result = asio::co_spawn(context,
        transactionErrorInvalidatesConnection(
            connectionString, errorCaught, rejectedLease), asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(errorCaught);
    EXPECT_TRUE(rejectedLease)
        << "Aborted PostgreSQL transactions must never leak into another lease";
}

TEST(PostgresNativeCoroutineTest, SlowQueryDoesNotBlockIndependentSocket)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool slowCompleted = false;
    bool fastFinishedFirst = false;
    auto slow = asio::co_spawn(context,
        slowQuery(connectionString, slowCompleted), asio::use_future);
    auto fast = asio::co_spawn(context,
        independentQuery(connectionString, slowCompleted, fastFinishedFirst),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(fast.get());
    ASSERT_NO_THROW(slow.get());
    EXPECT_TRUE(slowCompleted);
    EXPECT_TRUE(fastFinishedFirst)
        << "A waiting PostgreSQL operation starved unrelated Asio work";
}

TEST(PostgresNativeCoroutineTest, EmbeddedNulTextParameterIsRejected)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool rejected = false;
    bool remainsReusable = false;
    auto result = asio::co_spawn(context,
        queryWithEmbeddedNul(connectionString, rejected, remainsReusable),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(rejected);
    EXPECT_TRUE(remainsReusable);
}

TEST(PostgresNativeCoroutineTest, EmbeddedNulSqlIsRejectedWithoutPoisoningConnection)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool rejected = false;
    bool remainsReusable = false;
    auto result = asio::co_spawn(context,
        queryWithSqlNul(connectionString, rejected, remainsReusable),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(rejected);
    EXPECT_TRUE(remainsReusable);
}

TEST(PostgresNativeCoroutineTest, SingleRowModeAccumulatesMultipleRows)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    std::optional<pg::QueryRows> rows;
    auto future = asio::co_spawn(context,
        streamingRowsPreserveResult(connectionString, rows), asio::use_future);
    context.run();
    ASSERT_NO_THROW(future.get());
    ASSERT_TRUE(rows.has_value());
    ASSERT_EQ(rows->rows.size(), 4U);
    for (std::size_t i = 0; i < 4U; ++i) {
        ASSERT_EQ(rows->rows[i].size(), 1U);
        EXPECT_EQ(rows->rows[i][0], std::to_string(i + 1U));
    }
}

TEST(PostgresNativeCoroutineTest, LateStreamingErrorInvalidatesConnection)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool errorCaught = false;
    bool invalidated = false;
    auto future = asio::co_spawn(context,
        partialStreamingFailureIsDiscarded(connectionString, errorCaught, invalidated),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(errorCaught);
    EXPECT_TRUE(invalidated);
}

TEST(PostgresNativeCoroutineTest, OversizedResultIsRejectedAndConnectionDiscarded)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool bounded = false;
    bool invalidated = false;
    auto result = asio::co_spawn(context,
        oversizedResultIsRejected(connectionString, bounded, invalidated),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(bounded);
    EXPECT_TRUE(invalidated) << "Oversized results must never enter a new lease";
}

TEST(PostgresNativeCoroutineTest, SqlErrorsAreRedactedAndConnectionDiscarded)
{
    const char* connectionString = std::getenv("OPENPROOF_TEST_POSTGRES");
    if (!connectionString || !*connectionString) {
        if (std::getenv("GITHUB_ACTIONS")) {
            FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for native libpq tests";
        }
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context context;
    bool redacted = false;
    bool discarded = false;
    auto result = asio::co_spawn(context,
        queryWithSqlError(connectionString, redacted, discarded),
        asio::use_future);
    context.run();
    ASSERT_NO_THROW(result.get());
    EXPECT_TRUE(redacted);
    EXPECT_TRUE(discarded);
}
