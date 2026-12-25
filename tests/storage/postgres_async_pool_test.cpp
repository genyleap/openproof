#include <gtest/gtest.h>

#include <boost/asio.hpp>


#include <atomic>
#include <chrono>
#include <cstdlib>
#include <exception>
#include <future>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <thread>
#include <vector>

import openproof.storage.postgres.async_detail;

namespace {

namespace asio = boost::asio;

namespace pg = openproof::storage::postgres::async_detail;

using namespace std::chrono_literals;

[[nodiscard]] const char* disposableDatabase()
{
    return std::getenv("OPENPROOF_TEST_POSTGRES");
}

void requireDisposableDatabase()
{
    if (std::getenv("GITHUB_ACTIONS")) {
        FAIL() << "CI requires OPENPROOF_TEST_POSTGRES for pool regressions";
    }
}

asio::awaitable<void> failedConnectRestoresPermit(bool& repeatedFailure)
{
    // An unknown libpq setting fails before touching any socket or database.
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        "openproof_nonexistent_libpq_parameter=bad", 1U, 100ms, 100ms};
    unsigned int failures = 0U;
    for (unsigned int attempt = 0U; attempt < 2U; ++attempt) {
        try {
            auto lease = co_await pool.acquire();
            static_cast<void>(lease);
        } catch (const std::runtime_error&) {
            ++failures;
        }
    }
    repeatedFailure = failures == 2U;
}

asio::awaitable<void> boundedAcquireAndReuse(
    std::string connectionString, bool& timedOut, bool& reused)
{
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        std::move(connectionString), 1U, 30ms, 2s};
    EXPECT_EQ(pool.capacity(), 1U);
    {
        auto first = co_await pool.acquire();
        EXPECT_TRUE(first.connection().reusable());
        try {
            // With its only lease held, a concurrent acquire must suspend
            // instead of blocking a reactor worker in condition_variable.
            auto second = co_await pool.acquire();
            static_cast<void>(second);
        } catch (const std::runtime_error&) {
            timedOut = true;
        }
        EXPECT_TRUE(first.connection().reusable());
    }
    auto next = co_await pool.acquire();
    auto rows = co_await next.connection().query("SELECT 7::text", {}, 2s);
    reused = next.connection().reusable()
        && rows.rows.size() == 1U && rows.rows[0].size() == 1U
        && rows.rows[0][0] == "7";
}

asio::awaitable<void> directAcquirePreservesLazyAdmissionAndDeadline(
    std::string connectionString)
{
    using Clock = std::chrono::steady_clock;
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        std::move(connectionString), 1U, 100ms, 2s};
    {
        // Construct and discard an unstarted awaitable. It must not take
        // the only slot or initiate any connection establishment.
        auto abandoned = pool.acquire();
        EXPECT_TRUE(abandoned.valid());
        auto first = co_await pool.acquire(Clock::now() + 2s);
        EXPECT_TRUE(first.connection().reusable());
    }
    auto expired = pool.acquire(Clock::now() - 1ms);
    bool denied = false;
    try {
        auto lease = co_await std::move(expired);
        static_cast<void>(lease);
    } catch (const std::runtime_error&) {
        denied = true;
    }
    EXPECT_TRUE(denied);
    auto next = co_await pool.acquire(Clock::now() + 2s);
    const auto result = co_await next.connection().query("SELECT 31::text", {}, 2s);
    EXPECT_EQ(result.rows.size(), 1U);
    if (result.rows.size() == 1U && result.rows.front().size() == 1U) {
        EXPECT_EQ(result.rows.front().front(), "31");
    } else {
        ADD_FAILURE() << "Unexpected PostgreSQL result shape";
    }
    EXPECT_TRUE(next.connection().reusable());
}

asio::awaitable<void> recycledLeaseClearsSessionState(
    std::string connectionString, bool& cleared)
{
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        std::move(connectionString), 1U, 1s, 2s};
    constexpr auto marker = "openproof_previous_tenant_marker";
    {
        auto first = co_await pool.acquire();
        static_cast<void>(co_await first.connection().query(
            "SET application_name = 'openproof_previous_tenant_marker'", {}, 2s));
        const auto before = co_await first.connection().query(
            "SELECT current_setting('application_name')", {}, 2s);
        EXPECT_EQ(before.rows[0][0], marker);
    }
    auto next = co_await pool.acquire();
    const auto after = co_await next.connection().query(
        "SELECT current_setting('application_name')", {}, 2s);
    cleared = after.rows.size() == 1U && after.rows[0].size() == 1U
        && after.rows[0][0] != marker && next.connection().reusable();
}

asio::awaitable<void> staleRecycledLeaseRecovers(std::string connectionString)
{
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        connectionString, 1U, 1s, 2s};
    std::string backend;
    {
        auto lease = co_await pool.acquire();
        const auto result = co_await lease.connection().query(
            "SELECT pg_backend_pid()::text", {}, 2s);
        if (result.rows.size() != 1U || result.rows.front().size() != 1U
            || !result.rows.front().front()) {
            ADD_FAILURE() << "Unexpected backend PID result";
            co_return;
        }
        backend = *result.rows.front().front();
    }
    // Kill only the backend created above in the disposable test database.
    // This invalidates an idle, returned connection without informing libpq.
    auto control = co_await pg::AsyncConnection::connect(connectionString, 2s);
    std::vector<std::optional<std::string>> parameters{backend};
    const auto terminated = co_await control->query(
        "SELECT pg_terminate_backend($1::integer, 1000)::text", std::move(parameters), 2s);
    if (terminated.rows.size() != 1U || terminated.rows.front().size() != 1U
        || terminated.rows.front().front() != "true") {
        ADD_FAILURE() << "Disposable backend did not terminate";
        co_return;
    }
    auto replacement = co_await pool.acquire(std::chrono::steady_clock::now() + 2s);
    const auto result = co_await replacement.connection().query(
        "SELECT pg_backend_pid()::text, 29::text", {}, 2s);
    if (result.rows.size() != 1U || result.rows.front().size() != 2U) {
        ADD_FAILURE() << "Unexpected replacement query result";
        co_return;
    }
    EXPECT_NE(result.rows.front()[0], backend);
    EXPECT_EQ(result.rows.front()[1], "29");
    EXPECT_TRUE(replacement.connection().reusable());
}

asio::awaitable<void> uncommittedLeaseIsReplaced(
    std::string connectionString, bool& freshLease)
{
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        std::move(connectionString), 1U, 1s, 2s};
    {
        auto lease = co_await pool.acquire();
        static_cast<void>(co_await lease.connection().query("BEGIN", {}, 2s));
        EXPECT_FALSE(lease.connection().reusable());
    }
    auto replacement = co_await pool.acquire();
    const auto result = co_await replacement.connection().query(
        "SELECT 23::text", {}, 2s);
    freshLease = replacement.connection().reusable()
        && result.rows.size() == 1U && result.rows[0].size() == 1U
        && result.rows[0][0] == "23";
}

asio::awaitable<void> poisonedLeaseIsReplaced(
    std::string connectionString, bool& deniedPoison, bool& freshLease)
{
    pg::AsyncConnectionPool pool{co_await asio::this_coro::executor,
        std::move(connectionString), 1U, 1s, 2s};
    {
        auto lease = co_await pool.acquire();
        static_cast<void>(co_await lease.connection().query("BEGIN", {}, 2s));
        try {
            static_cast<void>(co_await lease.connection().query(
                "SELECT 1 / 0", {}, 2s));
        } catch (const std::runtime_error&) {
            deniedPoison = !lease.connection().reusable();
        }
    }
    // The returned permit must not contain the aborted PGconn.
    auto replacement = co_await pool.acquire();
    const auto result = co_await replacement.connection().query(
        "SELECT 17::text", {}, 2s);
    freshLease = replacement.connection().reusable()
        && result.rows.size() == 1U && result.rows[0].size() == 1U
        && result.rows[0][0] == "17";
}

asio::awaitable<void> contendForExclusiveSlot(pg::AsyncConnectionPool& pool,
    std::atomic<unsigned int>& active, std::atomic<unsigned int>& completed)
{
    for (unsigned int iteration=0; iteration<5U; ++iteration) {
        auto lease = co_await pool.acquire();
        const auto previous = active.fetch_add(1U);
        EXPECT_EQ(previous, 0U);
        struct Exit final {
            std::atomic<unsigned int>& count;
            ~Exit() { count.fetch_sub(1U); }
        } exit{active};
        const auto rows = co_await lease.connection().query("SELECT 11::text", {}, 2s);
        EXPECT_EQ(rows.rows.size(), 1U);
        if (rows.rows.size()==1U && rows.rows.front().size()==1U) {
            EXPECT_EQ(rows.rows.front().front(), "11");
        }
        completed.fetch_add(1U);
    }
}

asio::awaitable<void> holdAndCancelWaiter(pg::AsyncConnectionPool& pool,
    asio::cancellation_signal& signal)
{
    auto lease = co_await pool.acquire();
    // Let the waiters attempt admission while this slot remains held.
    asio::steady_timer hold{co_await asio::this_coro::executor};
    hold.expires_after(20ms);
    co_await hold.async_wait(asio::use_awaitable);
    signal.emit(asio::cancellation_type::terminal);
    hold.expires_after(20ms);
    co_await hold.async_wait(asio::use_awaitable);
}

asio::awaitable<void> waitAfterHolderStarts(pg::AsyncConnectionPool& pool)
{
    asio::steady_timer delay{co_await asio::this_coro::executor};
    delay.expires_after(10ms);
    co_await delay.async_wait(asio::use_awaitable);
    auto lease=co_await pool.acquire();
    EXPECT_TRUE(lease.connection().reusable());
}
// The original wake-only policy lets the releasing coroutine acquire again
// before an already-due notification executes. Reserve the slot for the
// registered waiter before waking it. This does not change SQL privileges
// or the configured deadline/capacity.
struct HandoffOrder final {
    bool holderReady = false;
    bool earlierStarted = false;
    std::vector<unsigned int> acquired;
};

asio::awaitable<void> earlierContender(pg::AsyncConnectionPool& pool, HandoffOrder& state)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    const auto startDeadline = std::chrono::steady_clock::now() + 2s;
    while (!state.holderReady) {
        if (std::chrono::steady_clock::now() >= startDeadline)
            throw std::runtime_error{"Holder did not acquire the test permit"};
        tick.expires_after(1ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
    state.earlierStarted = true;
    auto lease = co_await pool.acquire();
    state.acquired.push_back(1U);
    EXPECT_TRUE(lease.connection().reusable());
}

asio::awaitable<void> holderThenNewcomer(pg::AsyncConnectionPool& pool, HandoffOrder& state)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    {
        auto holder = co_await pool.acquire();
        state.holderReady = true;
        const auto startDeadline = std::chrono::steady_clock::now() + 2s;
        while (!state.earlierStarted) {
            if (std::chrono::steady_clock::now() >= startDeadline)
                throw std::runtime_error{"Earlier waiter did not start"};
            tick.expires_after(1ms);
            co_await tick.async_wait(asio::use_awaitable);
        }
        // Let the earlier coroutine enter the pool's wait queue while the
        // only permit is still held, using a single io_context runner.
        tick.expires_after(20ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
    // No intervening yield: the returned slot must already be reserved for
    // the earlier waiter when this acquire begins.
    auto late = co_await pool.acquire();
    state.acquired.push_back(2U);
    EXPECT_TRUE(late.connection().reusable());
}

struct ModeHandoffState final {
    bool holderReady = false;
    bool generalStarted = false;
    bool fixedStarted = false;
    bool holderPrepared = false;
    bool fixedRetainedPreparedSession = false;
    std::vector<unsigned int> acquired;
};

asio::awaitable<void> generalModeWaiter(
    pg::AsyncConnectionPool& pool, ModeHandoffState& state)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!state.holderReady) {
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error{"Fixed holder did not acquire the test permit"};
        tick.expires_after(1ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
    state.generalStarted = true;
    auto lease = co_await pool.acquire();
    state.acquired.push_back(1U);
    const auto result = co_await lease.connection().query("SELECT 1::text", {}, 2s);
    EXPECT_EQ(result.rows.size(), 1U);
}

asio::awaitable<void> fixedModeWaiter(
    pg::AsyncConnectionPool& pool, ModeHandoffState& state)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!state.generalStarted) {
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error{"General waiter did not start"};
        tick.expires_after(1ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
    state.fixedStarted = true;
    auto lease = co_await pool.acquireFixed(std::chrono::steady_clock::now() + 2s);
    state.acquired.push_back(2U);
    state.fixedRetainedPreparedSession =
        lease.connection().fixedMode() && lease.connection().preparedOperationCount() > 0U;
    const auto result = co_await lease.connection().queryFixed(
        pg::FixedOperation::Readiness, {}, 2s);
    EXPECT_EQ(result.rows.size(), 1U);
}

asio::awaitable<void> fixedModeHolderReleasesToCompatibleWaiter(
    pg::AsyncConnectionPool& pool, ModeHandoffState& state)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    {
        auto holder = co_await pool.acquireFixed(std::chrono::steady_clock::now() + 2s);
        const auto result = co_await holder.connection().queryFixed(
            pg::FixedOperation::Readiness, {}, 2s);
        EXPECT_EQ(result.rows.size(), 1U);
        state.holderPrepared = holder.connection().preparedOperationCount() > 0U;
        state.holderReady = true;
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!state.fixedStarted) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error{"Fixed waiter did not start"};
            tick.expires_after(1ms);
            co_await tick.async_wait(asio::use_awaitable);
        }
        tick.expires_after(20ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
}

struct CancelledHandoff final {
    bool holderReady = false;
    bool firstStarted = false;
    bool followingStarted = false;
    bool followingAcquired = false;
};

asio::awaitable<void> cancellationContender(pg::AsyncConnectionPool& pool,
    CancelledHandoff& state, bool first)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!state.holderReady || (!first && !state.firstStarted)) {
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error{"Handoff test predecessor did not start"};
        tick.expires_after(1ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
    if (first) state.firstStarted = true;
    else state.followingStarted = true;
    auto lease = co_await pool.acquire();
    if (!first) state.followingAcquired = true;
    EXPECT_TRUE(lease.connection().reusable());
}

asio::awaitable<void> releaseThenCancelSelected(pg::AsyncConnectionPool& pool,
    CancelledHandoff& state, asio::cancellation_signal& signal)
{
    asio::steady_timer tick{co_await asio::this_coro::executor};
    {
        auto holder = co_await pool.acquire();
        state.holderReady = true;
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!state.firstStarted || !state.followingStarted) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error{"Handoff test waiters did not start"};
            tick.expires_after(1ms);
            co_await tick.async_wait(asio::use_awaitable);
        }
        tick.expires_after(20ms);
        co_await tick.async_wait(asio::use_awaitable);
    }
    // Release has reserved the oldest waiter's permit and posted its wakeup.
    // In this single-threaded io_context the wake cannot yet execute.
    signal.emit(asio::cancellation_type::terminal);
}

} // namespace

TEST(PostgresAsyncPoolTest, ReturnedSlotIsReservedForEarlierWaiter)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    pg::AsyncConnectionPool pool{io.get_executor(), connectionString, 1U, 2s, 2s};
    HandoffOrder state;
    auto holder = asio::co_spawn(io, holderThenNewcomer(pool, state), asio::use_future);
    auto earlier = asio::co_spawn(io, earlierContender(pool, state), asio::use_future);
    io.run();
    ASSERT_NO_THROW(holder.get());
    ASSERT_NO_THROW(earlier.get());
    EXPECT_EQ(state.acquired, (std::vector<unsigned int>{1U, 2U}));
}

TEST(PostgresAsyncPoolTest, CompatibleModeWaiterRetainsPreparedLeaseUnderBoundedHandoff)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    pg::AsyncConnectionPool pool{io.get_executor(), connectionString, 1U, 2s, 2s};
    ModeHandoffState state;
    auto holder = asio::co_spawn(io,
        fixedModeHolderReleasesToCompatibleWaiter(pool, state), asio::use_future);
    auto general = asio::co_spawn(io, generalModeWaiter(pool, state), asio::use_future);
    auto fixed = asio::co_spawn(io, fixedModeWaiter(pool, state), asio::use_future);
    io.run();
    ASSERT_NO_THROW(holder.get());
    ASSERT_NO_THROW(general.get());
    ASSERT_NO_THROW(fixed.get());
    EXPECT_TRUE(state.holderPrepared);
    EXPECT_TRUE(state.fixedRetainedPreparedSession);
    EXPECT_EQ(state.acquired, (std::vector<unsigned int>{2U, 1U}));
}

TEST(PostgresAsyncPoolTest, CancelledReservedSlotReachesFollowingWaiter)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    pg::AsyncConnectionPool pool{io.get_executor(), connectionString, 1U, 2s, 2s};
    CancelledHandoff state;
    asio::cancellation_signal signal;
    auto holder = asio::co_spawn(io, releaseThenCancelSelected(pool, state, signal),
        asio::use_future);
    auto first = asio::co_spawn(io, cancellationContender(pool, state, true),
        asio::bind_cancellation_slot(signal.slot(), asio::use_future));
    auto following = asio::co_spawn(io, cancellationContender(pool, state, false),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(holder.get());
    EXPECT_ANY_THROW(first.get());
    ASSERT_NO_THROW(following.get());
    EXPECT_TRUE(state.followingAcquired);
    io.restart();
    auto final = asio::co_spawn(io, waitAfterHolderStarts(pool), asio::use_future);
    io.run();
    EXPECT_NO_THROW(final.get());
}

TEST(PostgresAsyncPoolTest, EventDrivenContentionPreservesExclusiveSlots)
{
    const char* connectionString=disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP()<<"No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    pg::AsyncConnectionPool pool{io.get_executor(),connectionString,1U,2s,2s};
    std::atomic<unsigned int> active{0U},completed{0U};
    std::vector<std::future<void>> futures;
    for (unsigned int i=0;i<8U;++i) {
        futures.emplace_back(asio::co_spawn(io,contendForExclusiveSlot(pool,active,completed),
            asio::use_future));
    }
    std::thread other([&io]{io.run();});
    io.run();
    other.join();
    for (auto& future : futures) {
        EXPECT_NO_THROW(future.get());
    }
    EXPECT_EQ(active.load(),0U);
    EXPECT_EQ(completed.load(),40U);
}

TEST(PostgresAsyncPoolTest, EventDrivenCancelledWaiterDoesNotStrandFollowingWaiter)
{
    const char* connectionString=disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP()<<"No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    pg::AsyncConnectionPool pool{io.get_executor(),connectionString,1U,1s,2s};
    // Exercise both front removal and unlinking a waiter between two live nodes.
    for (const bool cancelMiddle : {false, true}) {
        SCOPED_TRACE(cancelMiddle);
        asio::cancellation_signal signal;
        auto holder = asio::co_spawn(io, holdAndCancelWaiter(pool, signal), asio::use_future);
        std::future<void> first;
        if (cancelMiddle) {
            first = asio::co_spawn(io, waitAfterHolderStarts(pool), asio::use_future);
        }
        auto cancelled = asio::co_spawn(io, waitAfterHolderStarts(pool),
            asio::bind_cancellation_slot(signal.slot(), asio::use_future));
        auto next = asio::co_spawn(io, waitAfterHolderStarts(pool), asio::use_future);
        io.run();
        EXPECT_NO_THROW(holder.get());
        if (first.valid()) {
            EXPECT_NO_THROW(first.get());
        }
        EXPECT_ANY_THROW(cancelled.get());
        EXPECT_NO_THROW(next.get());
        io.restart();
    }
    auto final=asio::co_spawn(io,waitAfterHolderStarts(pool),asio::use_future);
    io.run();
    EXPECT_NO_THROW(final.get());
}

TEST(PostgresAsyncPoolTest, InvalidCapacityAndDeadlinesFailClosed)
{
    asio::io_context io;
    EXPECT_THROW((pg::AsyncConnectionPool{io.get_executor(), "irrelevant",
        0U, 1s, 1s}), std::invalid_argument);
    EXPECT_THROW((pg::AsyncConnectionPool{io.get_executor(), "irrelevant",
        65U, 1s, 1s}), std::invalid_argument);
    EXPECT_THROW((pg::AsyncConnectionPool{io.get_executor(), "irrelevant",
        1U, 0ms, 1s}), std::invalid_argument);
    EXPECT_THROW((pg::AsyncConnectionPool{io.get_executor(), "irrelevant",
        1U, 1s, 0ms}), std::invalid_argument);
}

TEST(PostgresAsyncPoolTest, FailedConnectReturnsPermitWithoutBlocking)
{
    asio::io_context io;
    bool repeatedFailure = false;
    auto done = asio::co_spawn(io,
        failedConnectRestoresPermit(repeatedFailure), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
    EXPECT_TRUE(repeatedFailure);
}

TEST(PostgresAsyncPoolTest, TimedAcquireReturnsPermitForSubsequentLease)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    bool timedOut = false;
    bool reused = false;
    auto done = asio::co_spawn(io, boundedAcquireAndReuse(
        connectionString, timedOut, reused), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
    EXPECT_TRUE(timedOut);
    EXPECT_TRUE(reused);
}

TEST(PostgresAsyncPoolTest, DirectAcquirePreservesLazyAdmissionAndDeadline)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    auto done = asio::co_spawn(io,
        directAcquirePreservesLazyAdmissionAndDeadline(connectionString), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
}

TEST(PostgresAsyncPoolTest, RecycledConnectionClearsPriorTenantSessionState)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    bool cleared = false;
    auto done = asio::co_spawn(io, recycledLeaseClearsSessionState(
        connectionString, cleared), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
    EXPECT_TRUE(cleared);
}

TEST(PostgresAsyncPoolTest, OpenTransactionCannotLeakIntoNextLease)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    bool freshLease = false;
    auto done = asio::co_spawn(io, uncommittedLeaseIsReplaced(
        connectionString, freshLease), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
    EXPECT_TRUE(freshLease);
}

TEST(PostgresAsyncPoolTest, AbortedTransactionReopensPhysicalConnection)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    bool deniedPoison = false;
    bool freshLease = false;
    auto done = asio::co_spawn(io, poisonedLeaseIsReplaced(
        connectionString, deniedPoison, freshLease), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
    EXPECT_TRUE(deniedPoison);
    EXPECT_TRUE(freshLease);
}

TEST(PostgresAsyncPoolTest, StaleRecycledConnectionRecoversWithinFirstAcquire)
{
    const char* connectionString = disposableDatabase();
    if (!connectionString || !*connectionString) {
        requireDisposableDatabase();
        GTEST_SKIP() << "No disposable PostgreSQL integration database configured";
    }
    asio::io_context io;
    auto done = asio::co_spawn(io, staleRecycledLeaseRecovers(connectionString), asio::use_future);
    io.run();
    ASSERT_NO_THROW(done.get());
}
