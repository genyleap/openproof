/*!
 * @file        src/storage/postgres/async_pool.cpp
 * @brief       Bounded asynchronous PostgreSQL pool (implementation).
 *
 * @details
 * Manages exclusive connection leases and asynchronous admission.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */


module;

#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/cancellation_state.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <cstddef>
#include <memory>
#include <list>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>

module openproof.storage.postgres.async_detail;

namespace openproof::storage::postgres::async_detail {

namespace asio = boost::asio;

struct AsyncConnectionPool::State final : std::enable_shared_from_this<State> {
    // The connection travels inside an exclusive slot, rather than being the
    // channel payload itself. A cancellation which drops a delivered payload
    // before co_await resumes must NOT permanently consume pool capacity.
    struct Slot final {
        std::weak_ptr<State> owner;
        std::unique_ptr<AsyncConnection> connection;
    };
    using SlotToken = std::unique_ptr<void, PoolPermitDeleter>;
    using SlotChannel = asio::experimental::concurrent_channel<
        void(boost::system::error_code, SlotToken)>;

    // Return tokens to the queue corresponding to the actual physical
    // connection. Empty slots remain in the general queue. Both queues
    // share the same fixed number of RAII permits, not separate budgets.
    bool returnSlot(SlotToken& token) noexcept
    {
        const auto* slot=static_cast<const Slot*>(token.get());
        if (!slot) std::terminate();
        auto& queue=slot->connection && slot->connection->fixedMode()?fixedSlots:slots;
        return queue.try_send(boost::system::error_code{},std::move(token));
    }

    [[nodiscard]] bool hasAvailableSlot() noexcept
    {
        return slots.ready() || fixedSlots.ready();
    }

    // This deleter is also installed on a slot while it is in the channel.
    // Normal channel destruction occurs after the last State strong reference
    // is gone, so weak_ptr::lock fails and frees the slot. If a cancelled
    // receiver discards an already delivered token, it is put back once.
    static void recoverSlot(void* raw) noexcept
    {
        if (!raw) return;
        auto* slot = static_cast<Slot*>(raw);
        auto state = slot->owner.lock();
        if (!state) {
            delete slot;
            return;
        }
        SlotToken recovered{raw, PoolPermitDeleter{&State::recoverSlot}};
        if (!state->returnSlot(recovered)) {
            // A full channel here violates exclusive slot accounting.
            // Do not recurse through this token's recovery deleter.
            delete static_cast<Slot*>(recovered.release());
            std::terminate();
        }
        state->notifyWaiter();
    }

    // The wait queue carries notifications only, never exclusive permits.
    // Each timer is accessed on its own serialized executor. A release
    // selects one waiter; cancellation hands an unused notification onward.
    struct Waiter final {
        explicit Waiter(asio::any_io_executor executorValue)
            : executor(std::move(executorValue)), timer(executor) {}
        const asio::any_io_executor executor;
        asio::steady_timer timer;
        // Only waitersMutex protects membership. Unlink before releasing the lock.
        std::optional<std::list<std::shared_ptr<Waiter>>::iterator> position;
        bool notified = false; // accessed only on the timer's strand
    };

    void notifyWaiter() noexcept
    {
        std::shared_ptr<Waiter> selected;
        {
            std::lock_guard guard{waitersMutex};
            if (waiters.empty()) return;
            selected = std::move(waiters.front());
            selected->position.reset();
            waiters.pop_front();
        }
        // Posting, not dispatching, also protects registration followed by
        // the second try_receive and async_wait initiation from lost wakeups.
        // Read immutable executor metadata, not the concurrently used timer.
        auto executor = selected->executor;
        asio::post(executor, [selected = std::move(selected)] {
            selected->notified = true;
            selected->timer.cancel();
        });
    }

    struct Registration final {
        State& state;
        std::shared_ptr<Waiter> waiter;

        Registration(State& owner, std::shared_ptr<Waiter> value)
            : state(owner), waiter(std::move(value))
        {
            std::lock_guard guard{state.waitersMutex};
            waiter->position = state.waiters.insert(state.waiters.end(), waiter);
        }
        ~Registration() noexcept
        {
            bool selected = false;
            {
                std::lock_guard guard{state.waitersMutex};
                selected = !waiter->position.has_value();
                if (!selected) {
                    state.waiters.erase(*waiter->position);
                    waiter->position.reset();
                }
            }
            // Pass a still-available permit onward, including when this
            // waiter consumed a different permit just before selection.
            // Never circulate wakeups while the channel is exhausted.
            if (selected && state.hasAvailableSlot()) state.notifyWaiter();
        }
        Registration(const Registration&) = delete;
        Registration& operator=(const Registration&) = delete;
    };

    SlotToken tryTake(bool fixed)
    {
        const auto take=[](SlotChannel& queue) {
            SlotToken permit;
            boost::system::error_code channelError;
            const bool received=queue.try_receive(
                [&](boost::system::error_code error,SlotToken value) {
                    channelError=error;
                    permit=std::move(value);
                });
            if (received && (channelError || !permit))
                throw std::runtime_error{"Async PostgreSQL pool returned an invalid permit"};
            return permit;
        };
        // Prefer an existing compatible physical connection. Fall back
        // immediately to the other queue rather than reserving idle slots
        // or waiting for a matching mode while capacity is available.
        auto permit=take(fixed?fixedSlots:slots);
        if (!permit) permit=take(fixed?slots:fixedSlots);
        return permit;
    }

    static asio::awaitable<SlotToken> waitForPermit(
        std::shared_ptr<State> state, std::chrono::steady_clock::time_point deadline,bool fixed)
    {
        auto executor = co_await asio::this_coro::executor;
        for (;;) {
            if (std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
            auto waiter = std::make_shared<Waiter>(executor);
            waiter->timer.expires_at(deadline);
            Registration registration{*state, waiter};
            // Register BEFORE checking availability a second time. A return
            // before registration is observed here; a later return posts a
            // wakeup on this same strand, after async_wait is initiated.
            auto permit = state->tryTake(fixed);
            if (permit) {
                if (std::chrono::steady_clock::now() >= deadline)
                    throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
                co_return std::move(permit);
            }
            boost::system::error_code error;
            co_await waiter->timer.async_wait(
                asio::redirect_error(asio::use_awaitable, error));
            if (!error || std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
            const auto cancellation = co_await asio::this_coro::cancellation_state;
            if (error != asio::error::operation_aborted || !waiter->notified
                || cancellation.cancelled() != asio::cancellation_type::none)
                throw std::runtime_error{"Async PostgreSQL pool acquisition cancelled"};
            // The notification does not own a permit. Try the channel
            // before deregistration; the guard forwards spare capacity.
            permit = state->tryTake(fixed);
            if (permit) {
                if (std::chrono::steady_clock::now() >= deadline)
                    throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
                co_return std::move(permit);
            }
        }
    }

    State(asio::any_io_executor executor, std::string connectionStringValue,
          std::size_t capacity, std::chrono::milliseconds acquireTimeoutValue,
          std::chrono::milliseconds connectTimeoutValue)
        : slots(executor,capacity),
          fixedSlots(std::move(executor),capacity),
          connectionString(std::move(connectionStringValue)),
          maximumConnections(capacity),
          acquireTimeout(acquireTimeoutValue),
          connectTimeout(connectTimeoutValue) {}

    void initialize()
    {
        // A null physical connection is an exclusive permit for a lazy
        // nonblocking connect. initialize() runs only after shared ownership
        // exists, allowing every slot to carry a recovery-safe weak owner.
        for (std::size_t index = 0U; index < maximumConnections; ++index) {
            SlotToken slot{static_cast<void*>(new Slot{weak_from_this(), {}}),
                           PoolPermitDeleter{&State::recoverSlot}};
            if (!slots.try_send(boost::system::error_code{}, std::move(slot))) {
                throw std::runtime_error{"Unable to initialize async PostgreSQL pool"};
            }
        }
    }

    ~State() noexcept
    {
        // Reconnect credentials are held for this pool's lifetime. Scrub
        // the owned buffer at disposal, without claiming to erase libpq or
        // allocator copies that may still exist elsewhere in the process.
        volatile char* bytes = connectionString.data();
        for (std::size_t i = 0U; i < connectionString.size(); ++i) {
            bytes[i] = '\0';
        }
    }

    SlotChannel slots;
    SlotChannel fixedSlots;
    std::mutex waitersMutex;
    std::list<std::shared_ptr<Waiter>> waiters;
    // Required for lazy reconnection; never expose, emit to logs or serialize.
    // Before public repository adoption, replace this string with the
    // foundation's secret-storage abstraction and avoid excess copies.
    std::string connectionString;
    std::size_t maximumConnections;
    std::chrono::milliseconds acquireTimeout;
    std::chrono::milliseconds connectTimeout;
};

AsyncConnectionPool::Lease::Lease(
    std::shared_ptr<State> state, State::SlotToken permit,
    std::unique_ptr<AsyncConnection> conn)
    : m_state(std::move(state)), m_permit(std::move(permit)),
      m_connection(std::move(conn)) {}

AsyncConnectionPool::Lease::~Lease() noexcept
{
    if (!m_state) return;
    // Every acquired permit must return even if connect/query throws. Poisoned
    // or aborted transactions become null slots, never an inherited PGconn.
    if (m_connection && !m_connection->reusable()) m_connection.reset();
    auto* slot = static_cast<State::Slot*>(m_permit.get());
    if (!slot) std::terminate();
    slot->connection = std::move(m_connection);
    const bool returned=m_state->returnSlot(m_permit);
    // If channel lifetime/slot accounting breaks, fail closed rather than
    // accidentally sharing the same physical connection with another lease.
    if (!returned) std::terminate();
    m_state->notifyWaiter();
}

AsyncConnection& AsyncConnectionPool::Lease::connection() const noexcept
{
    return *m_connection;
}

AsyncConnectionPool::AsyncConnectionPool(
    asio::any_io_executor executor, std::string connectionString,
    std::size_t maximumConnections, std::chrono::milliseconds acquireTimeout,
    std::chrono::milliseconds connectTimeout)
{
    if (connectionString.empty() || connectionString.contains('\0')
        || maximumConnections == 0U || maximumConnections > 64U
        || acquireTimeout <= std::chrono::milliseconds::zero()
        || connectTimeout <= std::chrono::milliseconds::zero()) {
        throw std::invalid_argument{"Invalid async PostgreSQL pool configuration"};
    }
    m_state = std::make_shared<State>(
        std::move(executor), std::move(connectionString), maximumConnections,
        acquireTimeout, connectTimeout);
    m_state->initialize();
}

asio::awaitable<AsyncConnectionPool::Lease> AsyncConnectionPool::acquire()
{
    // Forward the lazy awaitable directly: no additional coroutine frame,
    // suspension or cancellation boundary for an otherwise empty wrapper.
    return acquireImpl(std::nullopt);
}

asio::awaitable<AsyncConnectionPool::Lease> AsyncConnectionPool::acquire(
    std::chrono::steady_clock::time_point deadline)
{
    return acquireImpl(deadline);
}

asio::awaitable<AsyncConnectionPool::Lease> AsyncConnectionPool::acquireFixed(
    std::chrono::steady_clock::time_point deadline)
{
    return acquireImpl(deadline,true);
}

asio::awaitable<AsyncConnectionPool::Lease> AsyncConnectionPool::acquireImpl(
    std::optional<std::chrono::steady_clock::time_point> deadline,bool fixed)
{
    auto state = m_state;
    // A caller-level deadline must never be restarted between different
    // stages of acquiring a reusable connection. Reject an expired deadline
    // before touching the channel or initiating any network operation.
    const auto bounded = [deadline](std::chrono::milliseconds configured) {
        if (!deadline) return configured;
        const auto now = std::chrono::steady_clock::now();
        if (now >= *deadline) {
            throw std::runtime_error{"Async PostgreSQL operation deadline expired"};
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - now);
        // Millisecond-based libpq connection APIs cannot enforce a smaller
        // positive remainder. Fail closed instead of extending an absolute
        // deadline by rounding a sub-millisecond budget up to 1 ms.
        if (remaining <= std::chrono::milliseconds::zero()) {
            throw std::runtime_error{"Async PostgreSQL operation deadline expired"};
        }
        return std::min(configured, remaining);
    };

    const auto admissionTimeout = bounded(state->acquireTimeout);
    const auto startedAt = std::chrono::steady_clock::now();
    const auto availableClockRange =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::time_point::max() - startedAt);
    const auto admissionDeadline = admissionTimeout >= availableClockRange
        ? std::chrono::steady_clock::time_point::max()
        : startedAt + admissionTimeout;

    // Preserve the cancellation-safe synchronous channel handoff. Only
    // contended acquisitions register a separate notification timer. The
    // fast path allocates no waiter, strand or periodic polling timer.
    if (std::chrono::steady_clock::now() >= admissionDeadline)
        throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
    auto permit = state->tryTake(fixed);
    if (!permit) {
        auto executor = co_await asio::this_coro::executor;
        permit = co_await asio::co_spawn(asio::make_strand(executor),
            State::waitForPermit(state, admissionDeadline,fixed), asio::use_awaitable);
    }
    if (!permit || std::chrono::steady_clock::now() >= admissionDeadline)
        throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
    auto* slot = static_cast<State::Slot*>(permit.get());
    auto connection = std::move(slot->connection);
    Lease lease{state, std::move(permit), std::move(connection)};
    // A general SQL lease may have changed arbitrary session state.
    // Never promote it to fixed mode, and never expose prepared-mode
    // connection state to general SQL. The same permit owns replacement.
    if (lease.m_connection && lease.m_connection->fixedMode()!=fixed)
        lease.m_connection.reset();
    // Session preflight and a replacement connect share one budget, not
    // two independent connect timeouts. The caller's deadline remains the
    // outer bound even after waiting for a pool permit.
    const auto connectionTimeout = bounded(state->connectTimeout);
    const auto connectingAt = std::chrono::steady_clock::now();
    const auto connectionClockRange =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::time_point::max() - connectingAt);
    const auto connectionDeadline = connectionTimeout >= connectionClockRange
        ? std::chrono::steady_clock::time_point::max()
        : connectingAt + connectionTimeout;
    const auto connectionBudget = [&] {
        const auto now = std::chrono::steady_clock::now();
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            connectionDeadline - now);
        if (remaining <= std::chrono::milliseconds::zero())
            throw std::runtime_error{"Async PostgreSQL connection deadline expired"};
        return bounded(remaining);
    };

    if (lease.m_connection && !fixed) {
        // PQTRANS_IDLE does not prove session isolation: SET ROLE, session
        // GUCs, temporary objects and advisory locks can outlive COMMIT.
        // Reset every recycled connection before handing it to a tenant.
        try {
            static_cast<void>(co_await lease.m_connection->query(
                "DISCARD ALL", {}, connectionBudget()));
        } catch (const std::runtime_error&) {
            // An idle socket may still appear healthy to libpq after a
            // database restart. Discard it before trying one fresh session.
            // No application SQL has run, so this cannot replay a mutation.
            lease.m_connection.reset();
        }
    }
    if (!lease.m_connection) {
        const auto cancellation = co_await asio::this_coro::cancellation_state;
        if (cancellation.cancelled() != asio::cancellation_type::none)
            throw std::runtime_error{"Async PostgreSQL pool acquisition cancelled"};
        // Failed/cancelled connection attempts return a null permit via RAII.
        lease.m_connection = co_await AsyncConnection::connect(
            state->connectionString, connectionBudget());
        if (fixed) lease.m_connection->restrictToFixedOperations();
    }
    // Never return a lease after the original budget expires.
    static_cast<void>(connectionBudget());
    co_return std::move(lease);
}

bool AsyncConnectionPool::sameConnectionPolicy(const AsyncConnectionPool& other) const noexcept
{
    return m_state->connectionString==other.m_state->connectionString
        && m_state->acquireTimeout==other.m_state->acquireTimeout
        && m_state->connectTimeout==other.m_state->connectTimeout;
}

std::size_t AsyncConnectionPool::capacity() const noexcept
{
    return m_state->maximumConnections;
}

} // namespace openproof::storage::postgres::async_detail
