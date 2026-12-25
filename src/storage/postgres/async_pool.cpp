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

    // Each contended acquisition reserves a real RAII slot before its
    // notification is posted. New acquisitions cannot steal that slot.
    // Membership and the reserved token are protected by waitersMutex;
    // the timer and notification flag remain on the waiter's strand.
    struct Waiter final {
        explicit Waiter(asio::any_io_executor executorValue, bool fixedValue)
            : executor(std::move(executorValue)), timer(executor), fixed(fixedValue) {}
        const asio::any_io_executor executor;
        asio::steady_timer timer;
        const bool fixed;
        std::size_t modeAffinityBypasses = 0U;
        std::optional<std::list<std::shared_ptr<Waiter>>::iterator> position;
        SlotToken reserved;
        bool notified = false;
    };

    static void wake(std::shared_ptr<Waiter> waiter) noexcept
    {
        auto executor = waiter->executor;
        asio::post(executor, [waiter = std::move(waiter)] {
            waiter->notified = true;
            waiter->timer.cancel();
        });
    }

    // The two queues still share exactly the original number of permits.
    // Publish a returned permit under the same lock as waiter registration.
    // Prefer a compatible mode without bypassing any waiter more than eight
    // times; otherwise preserve FIFO handoff.
    bool returnSlot(SlotToken& token) noexcept
    {
        std::shared_ptr<Waiter> selected;
        {
            std::lock_guard guard{waitersMutex};
            const auto* slot = static_cast<const Slot*>(token.get());
            if (!slot) std::terminate();
            if (waiters.empty()) {
                auto& queue = slot->connection && slot->connection->fixedMode()
                    ? fixedSlots : slots;
                return queue.try_send(boost::system::error_code{}, std::move(token));
            }
            auto selectedPosition = waiters.begin();
            if (slot->connection) {
                constexpr std::size_t maximumModeAffinitySkips = 8U;
                std::size_t olderWaitersSkipped = 0U;
                for (auto candidate = waiters.begin(); candidate != waiters.end(); ++candidate) {
                    if ((*candidate)->fixed == slot->connection->fixedMode()) {
                        selectedPosition = candidate;
                        break;
                    }
                    if ((*candidate)->modeAffinityBypasses >= maximumModeAffinitySkips
                        || olderWaitersSkipped == maximumModeAffinitySkips) break;
                    ++olderWaitersSkipped;
                }
                for (auto skipped = waiters.begin(); skipped != selectedPosition; ++skipped)
                    ++(*skipped)->modeAffinityBypasses;
            }
            selected = std::move(*selectedPosition);
            selected->position.reset();
            waiters.erase(selectedPosition);
            if (selected->reserved) std::terminate();
            selected->reserved = std::move(token);
        }
        // Never call a timer or the recovery deleter while holding the mutex.
        wake(std::move(selected));
        return true;
    }

    // Cancelled reservations return the exclusive slot through the very same
    // ownership path; this may hand it to the next live waiter.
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
            delete static_cast<Slot*>(recovered.release());
            std::terminate();
        }
    }

    // Caller holds waitersMutex. Prefer a compatible physical connection.
    // Mode mismatch still requires isolation-preserving replacement later.
    SlotToken tryTakeIdle(bool fixed)
    {
        const auto take=[](SlotChannel& queue) {
            SlotToken permit;
            boost::system::error_code channelError;
            const bool received=queue.try_receive(
                [&](boost::system::error_code error,SlotToken value) {
                    channelError=error;
                    permit=std::move(value);
                });
            if (received && (channelError || !permit)) {
                // A channel error cannot legitimately carry a nonempty slot.
                // Treat violation of the ownership invariant as fatal rather
                // than destroying a recoverable permit under waitersMutex.
                if (permit) std::terminate();
                throw std::runtime_error{"Async PostgreSQL pool returned an invalid permit"};
            }
            return permit;
        };
        auto permit=take(fixed?fixedSlots:slots);
        if (!permit) permit=take(fixed?slots:fixedSlots);
        return permit;
    }

    SlotToken tryTake(bool fixed)
    {
        std::lock_guard guard{waitersMutex};
        if (!waiters.empty()) return {};
        return tryTakeIdle(fixed);
    }

    struct Registration final {
        State& state;
        std::shared_ptr<Waiter> waiter;

        Registration(State& owner, std::shared_ptr<Waiter> value, bool fixed)
            : state(owner), waiter(std::move(value))
        {
            std::lock_guard guard{state.waitersMutex};
            if (state.waiters.empty()) waiter->reserved = state.tryTakeIdle(fixed);
            if (!waiter->reserved)
                waiter->position = state.waiters.insert(state.waiters.end(), waiter);
        }

        SlotToken takeReserved() noexcept
        {
            std::lock_guard guard{state.waitersMutex};
            return std::move(waiter->reserved);
        }

        ~Registration() noexcept
        {
            SlotToken unclaimed;
            {
                std::lock_guard guard{state.waitersMutex};
                if (waiter->position) {
                    state.waiters.erase(*waiter->position);
                    waiter->position.reset();
                }
                unclaimed = std::move(waiter->reserved);
            }
            // The token recovers only after the lock has been released.
        }
        Registration(const Registration&) = delete;
        Registration& operator=(const Registration&) = delete;
    };

    static asio::awaitable<SlotToken> waitForPermit(
        std::shared_ptr<State> state, std::chrono::steady_clock::time_point deadline,bool fixed)
    {
        auto executor = co_await asio::this_coro::executor;
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
        auto waiter = std::make_shared<Waiter>(executor, fixed);
        waiter->timer.expires_at(deadline);
        Registration registration{*state, waiter, fixed};
        // Registration atomically observes idle capacity or joins the FIFO.
        // A posted notification on this strand cannot run before async_wait.
        auto permit = registration.takeReserved();
        if (!permit) {
            boost::system::error_code error;
            co_await waiter->timer.async_wait(
                asio::redirect_error(asio::use_awaitable, error));
            if (!error || std::chrono::steady_clock::now() >= deadline)
                throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
            const auto cancellation = co_await asio::this_coro::cancellation_state;
            if (error != asio::error::operation_aborted || !waiter->notified
                || cancellation.cancelled() != asio::cancellation_type::none)
                throw std::runtime_error{"Async PostgreSQL pool acquisition cancelled"};
            permit = registration.takeReserved();
            if (!permit)
                throw std::runtime_error{"Async PostgreSQL pool returned an invalid permit"};
        }
        const auto cancellation = co_await asio::this_coro::cancellation_state;
        if (cancellation.cancelled() != asio::cancellation_type::none)
            throw std::runtime_error{"Async PostgreSQL pool acquisition cancelled"};
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error{"Async PostgreSQL pool acquisition timed out"};
        co_return std::move(permit);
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
