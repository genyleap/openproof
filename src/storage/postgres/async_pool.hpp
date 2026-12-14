/*!
 * @file        src/storage/postgres/async_pool.hpp
 * @brief       Bounded asynchronous PostgreSQL pool.
 *
 * @details
 * Manages exclusive connection leases and asynchronous admission.
 *
 * @author      Kambiz Asadzadeh
 * @since       27 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include "async_connection.hpp"

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <optional>
#include <string>

namespace openproof::storage::postgres::async_detail {

// Unlike a raw function-pointer deleter, this POD is default-constructible.
// Asio's channel cancellation/close messages may need an empty permit token.
// A nonempty token must always carry an explicit recovery callback.

/** Returns the slot to its pool when its last exclusive owner releases it. */
struct PoolPermitDeleter final {
    /** Callback that restores a nonempty permit to its pool. */
    void (*recover)(void*) noexcept = nullptr;
    /** @param raw Opaque slot pointer. A null pointer requires no action. */
    void operator()(void* raw) const noexcept
    {
        if (!raw) return;
        if (!recover) std::terminate();
        recover(raw);
    }
};

/**
 * @brief Bounded, nonblocking PostgreSQL connection admission.
 * @details A channel token owns one exclusive slot independently of its physical
 * connection. Admission never blocks the reactor on a condition variable.
 * @note Keep the pool alive until pending acquire calls finish. Leases retain
 * shared state and can outlive the pool owner.
 */
class AsyncConnectionPool final {
    struct State;
public:
    /** @brief Move-only exclusive connection permit; destruction returns its slot. */
    class Lease final {
    public:
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        /** Transfer state from the source object. */
        Lease(Lease&&) noexcept = default;
        Lease& operator=(Lease&&) = delete;
        /** Release the checked-out connection and return its permit to the pool. */
        ~Lease() noexcept;

        /** @brief Borrows the connection; never retain it beyond the lease.
         * @pre The lease owns a connection and has not been moved from.
         * @note Do not overlap operations on the same connection.
         * @return A connection reference valid only while this lease owns the slot.
         */
        [[nodiscard]] AsyncConnection& connection() const noexcept;
    private:
        friend class AsyncConnectionPool;
        // A received slot remains an RAII permit until its Lease returns it.
        // If a cancelled async channel receive drops the slot before a Lease
        // is constructed, the slot's deleter safely restores pool capacity.
        Lease(std::shared_ptr<State> state,
              std::unique_ptr<void, PoolPermitDeleter> permit,
              std::unique_ptr<AsyncConnection> conn);
        std::shared_ptr<State> m_state;
        std::unique_ptr<void, PoolPermitDeleter> m_permit;
        std::unique_ptr<AsyncConnection> m_connection;
    };

    /** @brief Creates a bounded pool with separate admission and connect budgets.
     * @param executor Executor for asynchronous admission and connections.
     * @param connectionString Owned libpq parameters; may contain secrets.
     * @param maximumConnections Slot count in [1, 64].
     * @param acquireTimeout Positive admission timeout.
     * @param connectTimeout Positive connection establishment timeout.
     * @throws std::invalid_argument Invalid connection string, capacity or timeout.
     */
    AsyncConnectionPool(boost::asio::any_io_executor executor,
                        std::string connectionString, std::size_t maximumConnections,
                        std::chrono::milliseconds acquireTimeout,
                        std::chrono::milliseconds connectTimeout);
    AsyncConnectionPool(const AsyncConnectionPool&) = delete;
    AsyncConnectionPool& operator=(const AsyncConnectionPool&) = delete;
    /** Release the resources held by this asynchronous connection pool. */
    ~AsyncConnectionPool() = default;

    /** @brief Awaits an exclusive slot using configured admission/connect limits.
     * @return An awaitable yielding an exclusive lease. Admission and connection failures propagate to the awaiting caller.
     */
    [[nodiscard]] boost::asio::awaitable<Lease> acquire();

    /** @brief Acquires a slot within the caller monotonic deadline.
     * @param deadline Shared budget for queue admission, connect and session reset.
     * @note The budget is never restarted between these phases.
     * @return An awaitable yielding an exclusive lease. Admission and connection failures propagate to the awaiting caller.
     */
    [[nodiscard]] boost::asio::awaitable<Lease> acquire(
        std::chrono::steady_clock::time_point deadline);

    /** @brief Acquires a fixed-operation connection within the shared deadline.
     * @details Replaces the physical connection on mode transitions to isolate SQL state.
     * @param deadline Absolute deadline for this operation.
     * @return An awaitable yielding an exclusive lease for fixed operations.
     */
    [[nodiscard]] boost::asio::awaitable<Lease> acquireFixed(
        std::chrono::steady_clock::time_point deadline);
    /** @brief Returns the configured slot limit, not the current idle count.
     * @return Configured maximum number of simultaneous leases.
     */
    [[nodiscard]] std::size_t capacity() const noexcept;
    /** @brief Compares conninfo and admission/connect timeouts, not capacity.
     * @param other Pool whose connection and timeout settings are compared.
     * @return True for matching connection parameters and timeouts, irrespective of slot count.
     */
    [[nodiscard]] bool sameConnectionPolicy(const AsyncConnectionPool& other) const noexcept;

private:
    [[nodiscard]] boost::asio::awaitable<Lease> acquireImpl(
        std::optional<std::chrono::steady_clock::time_point> deadline,
        bool fixed=false);
    std::shared_ptr<State> m_state;
};

} // namespace openproof::storage::postgres::async_detail
