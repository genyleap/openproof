/*!
 * @file        src/storage/postgres/coroutine_auth_transaction_store.hpp
 * @brief       Native authentication transaction repository.
 *
 * @details
 * Adapts proof transaction persistence to asynchronous SQL.
 *
 * @author      Kambiz Asadzadeh
 * @since       30 Oct 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

import openproof.foundation;
import openproof.identity.provider;

namespace openproof::storage::postgres {

// Opt-in native PostgreSQL transaction repository for trusted asynchronous
// authentication coordination. The legacy sync API fails closed; it MUST NOT
// be used by synchronous HTTP routes. Own this object until all pending
// coroutine frames complete and connect it only to a dedicated async stack.
// The configured SQL deadline includes waiting for a lease, connection/reset
// and the complete multi-statement transaction, without restarting clocks.

/** Persists authentication transactions over asynchronous PostgreSQL connections. */
class CoroutinePostgresAuthenticationTransactionStore final
    : public identity::provider::AuthenticationTransactionStore,
      public identity::provider::CoroutineAuthenticationTransactionStore {
public:
    /**
     * Construct the coroutine postgres authentication transaction store from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param maxConnections Max connections.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutinePostgresAuthenticationTransactionStore(
        boost::asio::any_io_executor executor,
        foundation::SecretString connectionString,
        std::size_t maxConnections,
        foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    CoroutinePostgresAuthenticationTransactionStore(
        const CoroutinePostgresAuthenticationTransactionStore&) = delete;
    CoroutinePostgresAuthenticationTransactionStore& operator=(
        const CoroutinePostgresAuthenticationTransactionStore&) = delete;
    /** Release the resources held by this coroutine postgres authentication transaction store. */
    ~CoroutinePostgresAuthenticationTransactionStore() override;

    /**
     * Begin asynchronously. Keep the receiver alive through completion.
     * @param transaction Transaction whose state is being processed.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    beginAsync(identity::provider::AuthenticationTransaction transaction) override;

    /**
     * Consume asynchronously. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine postgres authentication transaction.
     * @param nonce Nonce.
     * @param binding Context to which the proof or request is bound.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c AuthenticationTransaction or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationTransaction>>
    consumeAsync(identity::provider::TransactionId id,
                 foundation::SecretString nonce,
                 identity::provider::BindingDigest binding,
                 foundation::Instant now) override;

    // Never wait for libpq on the reactor through the old synchronous SPI.
    [[nodiscard]] foundation::Status
    begin(identity::provider::AuthenticationTransaction transaction) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationTransaction>
    consume(const identity::provider::TransactionId& id,
            const foundation::SecretString& nonce,
            const identity::provider::BindingDigest& binding,
            foundation::Instant now) override;
    [[nodiscard]] foundation::Result<
        std::optional<identity::provider::AuthenticationTransaction>>
    find(const identity::provider::TransactionId& id) const override;
    [[nodiscard]] std::size_t purgeExpired(foundation::Instant now) override;
    [[nodiscard]] std::size_t size() const override;

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
