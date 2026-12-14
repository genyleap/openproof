/*!
 * @file        src/storage/postgres/coroutine_consent_store.hpp
 * @brief       Native consent repository.
 *
 * @details
 * Adapts consent persistence operations to asynchronous PostgreSQL.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <vector>

import openproof.consent;
import openproof.foundation;
import openproof.identity.core;

namespace openproof::storage::postgres {

/** Bounded native OAuth consent management for a first-party session owner.
 * Callers authenticate the session and validate CSRF before mutations.
 * Storage independently verifies active identity and tenant membership of
 * the identity and application. No tokens or credentials are read.
 */
class CoroutineConsentStore final {
public:
    /** Listing type used by the coroutine consent store interface. */
    using Listing = std::vector<consent::ConsentGrant>;
    /**
     * Construct the coroutine consent store from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param tenant Tenant.
     * @param capacity Capacity.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutineConsentStore(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString, identity::core::OrganizationId tenant,
        std::size_t capacity, foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout, foundation::Duration queryTimeout);
    /** Release the resources held by this coroutine consent store. */
    ~CoroutineConsentStore();
    CoroutineConsentStore(const CoroutineConsentStore&) = delete;
    CoroutineConsentStore& operator=(const CoroutineConsentStore&) = delete;

    /**
     * List asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @return An awaitable yielding @c Listing or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<Listing>>
    listAsync(identity::core::IdentityId owner);

    /**
     * Revoke asynchronously. Keep the receiver alive through completion.
     * @param id Identifier of the coroutine consent.
     * @param owner Principal that owns the target record.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revokeAsync(consent::ConsentId id, identity::core::IdentityId owner,
                foundation::Instant now);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
