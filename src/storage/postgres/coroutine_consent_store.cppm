/*!
 * @file        src/storage/postgres/coroutine_consent_store.cppm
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

module;

#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>

#include <cstddef>
#include <memory>
#include <vector>

export module openproof.storage.postgres.consent_repository;

import openproof.consent;
import openproof.foundation;
import openproof.identity.core;

export namespace openproof::storage::postgres {

/** Bounded native OAuth consent management for a first-party session owner.
 * Callers authenticate the session and validate CSRF before mutations.
 * Storage independently verifies active identity and tenant membership of
 * the identity and application. No tokens or credentials are read.
 */
class CoroutineConsentStore final {
public:
    using Listing = std::vector<consent::ConsentGrant>;
    CoroutineConsentStore(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString, identity::core::OrganizationId tenant,
        std::size_t capacity, foundation::Duration acquireTimeout,
        foundation::Duration connectTimeout, foundation::Duration queryTimeout);
    ~CoroutineConsentStore();
    CoroutineConsentStore(const CoroutineConsentStore&) = delete;
    CoroutineConsentStore& operator=(const CoroutineConsentStore&) = delete;

    [[nodiscard]] boost::asio::awaitable<foundation::Result<Listing>>
    listAsync(identity::core::IdentityId owner);

    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    revokeAsync(consent::ConsentId id, identity::core::IdentityId owner,
                foundation::Instant now);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace openproof::storage::postgres
