/*!
 * @file        src/storage/postgres/coroutine_admin_store.hpp
 * @brief       Native tenant administration store.
 *
 * @details
 * Adapts organization administration persistence to asynchronous PostgreSQL.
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
#include <cstdint>
#include <memory>
#include <variant>

import openproof.administration;
import openproof.credentials;
import openproof.audit;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;

namespace openproof::credentials { class BoundedPasswordExecutor; }

namespace openproof::storage::postgres {
// Offline ceremonies never run on an HTTP reactor. The caller must stop the
// server before invoking them; SQL uses a finite socket-driven event loop.

/**
 * Initialize administrator offline.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param administrator Administrator.
 * @param hasher Hasher.
 * @param totpKey TOTP key.
 * @param keyVersion Key version.
 * @param provider Identity provider involved in this exchange.
 * @param auditKey Audit key.
 * @return Success or the error that prevented completion.
 */
[[nodiscard]] foundation::Status initializeAdministratorOffline(
    foundation::SecretString dsn,const administration::InitialAdministrator& administrator,
    const credentials::PasswordHasher& hasher,const security::AeadKey& totpKey,
    std::uint32_t keyVersion,const identity::provider::ProviderId& provider,const audit::AuditKey& auditKey);

/**
 * Repair initial owner offline.
 * @param dsn Database connection settings. Keep sensitive fields out of logs.
 * @param organization Organization defining the tenant scope.
 * @param identity Canonical identity to which the operation applies.
 * @param provider Identity provider involved in this exchange.
 * @param now Reference time used for this decision.
 * @param auditKey Audit key.
 * @return Success or the error that prevented completion.
 */
[[nodiscard]] foundation::Status repairInitialOwnerOffline(
    foundation::SecretString dsn,const identity::core::OrganizationId& organization,
    const identity::core::IdentityId& identity,const identity::provider::ProviderId& provider,
    foundation::Instant now,const audit::AuditKey& auditKey);

// Owns the same tenant, credential encryption policy and audit key as the
// existing administration SPI. Commands are owned by the awaiting caller.

/** PostgreSQL implementation of asynchronous administrative operations. */
class CoroutineAdminStore final {
public:
    /** Command type used by the coroutine admin store interface. */
    using Command = std::variant<administration::LocalMemberEnrollment,
        administration::MemberRoleReplacement, administration::MemberLifecycleChange,
        administration::LocalCredentialReset>;
    /**
     * Initialize the coroutine admin store with the supplied dependencies.
     * @param executor Execution context used to schedule work.
     * @param dsn Database connection settings. Keep sensitive fields out of logs.
     * @param organization Organization defining the tenant scope.
     * @param provider Identity provider involved in this exchange.
     * @param passwords Passwords. Keep the referenced object alive while in use.
     * @param totpKey TOTP key.
     * @param keyVersion Key version.
     * @param auditKey Audit key.
     * @param capacity Capacity.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutineAdminStore(boost::asio::any_io_executor executor, foundation::SecretString dsn,
        identity::core::OrganizationId organization, identity::provider::ProviderId provider,
        credentials::BoundedPasswordExecutor& passwords, security::AeadKey totpKey,
        std::uint32_t keyVersion, audit::AuditKey auditKey, std::size_t capacity,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    /** Release the resources held by this coroutine admin store. */
    ~CoroutineAdminStore();
    CoroutineAdminStore(const CoroutineAdminStore&) = delete;
    CoroutineAdminStore& operator=(const CoroutineAdminStore&) = delete;
    /**
     * Mutate asynchronously. Keep the receiver alive through completion.
     * @param actor Principal performing the operation.
     * @param command Command. Keep this reference valid through completion.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    mutateAsync(identity::core::IdentityId actor, const Command& command);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};
}
