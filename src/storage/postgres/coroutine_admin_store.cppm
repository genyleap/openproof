/*!
 * @file        src/storage/postgres/coroutine_admin_store.cppm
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

module;
#include <boost/asio/any_io_executor.hpp>
#include "../../gateway/asio_service_ids_extern.hpp"
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <variant>

export module openproof.storage.postgres.administration_store;

import openproof.administration;
import openproof.credentials;
import openproof.audit;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;

import openproof.credentials.password_executor;

export namespace openproof::storage::postgres {
// Offline ceremonies never run on an HTTP reactor. The caller must stop the
// server before invoking them; SQL uses a finite socket-driven event loop.

[[nodiscard]] foundation::Status initializeAdministratorOffline(
    foundation::SecretString dsn,const administration::InitialAdministrator& administrator,
    const credentials::PasswordHasher& hasher,const security::AeadKey& totpKey,
    std::uint32_t keyVersion,const identity::provider::ProviderId& provider,const audit::AuditKey& auditKey);

[[nodiscard]] foundation::Status repairInitialOwnerOffline(
    foundation::SecretString dsn,const identity::core::OrganizationId& organization,
    const identity::core::IdentityId& identity,const identity::provider::ProviderId& provider,
    foundation::Instant now,const audit::AuditKey& auditKey);

// Owns the same tenant, credential encryption policy and audit key as the
// existing administration SPI. Commands are owned by the awaiting caller.

class CoroutineAdminStore final {
public:
    using Command = std::variant<administration::LocalMemberEnrollment,
        administration::MemberRoleReplacement, administration::MemberLifecycleChange,
        administration::LocalCredentialReset>;
    CoroutineAdminStore(boost::asio::any_io_executor executor, foundation::SecretString dsn,
        identity::core::OrganizationId organization, identity::provider::ProviderId provider,
        credentials::BoundedPasswordExecutor& passwords, security::AeadKey totpKey,
        std::uint32_t keyVersion, audit::AuditKey auditKey, std::size_t capacity,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    ~CoroutineAdminStore();
    CoroutineAdminStore(const CoroutineAdminStore&) = delete;
    CoroutineAdminStore& operator=(const CoroutineAdminStore&) = delete;
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    mutateAsync(identity::core::IdentityId actor, const Command& command);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};
}
