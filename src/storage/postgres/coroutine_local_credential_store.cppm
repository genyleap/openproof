/*!
 * @file        src/storage/postgres/coroutine_local_credential_store.cppm
 * @brief       Native local credential store.
 *
 * @details
 * Provides asynchronous local credential and TOTP enrollment persistence.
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
#include <optional>
#include <string>
#include <utility>
#include <tuple>

export module openproof.storage.postgres.local_credential_store;

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;

import openproof.credentials.password_executor;

export namespace openproof::storage::postgres {

// Internal credential snapshot, not an authentication proof. Only ciphertext
// and the encoded password hash leave SQL; plaintext never enters this store.

struct LocalCredentialSnapshot final {
    identity::core::IdentityId owner;
    std::string passwordHash;
    std::optional<std::string> encryptedTotpHex;
    std::optional<std::string> keyVersion;
    std::optional<std::string> lastAcceptedStep;
    std::string passwordChangedAt;
    std::optional<std::string> totpEnrolledAt;
};

class CoroutineLocalCredentialStore final {
public:
    CoroutineLocalCredentialStore(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString, identity::core::OrganizationId tenant,
        identity::provider::ProviderId provider, std::size_t capacity,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    ~CoroutineLocalCredentialStore();
    CoroutineLocalCredentialStore(const CoroutineLocalCredentialStore&) = delete;
    CoroutineLocalCredentialStore& operator=(const CoroutineLocalCredentialStore&) = delete;

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<LocalCredentialSnapshot>>>
    readAsync(identity::provider::ExternalSubject subject);
    // Owner-scoped read; never return a password hash to the HTTP layer.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<
        std::pair<identity::core::IdentityId, std::optional<bool>>>>
    readPasswordUpgradeStatusAsync(identity::core::IdentityId owner,
                                   const credentials::BoundedPasswordExecutor& policy);
    // Explicit password-policy upgrade for a session-authenticated owner.
    // No factor enrollment, session issuance or password-reset semantics.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<
        std::pair<identity::core::IdentityId, bool>>>
    confirmPasswordUpgradeAsync(identity::core::IdentityId owner,
        foundation::SecretString password, credentials::BoundedPasswordExecutor& policy);
    // Internal owner-bound MFA management proof. The KDF runs after the
    // read lease is released; the mutation rechecks every captured generation.
    using OwnerCredential=std::pair<identity::provider::ExternalSubject,LocalCredentialSnapshot>;
    [[nodiscard]] boost::asio::awaitable<foundation::Result<OwnerCredential>>
    confirmMfaPasswordAsync(identity::core::IdentityId owner,foundation::SecretString password,
        credentials::BoundedPasswordExecutor& policy);

    struct EncryptedTotpEnrollment final {
        std::string ciphertextHex;
        unsigned int keyVersion;
        std::uint64_t acceptedStep;
    };
    // Caller must enforce IAL2 for replacement/removal, and verify the
    // fresh TOTP code and encrypt the seed before invoking this operation.
    // nullopt removes an existing factor. Existing sessions are unchanged.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    changeTotpAsync(OwnerCredential captured,std::optional<EncryptedTotpEnrollment> enrollment,
        foundation::Instant now);

    // Only for password-only authentication, after verification of the
    // captured hash. An intervening MFA enrollment must deny the proof.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    confirmPasswordOnlyAsync(identity::provider::ExternalSubject subject,
                             LocalCredentialSnapshot snapshot);
    // Caller verifies the TOTP cryptographically first. Compare exact
    // credential generation and consume the monotonic step atomically.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeTotpAsync(identity::provider::ExternalSubject subject,
                     LocalCredentialSnapshot snapshot, std::uint64_t step);
    // Require an enrolled second factor and the same verified password/MFA
    // generation when redeeming a recovery-code digest. Never accept plaintext.
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeRecoveryAsync(identity::provider::ExternalSubject subject,
                         LocalCredentialSnapshot snapshot, credentials::RecoveryCodeDigest digest);
    // Best-effort password policy upgrade AFTER complete factor verification.
    // Preserve changed_at_ms; a rehash is not a password change.
    [[nodiscard]] boost::asio::awaitable<foundation::Result<bool>>
    rehashAsync(identity::provider::ExternalSubject subject, LocalCredentialSnapshot snapshot,
                credentials::PasswordHash replacement);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

// Process-local, bounded MFA enrollment ceremony. No SQL lease or mutex
// is held while awaiting a password KDF or a durable factor mutation.

class CoroutineTotpEnrollment final {
public:
    using Start=std::tuple<std::string,foundation::SecretString,foundation::Instant,bool>;
    CoroutineTotpEnrollment(CoroutineLocalCredentialStore& store,
        credentials::BoundedPasswordExecutor& passwords,security::AeadKey key,
        unsigned int keyVersion,const foundation::ClockSource& clock);
    ~CoroutineTotpEnrollment();
    CoroutineTotpEnrollment(const CoroutineTotpEnrollment&)=delete;
    CoroutineTotpEnrollment& operator=(const CoroutineTotpEnrollment&)=delete;
    [[nodiscard]] boost::asio::awaitable<foundation::Result<Start>>
    beginAsync(identity::core::IdentityId owner,foundation::SecretString password,
        identity::provider::AssuranceLevel assurance);
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    completeAsync(identity::core::IdentityId owner,std::string enrollmentId,
        foundation::SecretString code,identity::provider::AssuranceLevel assurance);
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    disableAsync(identity::core::IdentityId owner,foundation::SecretString password,
        identity::provider::AssuranceLevel assurance);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

}
