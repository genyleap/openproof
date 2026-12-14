/*!
 * @file        src/storage/postgres/coroutine_local_credential_store.hpp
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

#pragma once
#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <tuple>

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;

namespace openproof::credentials { class BoundedPasswordExecutor; }

namespace openproof::storage::postgres {

// Internal credential snapshot, not an authentication proof. Only ciphertext
// and the encoded password hash leave SQL; plaintext never enters this store.

/** Credential state observed before verification or an update. */
struct LocalCredentialSnapshot final {
    /** Owner for this local credential snapshot. */
    identity::core::IdentityId owner;
    /** Password hash for this local credential snapshot. */
    std::string passwordHash;
    /** Encrypted TOTP hex for this local credential snapshot. */
    std::optional<std::string> encryptedTotpHex;
    /** Key version for this local credential snapshot. */
    std::optional<std::string> keyVersion;
    /** Last accepted step for this local credential snapshot. */
    std::optional<std::string> lastAcceptedStep;
    /** Password changed at for this local credential snapshot. */
    std::string passwordChangedAt;
    /** TOTP enrolled at for this local credential snapshot. */
    std::optional<std::string> totpEnrolledAt;
};

/** Asynchronous persistence operations for local account credentials. */
class CoroutineLocalCredentialStore final {
public:
    /**
     * Construct the coroutine local credential store from the supplied values.
     * @param executor Execution context used to schedule work.
     * @param connectionString Database connection settings. Keep sensitive fields out of logs.
     * @param tenant Tenant.
     * @param provider Identity provider involved in this exchange.
     * @param capacity Capacity.
     * @param acquireTimeout Acquire timeout.
     * @param connectTimeout Connect timeout.
     * @param queryTimeout Query timeout.
     */
    CoroutineLocalCredentialStore(boost::asio::any_io_executor executor,
        foundation::SecretString connectionString, identity::core::OrganizationId tenant,
        identity::provider::ProviderId provider, std::size_t capacity,
        foundation::Duration acquireTimeout, foundation::Duration connectTimeout,
        foundation::Duration queryTimeout);
    /** Release the resources held by this coroutine local credential store. */
    ~CoroutineLocalCredentialStore();
    CoroutineLocalCredentialStore(const CoroutineLocalCredentialStore&) = delete;
    CoroutineLocalCredentialStore& operator=(const CoroutineLocalCredentialStore&) = delete;

    /**
     * Read asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<LocalCredentialSnapshot>>>
    readAsync(identity::provider::ExternalSubject subject);
    // Owner-scoped read; never return a password hash to the HTTP layer.
    /**
     * Read password upgrade status asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param policy Rules governing this operation. Keep this reference valid through completion.
     * @return An awaitable. The result on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<
        std::pair<identity::core::IdentityId, std::optional<bool>>>>
    readPasswordUpgradeStatusAsync(identity::core::IdentityId owner,
                                   const credentials::BoundedPasswordExecutor& policy);
    // Explicit password-policy upgrade for a session-authenticated owner.
    // No factor enrollment, session issuance or password-reset semantics.
    /**
     * Confirm password upgrade asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param policy Rules governing this operation. Keep this reference valid through completion.
     * @return An awaitable. The result on success, or an error describing the failure.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<
        std::pair<identity::core::IdentityId, bool>>>
    confirmPasswordUpgradeAsync(identity::core::IdentityId owner,
        foundation::SecretString password, credentials::BoundedPasswordExecutor& policy);
    // Internal owner-bound MFA management proof. The KDF runs after the
    // read lease is released; the mutation rechecks every captured generation.
    /** Owner credential type used by the coroutine local credential store interface. */
    using OwnerCredential=std::pair<identity::provider::ExternalSubject,LocalCredentialSnapshot>;
    /**
     * Confirm mfa password asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param policy Rules governing this operation. Keep this reference valid through completion.
     * @return An awaitable yielding @c OwnerCredential or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<OwnerCredential>>
    confirmMfaPasswordAsync(identity::core::IdentityId owner,foundation::SecretString password,
        credentials::BoundedPasswordExecutor& policy);

    /** Encrypted enrollment material retained while confirmation is pending. */
    struct EncryptedTotpEnrollment final {
        /** Ciphertext hex for this encrypted TOTP enrollment. */
        std::string ciphertextHex;
        /** Key version for this encrypted TOTP enrollment. */
        unsigned int keyVersion;
        /** Accepted step for this encrypted TOTP enrollment. */
        std::uint64_t acceptedStep;
    };
    // Caller must enforce IAL2 for replacement/removal, and verify the
    // fresh TOTP code and encrypt the seed before invoking this operation.
    // nullopt removes an existing factor. Existing sessions are unchanged.
    /**
     * Change TOTP asynchronously. Keep the receiver alive through completion.
     * @param captured Captured.
     * @param enrollment Optional enrollment.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    changeTotpAsync(OwnerCredential captured,std::optional<EncryptedTotpEnrollment> enrollment,
        foundation::Instant now);

    // Only for password-only authentication, after verification of the
    // captured hash. An intervening MFA enrollment must deny the proof.
    /**
     * Confirm password only asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @param snapshot Snapshot.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    confirmPasswordOnlyAsync(identity::provider::ExternalSubject subject,
                             LocalCredentialSnapshot snapshot);
    // Caller verifies the TOTP cryptographically first. Compare exact
    // credential generation and consume the monotonic step atomically.
    /**
     * Consume TOTP asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @param snapshot Snapshot.
     * @param step Step.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeTotpAsync(identity::provider::ExternalSubject subject,
                     LocalCredentialSnapshot snapshot, std::uint64_t step);
    // Require an enrolled second factor and the same verified password/MFA
    // generation when redeeming a recovery-code digest. Never accept plaintext.
    /**
     * Consume recovery asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @param snapshot Snapshot.
     * @param digest Digest used to identify or compare the stored value.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    consumeRecoveryAsync(identity::provider::ExternalSubject subject,
                         LocalCredentialSnapshot snapshot, credentials::RecoveryCodeDigest digest);
    // Best-effort password policy upgrade AFTER complete factor verification.
    // Preserve changed_at_ms; a rehash is not a password change.
    /**
     * Rehash asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @param snapshot Snapshot.
     * @param replacement New value to store in place of the old one.
     * @return An awaitable. The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<bool>>
    rehashAsync(identity::provider::ExternalSubject subject, LocalCredentialSnapshot snapshot,
                credentials::PasswordHash replacement);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

// Process-local, bounded MFA enrollment ceremony. No SQL lease or mutex
// is held while awaiting a password KDF or a durable factor mutation.

/** Coordinates enrollment and confirmation using asynchronous storage. */
class CoroutineTotpEnrollment final {
public:
    /** Start type used by the coroutine TOTP enrollment interface. */
    using Start=std::tuple<std::string,foundation::SecretString,foundation::Instant,bool>;
    /**
     * Initialize the coroutine TOTP enrollment with the supplied dependencies.
     * @param store Store. Keep the referenced object alive while in use.
     * @param passwords Passwords. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param keyVersion Key version.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    CoroutineTotpEnrollment(CoroutineLocalCredentialStore& store,
        credentials::BoundedPasswordExecutor& passwords,security::AeadKey key,
        unsigned int keyVersion,const foundation::ClockSource& clock);
    /** Release the resources held by this coroutine TOTP enrollment. */
    ~CoroutineTotpEnrollment();
    CoroutineTotpEnrollment(const CoroutineTotpEnrollment&)=delete;
    CoroutineTotpEnrollment& operator=(const CoroutineTotpEnrollment&)=delete;
    /**
     * Begin asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param assurance Assurance.
     * @return An awaitable yielding @c Start or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<Start>>
    beginAsync(identity::core::IdentityId owner,foundation::SecretString password,
        identity::provider::AssuranceLevel assurance);
    /**
     * Complete asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param enrollmentId Enrollment ID.
     * @param code Code.
     * @param assurance Assurance.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    completeAsync(identity::core::IdentityId owner,std::string enrollmentId,
        foundation::SecretString code,identity::provider::AssuranceLevel assurance);
    /**
     * Disable asynchronously. Keep the receiver alive through completion.
     * @param owner Principal that owns the target record.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param assurance Assurance.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status>
    disableAsync(identity::core::IdentityId owner,foundation::SecretString password,
        identity::provider::AssuranceLevel assurance);
private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

}
