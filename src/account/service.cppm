/*!
 * @file        src/account/service.cppm
 * @brief       Account lifecycle orchestration.
 *
 * @details
 * Coordinates signup, contact verification and credential changes.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

export module openproof.account:service;

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.profile;
import openproof.identity.provider;
import openproof.provider.local;
import openproof.session;
import :model;
import :repository;

export namespace openproof::account {

/** @brief Key used only to fingerprint verification secrets at rest. */
class VerificationKey final {
public:
    /**
     * Validate the inputs and construct the verification key.
     * @param key Key selected by the caller for this operation.
     * @return @c VerificationKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<VerificationKey>
    create(foundation::SecretString key);
    VerificationKey(const VerificationKey&) = delete;
    VerificationKey& operator=(const VerificationKey&) = delete;
    /** Transfer state from the source object. */
    VerificationKey(VerificationKey&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    VerificationKey& operator=(VerificationKey&&) noexcept = default;
    /** Release the resources held by this verification key. */
    ~VerificationKey() = default;

private:
    friend class AccountService;
    friend class VerificationPreparation;
    explicit VerificationKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

/** Time limits and attempt budgets for account verification. */
class AccountPolicy final {
public:
    /**
     * Validate the inputs and construct the account policy.
     * @param emailVerificationLifetime Email verification lifetime.
     * @param phoneVerificationLifetime Phone verification lifetime.
     * @param passwordResetLifetime Password reset lifetime.
     * @param maximumAttempts Maximum attempts.
     * @return @c AccountPolicy on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AccountPolicy> create(
        foundation::Duration emailVerificationLifetime,
        foundation::Duration phoneVerificationLifetime,
        foundation::Duration passwordResetLifetime,
        std::uint32_t maximumAttempts);

    /** @return Email verification lifetime associated with this account policy. */
    [[nodiscard]] foundation::Duration emailVerificationLifetime() const noexcept;
    /** @return Phone verification lifetime associated with this account policy. */
    [[nodiscard]] foundation::Duration phoneVerificationLifetime() const noexcept;
    /** @return Password reset lifetime associated with this account policy. */
    [[nodiscard]] foundation::Duration passwordResetLifetime() const noexcept;
    /** @return Maximum attempts associated with this account policy. */
    [[nodiscard]] std::uint32_t maximumAttempts() const noexcept;

private:
    AccountPolicy(foundation::Duration emailVerificationLifetime,
                  foundation::Duration phoneVerificationLifetime,
                  foundation::Duration passwordResetLifetime,
                  std::uint32_t maximumAttempts);
    foundation::Duration m_emailLifetime{};
    foundation::Duration m_phoneLifetime{};
    foundation::Duration m_resetLifetime{};
    std::uint32_t m_maximumAttempts{};
};

/** Shared creation of the digest-only persisted challenge and move-only
 * delivery secret. Neither method provisions an identity or authorizes
 * contact ownership; callers must persist through the trusted repository.
 */
class VerificationPreparation final {
public:
    /** Prepared type used by the verification preparation interface. */
    using Prepared = std::pair<VerificationChallenge, VerificationDispatch>;

    /**
     * @param key Key selected by the caller for this operation.
     * @param id Identifier of the verification preparation.
     * @param secret Sensitive input. Do not log its contents.
     * @return @c VerificationDigest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<VerificationDigest> digest(
        const VerificationKey& key, const VerificationId& id,
        const foundation::SecretString& secret);

    /**
     * @param key Key selected by the caller for this operation.
     * @param identity Canonical identity to which the operation applies.
     * @param purpose Purpose.
     * @param channel Channel.
     * @param destination Destination.
     * @param now Reference time used for this decision.
     * @param lifetime Duration of the validity interval.
     * @return @c Prepared on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Prepared> prepare(
        const VerificationKey& key, const identity::core::IdentityId& identity,
        VerificationPurpose purpose, VerificationChannel channel,
        std::string destination, foundation::Instant now, foundation::Duration lifetime);

    /**
     * Normalize public email.
     * @param value Input for normalize public email.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] static foundation::Result<std::string> normalizePublicEmail(std::string value);

    /**
     * @param key Key selected by the caller for this operation.
     * @param policy Rules governing this operation.
     * @param identity Canonical identity to which the operation applies.
     * @param purpose Purpose.
     * @param destination Destination.
     * @param now Reference time used for this decision.
     * @return @c Prepared on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Prepared> prepareContact(
        const VerificationKey& key, const AccountPolicy& policy,
        const identity::core::IdentityId& identity, VerificationPurpose purpose,
        std::string destination, foundation::Instant now);
};

/** @brief Delivery boundary. Implementations send secrets without logging them. */
class VerificationDelivery {
public:
    VerificationDelivery(const VerificationDelivery&) = delete;
    VerificationDelivery& operator=(const VerificationDelivery&) = delete;
    /** Release the resources held by this verification delivery. */
    virtual ~VerificationDelivery() = default;

    /**
     * @param dispatch Dispatch.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status deliver(
        const VerificationDispatch& dispatch) = 0;

protected:
    /** Construct the verification delivery in its initial state. */
    VerificationDelivery() = default;
};

/** Distinguishes TOTP enrollment ID values from other strongly typed identifiers. */
struct TotpEnrollmentIdTag {};

/** Strongly typed identifier for TOTP enrollment records. */
using TotpEnrollmentId = foundation::StrongId<TotpEnrollmentIdTag>;

/** Enrollment handle and provisioning material to present to the account holder. */
class TotpEnrollmentStart final {
public:
    TotpEnrollmentStart(const TotpEnrollmentStart&) = delete;
    TotpEnrollmentStart& operator=(const TotpEnrollmentStart&) = delete;
    /** Transfer state from the source object. */
    TotpEnrollmentStart(TotpEnrollmentStart&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    TotpEnrollmentStart& operator=(TotpEnrollmentStart&&) noexcept = default;

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const TotpEnrollmentId& id() const noexcept { return m_id; }
    /** @return A reference to the secret base32. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& secretBase32() const noexcept { return m_secretBase32; }
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept { return m_expiresAt; }
    /** @return True when the operation replaces a previous record. */
    [[nodiscard]] bool replacing() const noexcept { return m_replacing; }

private:
    friend class AccountService;
    TotpEnrollmentStart(TotpEnrollmentId id, foundation::SecretString secretBase32,
                        foundation::Instant expiresAt, bool replacing)
        : m_id(std::move(id)), m_secretBase32(std::move(secretBase32)),
          m_expiresAt(expiresAt), m_replacing(replacing) {}
    TotpEnrollmentId m_id;
    foundation::SecretString m_secretBase32;
    foundation::Instant m_expiresAt{};
    bool m_replacing{};
};

/** @brief Public account lifecycle and self-service coordinator. */
class AccountService final {
public:
    /**
     * Initialize the account service with the supplied dependencies.
     * @param organization Organization defining the tenant scope.
     * @param localProvider Local provider.
     * @param phoneProvider Phone provider.
     * @param identities Identities. Keep the referenced object alive while in use.
     * @param externalIdentities External identities. Keep the referenced object alive while in use.
     * @param profiles Profiles. Keep the referenced object alive while in use.
     * @param localAccounts Local accounts. Keep the referenced object alive while in use.
     * @param recoveryCodes Recovery codes. Keep the referenced object alive while in use.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param sessions Session service or store for the current runtime. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param policy Rules governing this operation.
     * @param delivery Delivery. Keep the referenced object alive while in use.
     */
    AccountService(identity::core::OrganizationId organization,
                   identity::provider::ProviderId localProvider,
                   identity::provider::ProviderId phoneProvider,
                   identity::core::IdentityRepository& identities,
                   identity::core::ExternalIdentityDirectory& externalIdentities,
                   identity::profile::IdentityProfileRepository& profiles,
                   provider::local::LocalAccountDirectory& localAccounts,
                   credentials::RecoveryCodeService& recoveryCodes,
                   AccountRepository& repository,
                   session::SessionService& sessions,
                   const foundation::ClockSource& clock,
                   VerificationKey key, AccountPolicy policy,
                   VerificationDelivery& delivery);

    /**
     * @param email Email.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param displayName Human-readable name for presentation.
     * @return @c IdentityId on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<identity::core::IdentityId> signup(
        std::string email, const foundation::SecretString& password,
        std::optional<std::string> displayName = std::nullopt);

    /**
     * Resend signup verification.
     * @param email Email.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status resendSignupVerification(std::string email);

    /**
     * @param id Identifier of the account.
     * @param secret Sensitive input. Do not log its contents.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status verifyEmail(
        const VerificationId& id, const foundation::SecretString& secret);

    /** Verifies signup email and returns the now-linked local identity reference.
     * @param id Identifier of the account.
     * @param secret Sensitive input. Do not log its contents.
     * @return @c ExternalIdentityRef on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<identity::core::ExternalIdentityRef>
    verifyEmailAndGetExternal(
        const VerificationId& id, const foundation::SecretString& secret);

    /**
     * Begin email change.
     * @param identity Canonical identity to which the operation applies.
     * @param replacementEmail Replacement email.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status beginEmailChange(
        const identity::core::IdentityId& identity, std::string replacementEmail);

    /**
     * Complete email change.
     * @param expectedIdentity Expected identity.
     * @param id Identifier of the account.
     * @param secret Sensitive input. Do not log its contents.
     * @param newPassword New password.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status completeEmailChange(
        const identity::core::IdentityId& expectedIdentity,
        const VerificationId& id, const foundation::SecretString& secret,
        const foundation::SecretString* newPassword = nullptr);

    /**
     * Begin phone verification.
     * @param identity Canonical identity to which the operation applies.
     * @param phoneNumber Phone number.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status beginPhoneVerification(
        const identity::core::IdentityId& identity, std::string phoneNumber);

    /**
     * Complete phone verification.
     * @param expectedIdentity Expected identity.
     * @param id Identifier of the account.
     * @param secret Sensitive input. Do not log its contents.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status completePhoneVerification(
        const identity::core::IdentityId& expectedIdentity,
        const VerificationId& id, const foundation::SecretString& secret);

    /** Returns success even when the email is unknown, preventing account enumeration.
     * @param email Email.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status beginPasswordReset(std::string email);

    /**
     * Complete password reset.
     * @param id Identifier of the account.
     * @param secret Sensitive input. Do not log its contents.
     * @param newPassword New password.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status completePasswordReset(
        const VerificationId& id, const foundation::SecretString& secret,
        const foundation::SecretString& newPassword);

    /**
     * @param identity Canonical identity to which the operation applies.
     * @param displayName Human-readable name for presentation.
     * @param preferredUsername Optional preferred username.
     * @param locale Optional locale.
     * @param pictureUrl Optional picture URL.
     * @param avatarSource Optional avatar source.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status updateProfile(
        const identity::core::IdentityId& identity,
        std::optional<std::string> displayName,
        std::optional<std::string> preferredUsername,
        std::optional<std::string> locale,
        std::optional<std::string> pictureUrl,
        std::optional<std::string> avatarSource = std::nullopt);

    /** Returns the current self-service identity profile.
     * @param identity Canonical identity to which the operation applies.
     * @return @c IdentityProfile on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<identity::profile::IdentityProfile> profile(
        const identity::core::IdentityId& identity) const;

    /** nullopt means this identity has no local email/password method.
     * @param identity Canonical identity to which the operation applies.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<bool>> totpEnabled(
        const identity::core::IdentityId& identity) const;
    /** nullopt for externally authenticated identities without local passwords.
     * @param identity Canonical identity to which the operation applies.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<bool>> passwordUpgradeNeeded(
        const identity::core::IdentityId& identity) const;
    /**
     * Confirm password upgrade.
     * @param identity Canonical identity to which the operation applies.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] foundation::Result<bool> confirmPasswordUpgrade(
        const identity::core::IdentityId& identity,
        const foundation::SecretString& password);
    /**
     * Begin TOTP enrollment.
     * @param identity Canonical identity to which the operation applies.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param currentAssurance Current assurance.
     * @return @c TotpEnrollmentStart on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<TotpEnrollmentStart> beginTotpEnrollment(
        const identity::core::IdentityId& identity,
        const foundation::SecretString& password,
        identity::provider::AssuranceLevel currentAssurance);
    /**
     * Complete TOTP enrollment.
     * @param identity Canonical identity to which the operation applies.
     * @param enrollmentId Enrollment ID.
     * @param verificationCode Verification code. Borrows the underlying storage.
     * @param currentAssurance Current assurance.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status completeTotpEnrollment(
        const identity::core::IdentityId& identity,
        const TotpEnrollmentId& enrollmentId,
        std::string_view verificationCode,
        identity::provider::AssuranceLevel currentAssurance);
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param currentAssurance Current assurance.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status disableTotp(
        const identity::core::IdentityId& identity,
        const foundation::SecretString& password,
        identity::provider::AssuranceLevel currentAssurance);

private:
    [[nodiscard]] foundation::Result<VerificationDispatch> issue(
        const identity::core::IdentityId& identity,
        VerificationPurpose purpose, VerificationChannel channel,
        std::string destination, foundation::Duration lifetime);
    [[nodiscard]] foundation::Result<VerificationChallenge> consume(
        const VerificationId& id, const foundation::SecretString& secret,
        VerificationPurpose purpose,
        const identity::core::IdentityId* expectedIdentity = nullptr);
    [[nodiscard]] foundation::Result<VerificationDigest> digest(
        const VerificationId& id, const foundation::SecretString& secret) const;
    [[nodiscard]] foundation::Result<identity::profile::IdentityProfile>
    requireProfile(const identity::core::IdentityId& identity) const;
    [[nodiscard]] foundation::Status attachVerified(
        const identity::core::IdentityId& identity,
        const identity::core::ExternalIdentityRef& external);
    [[nodiscard]] foundation::Result<std::optional<identity::provider::ExternalSubject>>
    localSubject(const identity::core::IdentityId& identity) const;

    /** Enrollment state retained between setup and proof of possession. */
    struct PendingTotpEnrollment {
        /** Canonical identity associated with the record. */
        identity::core::IdentityId identity;
        /** Subject for this pending TOTP enrollment. */
        identity::provider::ExternalSubject subject;
        /** Secret for this pending TOTP enrollment. */
        credentials::TotpSecret secret;
        /** End of the validity interval. */
        foundation::Instant expiresAt{};
        /** Replacement authorized for this pending TOTP enrollment. */
        bool replacementAuthorized{};
        /** Attempts for this pending TOTP enrollment. */
        std::uint32_t attempts{};
    };

    identity::core::OrganizationId m_organization;
    identity::provider::ProviderId m_localProvider;
    identity::provider::ProviderId m_phoneProvider;
    identity::core::IdentityRepository* m_identities;
    identity::core::ExternalIdentityDirectory* m_externalIdentities;
    identity::profile::IdentityProfileRepository* m_profiles;
    provider::local::LocalAccountDirectory* m_localAccounts;
    credentials::RecoveryCodeService* m_recoveryCodes;
    AccountRepository* m_repository;
    session::SessionService* m_sessions;
    const foundation::ClockSource* m_clock;
    VerificationKey m_key;
    AccountPolicy m_policy;
    VerificationDelivery* m_delivery;
    mutable std::mutex m_totpMutex;
    std::map<TotpEnrollmentId, PendingTotpEnrollment> m_pendingTotp;
};

}
