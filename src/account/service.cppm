/*!
 * @file        src/account/service.cppm
 * @brief       Account lifecycle orchestration.
 *
 * @details
 * Coordinates signup, contact verification and credential changes.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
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
    [[nodiscard]] static foundation::Result<VerificationKey>
    create(foundation::SecretString key);
    VerificationKey(const VerificationKey&) = delete;
    VerificationKey& operator=(const VerificationKey&) = delete;
    VerificationKey(VerificationKey&&) noexcept = default;
    VerificationKey& operator=(VerificationKey&&) noexcept = default;
    ~VerificationKey() = default;

private:
    friend class AccountService;
    friend class VerificationPreparation;
    explicit VerificationKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

class AccountPolicy final {
public:
    [[nodiscard]] static foundation::Result<AccountPolicy> create(
        foundation::Duration emailVerificationLifetime,
        foundation::Duration phoneVerificationLifetime,
        foundation::Duration passwordResetLifetime,
        std::uint32_t maximumAttempts);

    [[nodiscard]] foundation::Duration emailVerificationLifetime() const noexcept;
    [[nodiscard]] foundation::Duration phoneVerificationLifetime() const noexcept;
    [[nodiscard]] foundation::Duration passwordResetLifetime() const noexcept;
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
    using Prepared = std::pair<VerificationChallenge, VerificationDispatch>;

    [[nodiscard]] static foundation::Result<VerificationDigest> digest(
        const VerificationKey& key, const VerificationId& id,
        const foundation::SecretString& secret);

    [[nodiscard]] static foundation::Result<Prepared> prepare(
        const VerificationKey& key, const identity::core::IdentityId& identity,
        VerificationPurpose purpose, VerificationChannel channel,
        std::string destination, foundation::Instant now, foundation::Duration lifetime);

    [[nodiscard]] static foundation::Result<std::string> normalizePublicEmail(std::string value);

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
    virtual ~VerificationDelivery() = default;

    [[nodiscard]] virtual foundation::Status deliver(
        const VerificationDispatch& dispatch) = 0;

protected:
    VerificationDelivery() = default;
};

struct TotpEnrollmentIdTag {};
using TotpEnrollmentId = foundation::StrongId<TotpEnrollmentIdTag>;

class TotpEnrollmentStart final {
public:
    TotpEnrollmentStart(const TotpEnrollmentStart&) = delete;
    TotpEnrollmentStart& operator=(const TotpEnrollmentStart&) = delete;
    TotpEnrollmentStart(TotpEnrollmentStart&&) noexcept = default;
    TotpEnrollmentStart& operator=(TotpEnrollmentStart&&) noexcept = default;

    [[nodiscard]] const TotpEnrollmentId& id() const noexcept { return m_id; }
    [[nodiscard]] const foundation::SecretString& secretBase32() const noexcept { return m_secretBase32; }
    [[nodiscard]] foundation::Instant expiresAt() const noexcept { return m_expiresAt; }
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

    [[nodiscard]] foundation::Result<identity::core::IdentityId> signup(
        std::string email, const foundation::SecretString& password,
        std::optional<std::string> displayName = std::nullopt);

    [[nodiscard]] foundation::Status resendSignupVerification(std::string email);

    [[nodiscard]] foundation::Status verifyEmail(
        const VerificationId& id, const foundation::SecretString& secret);

    /** Verifies signup email and returns the now-linked local identity reference. */
    [[nodiscard]] foundation::Result<identity::core::ExternalIdentityRef>
    verifyEmailAndGetExternal(
        const VerificationId& id, const foundation::SecretString& secret);

    [[nodiscard]] foundation::Status beginEmailChange(
        const identity::core::IdentityId& identity, std::string replacementEmail);

    [[nodiscard]] foundation::Status completeEmailChange(
        const identity::core::IdentityId& expectedIdentity,
        const VerificationId& id, const foundation::SecretString& secret,
        const foundation::SecretString* newPassword = nullptr);

    [[nodiscard]] foundation::Status beginPhoneVerification(
        const identity::core::IdentityId& identity, std::string phoneNumber);

    [[nodiscard]] foundation::Status completePhoneVerification(
        const identity::core::IdentityId& expectedIdentity,
        const VerificationId& id, const foundation::SecretString& secret);

    /** Returns success even when the email is unknown, preventing account enumeration. */
    [[nodiscard]] foundation::Status beginPasswordReset(std::string email);

    [[nodiscard]] foundation::Status completePasswordReset(
        const VerificationId& id, const foundation::SecretString& secret,
        const foundation::SecretString& newPassword);

    [[nodiscard]] foundation::Status updateProfile(
        const identity::core::IdentityId& identity,
        std::optional<std::string> displayName,
        std::optional<std::string> preferredUsername,
        std::optional<std::string> locale,
        std::optional<std::string> pictureUrl,
        std::optional<std::string> avatarSource = std::nullopt);

    /** Returns the current self-service identity profile. */
    [[nodiscard]] foundation::Result<identity::profile::IdentityProfile> profile(
        const identity::core::IdentityId& identity) const;

    /** nullopt means this identity has no local email/password method. */
    [[nodiscard]] foundation::Result<std::optional<bool>> totpEnabled(
        const identity::core::IdentityId& identity) const;
    /** nullopt for externally authenticated identities without local passwords. */
    [[nodiscard]] foundation::Result<std::optional<bool>> passwordUpgradeNeeded(
        const identity::core::IdentityId& identity) const;
    [[nodiscard]] foundation::Result<bool> confirmPasswordUpgrade(
        const identity::core::IdentityId& identity,
        const foundation::SecretString& password);
    [[nodiscard]] foundation::Result<TotpEnrollmentStart> beginTotpEnrollment(
        const identity::core::IdentityId& identity,
        const foundation::SecretString& password,
        identity::provider::AssuranceLevel currentAssurance);
    [[nodiscard]] foundation::Status completeTotpEnrollment(
        const identity::core::IdentityId& identity,
        const TotpEnrollmentId& enrollmentId,
        std::string_view verificationCode,
        identity::provider::AssuranceLevel currentAssurance);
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

    struct PendingTotpEnrollment {
        identity::core::IdentityId identity;
        identity::provider::ExternalSubject subject;
        credentials::TotpSecret secret;
        foundation::Instant expiresAt{};
        bool replacementAuthorized{};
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
