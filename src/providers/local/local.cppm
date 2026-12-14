/*!
 * @file        src/providers/local/local.cppm
 * @brief       Local authentication provider.
 *
 * @details
 * Defines first-party credential authentication and account directory
 * interfaces.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

export module openproof.provider.local;

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;

export namespace openproof::provider::local {

namespace idp = identity::provider;

/** Selects the local verification used by local. */
enum class LocalVerification {
    Password,
    PasswordAndTotp,
    PasswordAndRecoveryCode,
};

/** Credential-specific domain boundary used by the local provider. */
class LocalAccountDirectory {
public:
    LocalAccountDirectory(const LocalAccountDirectory&) = delete;
    LocalAccountDirectory& operator=(const LocalAccountDirectory&) = delete;
    LocalAccountDirectory(LocalAccountDirectory&&) = delete;
    LocalAccountDirectory& operator=(LocalAccountDirectory&&) = delete;
    /** Release the resources held by this local account directory. */
    virtual ~LocalAccountDirectory() = default;

    /** Local subjects are bounded opaque identifiers shared by enrollment and login.
     * @param subject Subject for which the operation is requested.
     * @return True when the supplied subject satisfies the expected format.
     */
    [[nodiscard]] static bool isValidSubject(const idp::ExternalSubject& subject) noexcept;

    /**
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status enroll(
        idp::ExternalSubject subject, const foundation::SecretString& password,
        std::optional<credentials::TotpSecret> totp) = 0;

    /**
     * @brief Stores a credential before an external identity link is verified.
     *
     * Used by public signup. The canonical identity must already exist but may
     * remain non-authenticating until the verification ceremony completes.
     * @param canonicalIdentity Canonical identity.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status enrollPending(
        identity::core::IdentityId canonicalIdentity, idp::ExternalSubject subject,
        const foundation::SecretString& password,
        std::optional<credentials::TotpSecret> totp) = 0;

    /** @brief Rebinds an in-memory/login alias after a verified email change.
     * @param identity Canonical identity to which the operation applies.
     * @param previous Previous.
     * @param replacement New value to store in place of the old one.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status rebindSubject(
        const identity::core::IdentityId& identity,
        const idp::ExternalSubject& previous,
        idp::ExternalSubject replacement) = 0;

    /** @brief Removes a pending credential during failed signup compensation.
     * @param identity Canonical identity to which the operation applies.
     * @param subject Subject for which the operation is requested.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status removePending(
        const identity::core::IdentityId& identity,
        const idp::ExternalSubject& subject) = 0;
    /**
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status changePassword(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password) = 0;
    /** @brief Verifies only the knowledge factor without enforcing an enrolled second factor.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status verifyPassword(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password) = 0;
    /** Only prompts when Argon2id is the configured target policy.
     * @param subject Subject for which the operation is requested.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] virtual foundation::Result<bool> passwordUpgradeNeeded(
        const idp::ExternalSubject& subject) = 0;
    /** Verify current password and conditionally replace its hash, never the password.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] virtual foundation::Result<bool> confirmPasswordUpgrade(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password) = 0;
    /**
     * @param subject Subject for which the operation is requested.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] virtual foundation::Result<bool> hasTotp(
        const idp::ExternalSubject& subject) = 0;
    /** Verifies the enrollment code, then installs/replaces the TOTP seed atomically.
     * @param subject Subject for which the operation is requested.
     * @param secret Sensitive input. Do not log its contents.
     * @param verificationCode Verification code. Borrows the underlying storage.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status replaceTotp(
        const idp::ExternalSubject& subject, credentials::TotpSecret& secret,
        std::string_view verificationCode, foundation::Instant now) = 0;
    /**
     * @param subject Subject for which the operation is requested.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status removeTotp(
        const idp::ExternalSubject& subject) = 0;
    /**
     * Verify local account directory data.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP. Borrows the underlying storage.
     * @param now Reference time used for this decision.
     * @return @c LocalVerification on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<LocalVerification> verify(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password,
        std::optional<std::string_view> totp,
        foundation::Instant now) = 0;

protected:
    /** Construct the local account directory in its initial state. */
    LocalAccountDirectory() = default;
};

/** Thread-safe single-process adapter. Persistent adapters must encrypt TOTP seeds. */
class InMemoryLocalAccountDirectory final : public LocalAccountDirectory {
public:
    /**
     * Validate the inputs and construct the in memory local account directory.
     * @param passwordHasher Password hasher.
     * @param totpPolicy TOTP policy.
     * @return A handle to @c InMemoryLocalAccountDirectory on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<std::unique_ptr<InMemoryLocalAccountDirectory>>
    create(credentials::PasswordHasher passwordHasher,
           credentials::TotpPolicy totpPolicy);
    /** Release the resources held by this in memory local account directory. */
    ~InMemoryLocalAccountDirectory() override;

    /**
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status enroll(
        idp::ExternalSubject subject, const foundation::SecretString& password,
        std::optional<credentials::TotpSecret> totp) override;
    [[nodiscard]] foundation::Status enrollPending(
        identity::core::IdentityId canonicalIdentity, idp::ExternalSubject subject,
        const foundation::SecretString& password,
        std::optional<credentials::TotpSecret> totp) override;
    [[nodiscard]] foundation::Status rebindSubject(
        const identity::core::IdentityId& identity,
        const idp::ExternalSubject& previous,
        idp::ExternalSubject replacement) override;
    [[nodiscard]] foundation::Status removePending(
        const identity::core::IdentityId& identity,
        const idp::ExternalSubject& subject) override;
    /**
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status changePassword(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password) override;
    [[nodiscard]] foundation::Status verifyPassword(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password) override;
    [[nodiscard]] foundation::Result<bool> passwordUpgradeNeeded(
        const idp::ExternalSubject& subject) override;
    [[nodiscard]] foundation::Result<bool> confirmPasswordUpgrade(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password) override;
    /**
     * @param subject Subject for which the operation is requested.
     * @return The decision on success, or an error if evaluation failed.
     */
    [[nodiscard]] foundation::Result<bool> hasTotp(
        const idp::ExternalSubject& subject) override;
    [[nodiscard]] foundation::Status replaceTotp(
        const idp::ExternalSubject& subject, credentials::TotpSecret& secret,
        std::string_view verificationCode, foundation::Instant now) override;
    /**
     * @param subject Subject for which the operation is requested.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status removeTotp(
        const idp::ExternalSubject& subject) override;
    /**
     * Verify in memory local account directory data.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP. Borrows the underlying storage.
     * @param now Reference time used for this decision.
     * @return @c LocalVerification on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<LocalVerification> verify(
        const idp::ExternalSubject& subject,
        const foundation::SecretString& password,
        std::optional<std::string_view> totp,
        foundation::Instant now) override;

private:
    struct Account;
    InMemoryLocalAccountDirectory(credentials::PasswordHasher passwordHasher,
                                  credentials::TotpPolicy totpPolicy,
                                  credentials::PasswordHash dummyHash);
    credentials::PasswordHasher m_passwordHasher;
    credentials::TotpPolicy m_totpPolicy;
    credentials::PasswordHash m_dummyHash;
    mutable std::mutex m_mutex;
    std::map<idp::ExternalSubject, std::unique_ptr<Account>> m_accounts;
};

/**
 * Concrete challenge-response provider for locally managed passwords and TOTP.
 * It intentionally has no registration API; credential administration goes
 * through LocalAccountDirectory and cannot be reached through authentication.
 */
class LocalAuthenticationProvider final : public idp::AuthenticationProvider {
public:
    /**
     * Initialize the local authentication provider with the supplied dependencies.
     * @param id Identifier of the local authentication provider.
     * @param accounts Accounts. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param challengeLifetime Challenge lifetime.
     * @param identities Identities. Keep the referenced object alive while in use.
     * @param recoveryCodes Recovery codes. Keep the referenced object alive while in use.
     */
    LocalAuthenticationProvider(
        idp::ProviderId id, LocalAccountDirectory& accounts,
        const foundation::ClockSource& clock, foundation::Duration challengeLifetime,
        identity::core::ExternalIdentityDirectory* identities = nullptr,
        credentials::RecoveryCodeService* recoveryCodes = nullptr);

    [[nodiscard]] idp::ProviderId id() const override;
    [[nodiscard]] idp::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] idp::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    /**
     * Start an authentication exchange with this provider.
     * @param request Request data supplied by the caller.
     * @return @c AuthenticationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<idp::AuthenticationChallenge>
    beginAuthentication(const idp::AuthenticationRequest& request) override;
    /**
     * Resolve the provider response for an existing exchange.
     * @param response Response received for the current exchange.
     * @return @c AuthenticationOutcome on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<idp::AuthenticationOutcome>
    completeAuthentication(const idp::AuthenticationResponse& response) override;

private:
    idp::ProviderId m_id;
    LocalAccountDirectory* m_accounts;
    identity::core::ExternalIdentityDirectory* m_identities;
    credentials::RecoveryCodeService* m_recoveryCodes;
    const foundation::ClockSource* m_clock;
    foundation::Duration m_challengeLifetime;
};

}
