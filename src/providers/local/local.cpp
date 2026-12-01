/*!
 * @file        src/providers/local/local.cpp
 * @brief       Local authentication provider (implementation).
 *
 * @details
 * Defines first-party credential authentication and account directory
 * interfaces.
 *
 * @author      OpenProof contributors
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <algorithm>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>

module openproof.provider.local;

import openproof.security;

namespace openproof::provider::local {
namespace {

constexpr std::size_t kIdentifierEntropyBytes = 32U;

[[nodiscard]] foundation::Error authenticationFailure(std::string detail)
{
    return foundation::Error{
        foundation::ErrorCode::AuthenticationFailed,
        std::string{foundation::defaultErrorMessage(
            foundation::ErrorCode::AuthenticationFailed)},
        std::move(detail)};
}

[[nodiscard]] std::optional<std::string_view> parameter(
    const idp::SecretAttributeMap& parameters, std::string_view name)
{
    const auto found = parameters.find(name);
    return found == parameters.end()
               ? std::nullopt
               : std::optional<std::string_view>{found->second.expose()};
}

}

bool LocalAccountDirectory::isValidSubject(const idp::ExternalSubject& subject) noexcept
{
    const auto value = subject.value();
    return !value.empty() && value.size() <= 320U
        && std::ranges::none_of(value, [](char symbol) {
               const auto byte = static_cast<unsigned char>(symbol);
               return byte < 0x20U || byte == 0x7FU;
           });
}

struct InMemoryLocalAccountDirectory::Account final {
    Account(credentials::PasswordHash passwordHash,
            std::optional<credentials::TotpSecret> totpSecret,
            std::optional<identity::core::IdentityId> canonicalIdentity = std::nullopt)
        : identity(std::move(canonicalIdentity)),
          password(std::move(passwordHash)), totp(std::move(totpSecret))
    {
    }

    std::optional<identity::core::IdentityId> identity;
    credentials::PasswordHash password;
    std::optional<credentials::TotpSecret> totp;
    std::optional<std::uint64_t> lastAcceptedTotpStep;
    std::mutex mutex;
};

InMemoryLocalAccountDirectory::InMemoryLocalAccountDirectory(
    credentials::PasswordHasher passwordHasher,
    credentials::TotpPolicy totpPolicy,
    credentials::PasswordHash dummyHash)
    : m_passwordHasher(std::move(passwordHasher)), m_totpPolicy(totpPolicy),
      m_dummyHash(std::move(dummyHash))
{
}

InMemoryLocalAccountDirectory::~InMemoryLocalAccountDirectory() = default;

foundation::Result<std::unique_ptr<InMemoryLocalAccountDirectory>>
InMemoryLocalAccountDirectory::create(
    credentials::PasswordHasher passwordHasher,
    credentials::TotpPolicy totpPolicy)
{
    const foundation::SecretString dummyPassword{std::string(32U, 'x')};
    auto dummyHash = passwordHasher.hash(dummyPassword);
    if (!dummyHash.has_value()) {
        return foundation::fail(dummyHash.error());
    }
    return std::unique_ptr<InMemoryLocalAccountDirectory>{
        new InMemoryLocalAccountDirectory{
            std::move(passwordHasher), totpPolicy, std::move(dummyHash).value()}};
}

foundation::Status InMemoryLocalAccountDirectory::enroll(
    idp::ExternalSubject subject, const foundation::SecretString& password,
    std::optional<credentials::TotpSecret> totp)
{
    if (!LocalAccountDirectory::isValidSubject(subject)) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "The local account subject is invalid.");
    }
    auto passwordHash = m_passwordHasher.hash(password);
    if (!passwordHash.has_value()) {
        return foundation::fail(passwordHash.error());
    }
    const std::lock_guard<std::mutex> guard{m_mutex};
    if (m_accounts.contains(subject)) {
        return foundation::fail(foundation::ErrorCode::AlreadyExists,
                                "The local account already exists.");
    }
    m_accounts.emplace(std::move(subject), std::make_unique<Account>(
        std::move(passwordHash).value(), std::move(totp)));
    return foundation::ok();
}


foundation::Status InMemoryLocalAccountDirectory::enrollPending(
    identity::core::IdentityId canonicalIdentity, idp::ExternalSubject subject,
    const foundation::SecretString& password,
    std::optional<credentials::TotpSecret> totp)
{
    if (canonicalIdentity.empty() || !LocalAccountDirectory::isValidSubject(subject)) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "A pending local account requires valid identity and subject values.");
    }
    auto passwordHash = m_passwordHasher.hash(password);
    if (!passwordHash.has_value()) return foundation::fail(passwordHash.error());
    const std::lock_guard<std::mutex> guard{m_mutex};
    if (m_accounts.contains(subject)) {
        return foundation::fail(foundation::ErrorCode::AlreadyExists,
                                "The local account already exists.");
    }
    m_accounts.emplace(std::move(subject), std::make_unique<Account>(
        std::move(passwordHash).value(), std::move(totp), std::move(canonicalIdentity)));
    return foundation::ok();
}

foundation::Status InMemoryLocalAccountDirectory::rebindSubject(
    const identity::core::IdentityId& identity,
    const idp::ExternalSubject& previous,
    idp::ExternalSubject replacement)
{
    if (identity.empty() || previous.empty()
        || !LocalAccountDirectory::isValidSubject(replacement)) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "A local account rebind requires valid identifiers.");
    }
    const std::lock_guard<std::mutex> guard{m_mutex};
    if (m_accounts.contains(replacement)) {
        return foundation::fail(foundation::ErrorCode::AlreadyExists,
                                "The replacement local account subject already exists.");
    }
    const auto found = m_accounts.find(previous);
    if (found == m_accounts.end()) {
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    if (found->second->identity.has_value() && found->second->identity.value() != identity) {
        return foundation::fail(foundation::ErrorCode::PermissionDenied,
                                "The local account is owned by another identity.");
    }
    auto account = std::move(found->second);
    account->identity = identity;
    m_accounts.erase(found);
    m_accounts.emplace(std::move(replacement), std::move(account));
    return foundation::ok();
}

foundation::Status InMemoryLocalAccountDirectory::removePending(
    const identity::core::IdentityId& identity,
    const idp::ExternalSubject& subject)
{
    const std::lock_guard<std::mutex> guard{m_mutex};
    const auto found = m_accounts.find(subject);
    if (found == m_accounts.end()) return foundation::ok();
    if (!found->second->identity.has_value() || found->second->identity.value() != identity) {
        return foundation::fail(foundation::ErrorCode::PermissionDenied,
                                "The pending local account is owned by another identity.");
    }
    m_accounts.erase(found);
    return foundation::ok();
}

foundation::Status InMemoryLocalAccountDirectory::changePassword(
    const idp::ExternalSubject& subject, const foundation::SecretString& password)
{
    auto passwordHash = m_passwordHasher.hash(password);
    if (!passwordHash.has_value()) {
        return foundation::fail(passwordHash.error());
    }
    Account* account = nullptr;
    {
        const std::lock_guard<std::mutex> guard{m_mutex};
        const auto found = m_accounts.find(subject);
        if (found != m_accounts.end()) {
            account = found->second.get();
        }
    }
    if (account == nullptr) {
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{account->mutex};
    account->password = std::move(passwordHash).value();
    return foundation::ok();
}

foundation::Status InMemoryLocalAccountDirectory::verifyPassword(
    const idp::ExternalSubject& subject, const foundation::SecretString& password)
{
    Account* account = nullptr;
    {
        const std::lock_guard<std::mutex> guard{m_mutex};
        const auto found = m_accounts.find(subject);
        if (found != m_accounts.end()) account = found->second.get();
    }
    if (account == nullptr) {
        const auto dummyResult = m_passwordHasher.verify(password, m_dummyHash);
        if (!dummyResult.has_value()) return foundation::fail(dummyResult.error());
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{account->mutex};
    auto passwordMatches = m_passwordHasher.verify(password, account->password);
    if (!passwordMatches.has_value()) return foundation::fail(passwordMatches.error());
    if (!passwordMatches.value()) {
        return foundation::fail(authenticationFailure("Local password did not verify."));
    }
    // Also used before recovery-code verification: no migration until MFA succeeds.
    return foundation::ok();
}

foundation::Result<bool> InMemoryLocalAccountDirectory::passwordUpgradeNeeded(
    const idp::ExternalSubject& subject)
{
    if (!m_passwordHasher.prefersArgon2id()) return false;
    const std::lock_guard<std::mutex> guard{m_mutex};
    const auto found = m_accounts.find(subject);
    if (found == m_accounts.end()) {
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{found->second->mutex};
    return m_passwordHasher.needsRehash(found->second->password);
}

foundation::Result<bool> InMemoryLocalAccountDirectory::confirmPasswordUpgrade(
    const idp::ExternalSubject& subject, const foundation::SecretString& password)
{
    if (!m_passwordHasher.prefersArgon2id()) {
        return foundation::fail(foundation::ErrorCode::FailedPrecondition,
                                "Argon2id is not the selected password algorithm.");
    }
    const std::lock_guard<std::mutex> guard{m_mutex};
    const auto found = m_accounts.find(subject);
    if (found == m_accounts.end()) {
        auto dummy = m_passwordHasher.verify(password, m_dummyHash);
        if (!dummy) return foundation::fail(dummy.error());
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{found->second->mutex};
    auto verified = m_passwordHasher.verify(password, found->second->password);
    if (!verified) return foundation::fail(verified.error());
    if (!verified.value()) return foundation::fail(authenticationFailure(
        "Local credential verification failed."));
    auto needed = m_passwordHasher.needsRehash(found->second->password);
    if (!needed) return foundation::fail(needed.error());
    if (!needed.value()) return false;
    auto upgraded = m_passwordHasher.hash(password);
    if (!upgraded) return foundation::fail(upgraded.error());
    found->second->password = std::move(upgraded).value();
    return true;
}

foundation::Result<bool> InMemoryLocalAccountDirectory::hasTotp(
    const idp::ExternalSubject& subject)
{
    Account* account = nullptr;
    {
        const std::lock_guard<std::mutex> guard{m_mutex};
        const auto found = m_accounts.find(subject);
        if (found != m_accounts.end()) account = found->second.get();
    }
    if (account == nullptr) {
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{account->mutex};
    return account->totp.has_value();
}

foundation::Status InMemoryLocalAccountDirectory::replaceTotp(
    const idp::ExternalSubject& subject, credentials::TotpSecret& secret,
    std::string_view verificationCode, foundation::Instant now)
{
    Account* account = nullptr;
    {
        const std::lock_guard<std::mutex> guard{m_mutex};
        const auto found = m_accounts.find(subject);
        if (found != m_accounts.end()) account = found->second.get();
    }
    if (account == nullptr) {
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    auto accepted = credentials::verifyTotp(
        secret, m_totpPolicy, verificationCode, now, std::nullopt);
    if (!accepted.has_value()) return foundation::fail(accepted.error());
    const std::lock_guard<std::mutex> accountGuard{account->mutex};
    account->totp = std::move(secret);
    account->lastAcceptedTotpStep = accepted.value();
    return foundation::ok();
}

foundation::Status InMemoryLocalAccountDirectory::removeTotp(
    const idp::ExternalSubject& subject)
{
    Account* account = nullptr;
    {
        const std::lock_guard<std::mutex> guard{m_mutex};
        const auto found = m_accounts.find(subject);
        if (found != m_accounts.end()) account = found->second.get();
    }
    if (account == nullptr) {
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{account->mutex};
    if (!account->totp.has_value()) {
        return foundation::fail(foundation::ErrorCode::FailedPrecondition,
                                "TOTP is not enabled for this local account.");
    }
    account->totp.reset();
    account->lastAcceptedTotpStep.reset();
    return foundation::ok();
}

foundation::Result<LocalVerification> InMemoryLocalAccountDirectory::verify(
    const idp::ExternalSubject& subject, const foundation::SecretString& password,
    std::optional<std::string_view> totp, foundation::Instant now)
{
    Account* account = nullptr;
    {
        const std::lock_guard<std::mutex> guard{m_mutex};
        const auto found = m_accounts.find(subject);
        if (found != m_accounts.end()) {
            account = found->second.get();
        }
    }
    if (account == nullptr) {
        const auto dummyResult = m_passwordHasher.verify(password, m_dummyHash);
        if (!dummyResult.has_value()) {
            return foundation::fail(dummyResult.error());
        }
        return foundation::fail(authenticationFailure("Local account is unknown."));
    }
    const std::lock_guard<std::mutex> accountGuard{account->mutex};
    auto passwordMatches = m_passwordHasher.verify(password, account->password);
    if (!passwordMatches.has_value()) {
        return foundation::fail(passwordMatches.error());
    }
    if (!passwordMatches.value()) {
        return foundation::fail(authenticationFailure("Local password did not verify."));
    }
    if (!account->totp.has_value()) {
        const auto required = m_passwordHasher.needsRehash(account->password);
        if (required && required.value()) {
            auto upgraded = m_passwordHasher.hash(password);
            if (upgraded) account->password = std::move(upgraded).value();
        }
        return LocalVerification::Password;
    }
    if (!totp.has_value()) {
        return foundation::fail(authenticationFailure("A second factor is required."));
    }
    auto accepted = credentials::verifyTotp(
        account->totp.value(), m_totpPolicy, totp.value(), now,
        account->lastAcceptedTotpStep);
    if (!accepted.has_value()) {
        return foundation::fail(accepted.error());
    }
    account->lastAcceptedTotpStep = accepted.value();
    const auto required = m_passwordHasher.needsRehash(account->password);
    if (required && required.value()) {
        auto upgraded = m_passwordHasher.hash(password);
        if (upgraded) account->password = std::move(upgraded).value();
    }
    return LocalVerification::PasswordAndTotp;
}

LocalAuthenticationProvider::LocalAuthenticationProvider(
    idp::ProviderId id, LocalAccountDirectory& accounts,
    const foundation::ClockSource& clock, foundation::Duration challengeLifetime,
    identity::core::ExternalIdentityDirectory* identities,
    credentials::RecoveryCodeService* recoveryCodes)
    : m_id(std::move(id)), m_accounts(&accounts), m_identities(identities),
      m_recoveryCodes(recoveryCodes), m_clock(&clock),
      m_challengeLifetime(challengeLifetime)
{
    if ((m_identities == nullptr) != (m_recoveryCodes == nullptr)) {
        m_identities = nullptr;
        m_recoveryCodes = nullptr;
    }
}

idp::ProviderId LocalAuthenticationProvider::id() const { return m_id; }

idp::InteractionModel LocalAuthenticationProvider::interactionModel() const noexcept
{
    return idp::InteractionModel::ChallengeResponse;
}

idp::AssuranceLevel LocalAuthenticationProvider::maximumClaimableAssurance() const noexcept
{
    return idp::AssuranceLevel::Ial2;
}

foundation::Result<idp::AuthenticationChallenge>
LocalAuthenticationProvider::beginAuthentication(const idp::AuthenticationRequest& request)
{
    if (m_id.empty() || request.provider() != m_id
        || m_challengeLifetime <= foundation::Duration::zero()) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "The local authentication request is invalid.");
    }
    const auto subjectParameter = request.parameters().find("subject");
    if (subjectParameter == request.parameters().end()) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "The local authentication request is invalid.");
    }
    const idp::ExternalSubject subject{subjectParameter->second};
    if (!LocalAccountDirectory::isValidSubject(subject)) {
        return foundation::fail(foundation::ErrorCode::InvalidArgument,
                                "The local authentication request is invalid.");
    }
    auto identifier = security::randomTokenBase64Url(kIdentifierEntropyBytes);
    if (!identifier.has_value()) {
        return foundation::fail(identifier.error());
    }
    idp::ChallengeId challengeId{std::move(identifier).value()};
    const foundation::Instant expiresAt = m_clock->now() + m_challengeLifetime;
    idp::AuthenticationChallenge challenge{challengeId, expiresAt};
    challenge.setParameter("method", "password_totp");
    return challenge;
}

foundation::Result<idp::AuthenticationOutcome>
LocalAuthenticationProvider::completeAuthentication(
    const idp::AuthenticationResponse& response)
{
    const auto subjectValue = parameter(response.parameters(), "subject");
    if (!subjectValue.has_value()) {
        return foundation::fail(authenticationFailure("Local subject is missing."));
    }
    idp::ExternalSubject subject{std::string{subjectValue.value()}};
    if (!LocalAccountDirectory::isValidSubject(subject)) {
        return foundation::fail(authenticationFailure("Local subject is invalid."));
    }
    const foundation::Instant now = m_clock->now();
    const auto passwordValue = parameter(response.parameters(), "password");
    if (!passwordValue.has_value()) {
        return foundation::fail(authenticationFailure("Local password is missing."));
    }
    foundation::SecretString password{std::string{passwordValue.value()}};
    const auto totpValue = parameter(response.parameters(), "totp");
    const auto recoveryValue = parameter(response.parameters(), "recovery_code");
    if (totpValue.has_value() && recoveryValue.has_value()) {
        return foundation::fail(authenticationFailure(
            "TOTP and recovery code cannot be presented together."));
    }

    LocalVerification verified = LocalVerification::Password;
    if (recoveryValue.has_value()) {
        if (m_identities == nullptr || m_recoveryCodes == nullptr) {
            return foundation::fail(authenticationFailure(
                "Recovery-code authentication is not configured."));
        }
        auto totpEnabled = m_accounts->hasTotp(subject);
        if (!totpEnabled.has_value() || !totpEnabled.value()) {
            return foundation::fail(authenticationFailure(
                "Recovery code did not verify."));
        }
        auto knowledgeVerified = m_accounts->verifyPassword(subject, password);
        if (!knowledgeVerified.has_value()) {
            return foundation::fail(authenticationFailure(
                std::string{"Local credential verification failed: "}
                + std::string{knowledgeVerified.error().internalDetail()}));
        }
        const identity::core::ExternalIdentityRef external{m_id, subject};
        auto owner = m_identities->ownerOf(external);
        if (!owner.has_value() || !owner->has_value()) {
            return foundation::fail(authenticationFailure(
                "Recovery-code authentication could not resolve the local identity."));
        }
        foundation::SecretString recoveryCode{std::string{recoveryValue.value()}};
        auto consumed = m_recoveryCodes->consume(owner->value(), recoveryCode);
        if (!consumed.has_value()) {
            return foundation::fail(authenticationFailure(
                "Recovery code did not verify."));
        }
        verified = LocalVerification::PasswordAndRecoveryCode;
    } else {
        auto credentialVerified = m_accounts->verify(
            subject, password, totpValue, now);
        if (!credentialVerified.has_value()) {
            return foundation::fail(authenticationFailure(
                std::string{"Local credential verification failed: "}
                + std::string{credentialVerified.error().internalDetail()}));
        }
        verified = credentialVerified.value();
    }

    idp::VerifiedClaims claims;
    idp::ProviderEvidence evidence;
    const std::string_view method = verified == LocalVerification::Password
        ? "password"
        : verified == LocalVerification::PasswordAndTotp
            ? "password_totp"
            : "password_recovery_code";
    evidence.add("method", std::string{method});
    const bool multiFactor = verified != LocalVerification::Password;
    const idp::AuthenticationFactor factors = multiFactor
        ? idp::AuthenticationFactor::Knowledge | idp::AuthenticationFactor::Possession
        : idp::AuthenticationFactor::Knowledge;
    return idp::AuthenticationOutcome::create(
        m_id, std::move(subject), std::move(claims),
        multiFactor ? idp::AssuranceLevel::Ial2 : idp::AssuranceLevel::Ial1,
        idp::AuthenticationStrength{factors, false}, std::move(evidence), now);
}

}
