#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <string>
#include <thread>

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.provider.local;

namespace {

namespace cred = openproof::credentials;

namespace fnd = openproof::foundation;

namespace core = openproof::identity::core;

namespace idp = openproof::identity::provider;

namespace local = openproof::provider::local;

constexpr fnd::Instant kNow{std::chrono::seconds{1'770'000'000}};

[[nodiscard]] fnd::Result<std::unique_ptr<local::InMemoryLocalAccountDirectory>>
accountDirectory()
{
    auto policy = cred::PasswordPolicy::create(
        1024U, 8U, 1U, 16U, 32U, 2U * 1024U * 1024U);
    if (!policy.has_value()) {
        return fnd::fail(policy.error());
    }
    auto hasher = cred::PasswordHasher::create(
        fnd::SecretString{std::string(32U, 'p')}, policy.value());
    if (!hasher.has_value()) {
        return fnd::fail(hasher.error());
    }
    return local::InMemoryLocalAccountDirectory::create(
        std::move(hasher).value(), cred::TotpPolicy::recommended());
}

[[nodiscard]] idp::AuthenticationRequest requestFor(std::string subject)
{
    idp::AuthenticationRequest request{idp::ProviderId{"local"}, idp::ClientContext{}};
    request.setParameter("subject", std::move(subject));
    return request;
}

[[nodiscard]] idp::AuthenticationResponse responseFor(
    const idp::ChallengeId& challenge, std::string password,
    std::string subject = "alice")
{
    idp::AuthenticationResponse response{challenge, idp::ClientContext{}};
    response.setParameter("subject", idp::CredentialValue{std::move(subject)});
    response.setParameter("password", idp::CredentialValue{std::move(password)});
    return response;
}

TEST(LocalProviderTest, OptionalPasswordUpgradeRequiresCurrentPassword)
{
    if (!cred::PasswordHasher::supportsArgon2id()) {
        GTEST_SKIP() << "Argon2id was not linked";
    }
    auto policy = cred::PasswordPolicy::create(
        1024U, 8U, 1U, 16U, 32U, 2U * 1024U * 1024U);
    ASSERT_TRUE(policy);
    auto modern = cred::PasswordHasher::create(
        fnd::SecretString{std::string(32U, 'p')}, policy.value(), "argon2id");
    ASSERT_TRUE(modern);
    auto accounts = local::InMemoryLocalAccountDirectory::create(
        std::move(modern).value(), cred::TotpPolicy::recommended());
    ASSERT_TRUE(accounts);
    const idp::ExternalSubject user{"alice"};
    ASSERT_TRUE(accounts.value()->enroll(user, fnd::SecretString{"correct-password"}, std::nullopt));
    EXPECT_FALSE(accounts.value()->passwordUpgradeNeeded(user).value());
    EXPECT_FALSE(accounts.value()->confirmPasswordUpgrade(
        user, fnd::SecretString{"incorrect-password"}));
    EXPECT_FALSE(accounts.value()->confirmPasswordUpgrade(
        user, fnd::SecretString{"correct-password"}).value());
    EXPECT_TRUE(accounts.value()->verifyPassword(user, fnd::SecretString{"correct-password"}));
    EXPECT_FALSE(accounts.value()->passwordUpgradeNeeded(idp::ExternalSubject{"missing"}));
}

TEST(LocalProviderTest, SubjectInvariantMatchesEnrollmentAndLogin)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};

    const std::string maximum(320U, 'a');
    const std::string oversized(321U, 'a');
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{maximum}, fnd::SecretString{"correct-password"}, std::nullopt));
    EXPECT_FALSE(directory.value()->enroll(
        idp::ExternalSubject{oversized}, fnd::SecretString{"correct-password"}, std::nullopt));
    EXPECT_FALSE(directory.value()->enroll(
        idp::ExternalSubject{"bad\nsubject"}, fnd::SecretString{"correct-password"}, std::nullopt));

    EXPECT_TRUE(provider.beginAuthentication(requestFor(maximum)));
    EXPECT_FALSE(provider.beginAuthentication(requestFor(oversized)));
    EXPECT_FALSE(provider.beginAuthentication(requestFor("bad\rsubject")));
}

TEST(LocalProviderTest, PasswordOnlyProducesKnowledgeFactorAtIal1)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"}, std::nullopt));
    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};

    auto challenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(challenge);
    auto outcome = provider.completeAuthentication(
        responseFor(challenge->id(), "correct-password"));
    ASSERT_TRUE(outcome);
    EXPECT_EQ(outcome->subject(), idp::ExternalSubject{"alice"});
    EXPECT_EQ(outcome->claimedAssurance(), idp::AssuranceLevel::Ial1);
    EXPECT_TRUE(idp::containsFactor(outcome->strength().factors(),
                                    idp::AuthenticationFactor::Knowledge));
    EXPECT_FALSE(outcome->strength().isMultiFactor());
}

TEST(LocalProviderTest, PasswordAndTotpProduceTwoFactorsAndIal2)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    auto secret = cred::TotpSecret::create(
        fnd::SecretString{"12345678901234567890"});
    ASSERT_TRUE(secret);
    auto code = cred::totpAt(secret.value(), cred::TotpPolicy::recommended(), kNow);
    ASSERT_TRUE(code);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"},
        std::optional<cred::TotpSecret>{std::move(secret).value()}));
    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};

    auto challenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(challenge);
    auto response = responseFor(challenge->id(), "correct-password");
    response.setParameter("totp", idp::CredentialValue{code.value()});
    auto outcome = provider.completeAuthentication(response);
    ASSERT_TRUE(outcome);
    EXPECT_EQ(outcome->claimedAssurance(), idp::AssuranceLevel::Ial2);
    EXPECT_TRUE(outcome->strength().isMultiFactor());
    EXPECT_FALSE(outcome->strength().isPhishingResistant());

    auto secondChallenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(secondChallenge);
    auto replay = responseFor(secondChallenge->id(), "correct-password");
    replay.setParameter("totp", idp::CredentialValue{code.value()});
    auto rejected = provider.completeAuthentication(replay);
    ASSERT_FALSE(rejected);
    EXPECT_EQ(rejected.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(LocalProviderTest, RecoveryCodeIsSecondFactorAndWrongPasswordDoesNotConsumeIt)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    auto secret = cred::TotpSecret::create(
        fnd::SecretString{"12345678901234567890"});
    ASSERT_TRUE(secret);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"},
        std::optional<cred::TotpSecret>{std::move(secret).value()}));

    core::InMemoryExternalIdentityDirectory identities;
    const core::IdentityId identity{"identity-1"};
    auto link = core::IdentityLink::request(
        identity,
        core::ExternalIdentityRef{idp::ProviderId{"local"},
                                  idp::ExternalSubject{"alice"}},
        kNow, std::chrono::minutes{5});
    ASSERT_TRUE(link);
    ASSERT_TRUE(link->requireVerification(kNow));
    ASSERT_TRUE(link->markVerified(kNow));
    ASSERT_TRUE(link->complete(kNow));
    ASSERT_TRUE(identities.attach(link.value()));

    cred::InMemoryRecoveryCodeRepository recoveryRepository;
    auto recovery = cred::RecoveryCodeService::create(
        recoveryRepository,
        fnd::SecretString{"abcdef0123456789abcdef0123456789"});
    ASSERT_TRUE(recovery);
    auto batch = recovery->issue(identity, 1U);
    ASSERT_TRUE(batch);
    ASSERT_EQ(batch->codes().size(), 1U);
    const std::string code{batch->codes().front().expose()};

    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2},
        &identities, &recovery.value()};

    auto wrongChallenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(wrongChallenge);
    auto wrong = responseFor(wrongChallenge->id(), "wrong-password");
    wrong.setParameter("recovery_code", idp::CredentialValue{code});
    auto wrongOutcome = provider.completeAuthentication(wrong);
    ASSERT_FALSE(wrongOutcome);

    auto challenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(challenge);
    auto response = responseFor(challenge->id(), "correct-password");
    response.setParameter("recovery_code", idp::CredentialValue{code});
    auto outcome = provider.completeAuthentication(response);
    ASSERT_TRUE(outcome) << outcome.error().internalDetail();
    EXPECT_EQ(outcome->claimedAssurance(), idp::AssuranceLevel::Ial2);
    EXPECT_TRUE(outcome->strength().isMultiFactor());
    EXPECT_TRUE(idp::containsFactor(
        outcome->strength().factors(), idp::AuthenticationFactor::Knowledge));
    EXPECT_TRUE(idp::containsFactor(
        outcome->strength().factors(), idp::AuthenticationFactor::Possession));

    auto replayChallenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(replayChallenge);
    auto replay = responseFor(replayChallenge->id(), "correct-password");
    replay.setParameter("recovery_code", idp::CredentialValue{code});
    auto replayed = provider.completeAuthentication(replay);
    ASSERT_FALSE(replayed);
    EXPECT_EQ(replayed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(LocalProviderTest, RecoveryCodeIsRejectedWhenTotpIsDisabled)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"}, std::nullopt));

    core::InMemoryExternalIdentityDirectory identities;
    const core::IdentityId identity{"identity-no-totp"};
    auto link = core::IdentityLink::request(
        identity,
        core::ExternalIdentityRef{idp::ProviderId{"local"},
                                  idp::ExternalSubject{"alice"}},
        kNow, std::chrono::minutes{5});
    ASSERT_TRUE(link);
    ASSERT_TRUE(link->requireVerification(kNow));
    ASSERT_TRUE(link->markVerified(kNow));
    ASSERT_TRUE(link->complete(kNow));
    ASSERT_TRUE(identities.attach(link.value()));

    cred::InMemoryRecoveryCodeRepository recoveryRepository;
    auto recovery = cred::RecoveryCodeService::create(
        recoveryRepository,
        fnd::SecretString{"abcdef0123456789abcdef0123456789"});
    ASSERT_TRUE(recovery);
    auto batch = recovery->issue(identity, 1U);
    ASSERT_TRUE(batch);
    const std::string code{batch->codes().front().expose()};

    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2},
        &identities, &recovery.value()};
    auto challenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(challenge);
    auto response = responseFor(challenge->id(), "correct-password");
    response.setParameter("recovery_code", idp::CredentialValue{code});
    auto rejected = provider.completeAuthentication(response);
    ASSERT_FALSE(rejected);
    EXPECT_EQ(rejected.error().code(), fnd::ErrorCode::AuthenticationFailed);
    auto remaining = recoveryRepository.remaining(identity);
    ASSERT_TRUE(remaining);
    EXPECT_EQ(remaining.value(), 1U);
}

TEST(LocalProviderTest, WrongPasswordDoesNotRevealAccountExistence)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"}, std::nullopt));
    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};

    auto existingChallenge = provider.beginAuthentication(requestFor("alice"));
    auto unknownChallenge = provider.beginAuthentication(requestFor("nobody"));
    ASSERT_TRUE(existingChallenge);
    ASSERT_TRUE(unknownChallenge);
    auto wrong = provider.completeAuthentication(
        responseFor(existingChallenge->id(), "wrong-password", "alice"));
    auto unknown = provider.completeAuthentication(
        responseFor(unknownChallenge->id(), "wrong-password", "nobody"));
    ASSERT_FALSE(wrong);
    ASSERT_FALSE(unknown);
    EXPECT_EQ(wrong.error(), unknown.error());
}

TEST(LocalProviderTest, CompletionCanRunOnAnotherProviderInstance)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"}, std::nullopt));
    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider first{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};
    local::LocalAuthenticationProvider second{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};

    auto challenge = first.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(challenge);
    auto outcome = second.completeAuthentication(
        responseFor(challenge->id(), "correct-password", "alice"));

    ASSERT_TRUE(outcome);
    EXPECT_EQ(outcome->subject(), idp::ExternalSubject{"alice"});
}

TEST(LocalProviderTest, CompletionRequiresBoundSubject)
{
    auto directory = accountDirectory();
    ASSERT_TRUE(directory);
    ASSERT_TRUE(directory.value()->enroll(
        idp::ExternalSubject{"alice"}, fnd::SecretString{"correct-password"}, std::nullopt));
    fnd::ManualClockSource clock{kNow};
    local::LocalAuthenticationProvider provider{
        idp::ProviderId{"local"}, *directory.value(), clock, std::chrono::minutes{2}};
    auto challenge = provider.beginAuthentication(requestFor("alice"));
    ASSERT_TRUE(challenge);
    idp::AuthenticationResponse response{challenge->id(), idp::ClientContext{}};
    response.setParameter("password", idp::CredentialValue{"correct-password"});

    auto outcome = provider.completeAuthentication(response);

    ASSERT_FALSE(outcome);
    EXPECT_EQ(outcome.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

}
