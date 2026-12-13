#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

import openproof.authentication;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.profile;
import openproof.identity.provider;
import openproof.security;

namespace auth = openproof::authentication;

namespace fnd = openproof::foundation;

namespace core = openproof::identity::core;

namespace profile = openproof::identity::profile;

namespace idp = openproof::identity::provider;

namespace sec = openproof::security;

namespace {

constexpr fnd::Instant kNow{std::chrono::milliseconds{1'770'000'000'000}};

constexpr fnd::Duration kServiceLifetime{std::chrono::minutes{5}};

[[nodiscard]] idp::BindingDigest bindingOf(std::string_view value)
{
    const auto digest = sec::sha256(value);
    EXPECT_TRUE(digest.has_value());
    return digest.value_or(idp::BindingDigest{});
}

class ControlledProvider final : public idp::AuthenticationProvider {
public:
    explicit ControlledProvider(std::string id)
        : m_id(std::move(id))
    {
    }

    [[nodiscard]] idp::ProviderId id() const override
    {
        return idp::ProviderId{m_id};
    }

    [[nodiscard]] idp::InteractionModel interactionModel() const noexcept override
    {
        return model;
    }

    [[nodiscard]] idp::AssuranceLevel maximumClaimableAssurance() const noexcept override
    {
        return declaredMaximum;
    }

    [[nodiscard]] fnd::Result<idp::AuthenticationChallenge>
    beginAuthentication(const idp::AuthenticationRequest&) override
    {
        ++beginCalls;
        if (throwOnBegin) {
            throw std::runtime_error{"provider start failure"};
        }
        if (failBegin) {
            return fnd::fail(fnd::Error{fnd::ErrorCode::NotFound,
                                        "provider leaked that the account is absent"});
        }
        return idp::AuthenticationChallenge{idp::ChallengeId{challengeId},
                                            kNow + std::chrono::minutes{10}};
    }

    [[nodiscard]] fnd::Result<idp::AuthenticationOutcome>
    completeAuthentication(const idp::AuthenticationResponse& response) override
    {
        ++completeCalls;
        if (throwOnComplete) {
            throw std::runtime_error{"provider completion failure"};
        }
        if (failComplete) {
            return fnd::fail(fnd::Error{fnd::ErrorCode::NotFound,
                                        "provider leaked that the account is absent"});
        }
        const auto proof = response.parameters().find("proof");
        if (proof == response.parameters().end() || proof->second.expose() != "valid") {
            return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        }
        if (advancingClock != nullptr) {
            advancingClock->advance(std::chrono::milliseconds{1});
            verifiedAt = advancingClock->now();
        }

        return idp::AuthenticationOutcome::create(
            idp::ProviderId{outcomeProvider.empty() ? m_id : outcomeProvider},
            idp::ExternalSubject{outcomeSubject}, claims, outcomeAssurance,
            idp::AuthenticationStrength{idp::AuthenticationFactor::Possession, true},
            idp::ProviderEvidence{}, verifiedAt);
    }

    idp::InteractionModel model{idp::InteractionModel::Redirect};
    idp::AssuranceLevel declaredMaximum{idp::AssuranceLevel::Ial3};
    idp::AssuranceLevel outcomeAssurance{idp::AssuranceLevel::Ial2};
    fnd::Instant verifiedAt{kNow};
    std::string outcomeProvider;
    std::string outcomeSubject{"subject-1"};
    idp::VerifiedClaims claims;
    std::string challengeId{"challenge-1"};
    bool failBegin{false};
    bool failComplete{false};
    bool throwOnBegin{false};
    bool throwOnComplete{false};
    fnd::ManualClockSource* advancingClock{nullptr};
    int beginCalls{0};
    int completeCalls{0};

private:
    std::string m_id;
};

struct Fixture {
    Fixture()
        : clock(kNow)
    {
        auto owned = std::make_unique<ControlledProvider>("provider-a");
        implementation = owned.get();
        EXPECT_TRUE(registry.registerProvider(std::move(owned)).has_value());

        core::IdentityLink link =
            core::IdentityLink::request(
                core::IdentityId{"identity-1"},
                core::ExternalIdentityRef{idp::ProviderId{"provider-a"},
                                          idp::ExternalSubject{"subject-1"}},
                kNow, kServiceLifetime)
                .value();
        EXPECT_TRUE(link.requireVerification(kNow).has_value());
        EXPECT_TRUE(link.markVerified(kNow).has_value());
        EXPECT_TRUE(link.complete(kNow).has_value());
        EXPECT_TRUE(identities.attach(link).has_value());
    }

    [[nodiscard]] auth::AuthenticationService service(
        idp::AssuranceLevel trustedMaximum = idp::AssuranceLevel::Ial3)
    {
        auth::ProviderTrustPolicy policy;
        EXPECT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, trustedMaximum).has_value());
        return auth::AuthenticationService{registry, transactions, identities, clock,
                                           std::move(policy), kServiceLifetime};
    }

    [[nodiscard]] idp::AuthenticationRequest request(
        idp::AssuranceLevel requested = idp::AssuranceLevel::Ial2) const
    {
        idp::AuthenticationRequest value{idp::ProviderId{"provider-a"}, idp::ClientContext{}};
        value.setRequestedAssurance(requested);
        return value;
    }

    idp::ProviderRegistry registry;
    idp::InMemoryAuthenticationTransactionStore transactions;
    core::InMemoryExternalIdentityDirectory identities;
    fnd::ManualClockSource clock;
    ControlledProvider* implementation{nullptr};
};

[[nodiscard]] idp::AuthenticationResponse validResponse(const idp::ChallengeId& challengeId)
{
    idp::AuthenticationResponse response{challengeId, idp::ClientContext{}};
    response.setParameter("proof", idp::CredentialValue{"valid"});
    return response;
}

TEST(AuthenticationServiceTest, CompletionCanRunOnAnotherBrokerInstanceWithSharedTransactionStore)
{
    idp::ProviderRegistry firstRegistry;
    idp::ProviderRegistry secondRegistry;
    auto firstOwned = std::make_unique<ControlledProvider>("provider-a");
    auto secondOwned = std::make_unique<ControlledProvider>("provider-a");
    auto* firstProvider = firstOwned.get();
    auto* secondProvider = secondOwned.get();
    ASSERT_TRUE(firstRegistry.registerProvider(std::move(firstOwned)));
    ASSERT_TRUE(secondRegistry.registerProvider(std::move(secondOwned)));

    idp::InMemoryAuthenticationTransactionStore transactions;
    core::InMemoryExternalIdentityDirectory identities;
    fnd::ManualClockSource clock{kNow};
    core::IdentityLink link = core::IdentityLink::request(
        core::IdentityId{"identity-1"},
        core::ExternalIdentityRef{idp::ProviderId{"provider-a"},
                                  idp::ExternalSubject{"subject-1"}},
        kNow, kServiceLifetime).value();
    ASSERT_TRUE(link.requireVerification(kNow));
    ASSERT_TRUE(link.markVerified(kNow));
    ASSERT_TRUE(link.complete(kNow));
    ASSERT_TRUE(identities.attach(link));

    auth::ProviderTrustPolicy firstPolicy;
    auth::ProviderTrustPolicy secondPolicy;
    ASSERT_TRUE(firstPolicy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    ASSERT_TRUE(secondPolicy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    auth::AuthenticationService firstService{
        firstRegistry, transactions, identities, clock, std::move(firstPolicy), kServiceLifetime};
    auth::AuthenticationService secondService{
        secondRegistry, transactions, identities, clock, std::move(secondPolicy), kServiceLifetime};

    idp::AuthenticationRequest request{idp::ProviderId{"provider-a"}, idp::ClientContext{}};
    request.setRequestedAssurance(idp::AssuranceLevel::Ial2);
    const auto binding = bindingOf("shared-pre-auth-cookie");
    auto started = firstService.begin(request, binding, fnd::CorrelationId{"corr-cross-node"});
    ASSERT_TRUE(started);

    auto completed = secondService.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_TRUE(completed);
    EXPECT_EQ(firstProvider->beginCalls, 1);
    EXPECT_EQ(firstProvider->completeCalls, 0);
    EXPECT_EQ(secondProvider->beginCalls, 0);
    EXPECT_EQ(secondProvider->completeCalls, 1);
}

TEST(AuthenticationServiceTest, CompletesOnlyThroughASingleUseBoundTransaction)
{
    Fixture fixture;
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("pre-auth-cookie");

    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());
    EXPECT_FALSE(started->transactionId().empty());
    EXPECT_FALSE(started->continuationToken().empty());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(), binding, response);
    ASSERT_TRUE(completed.has_value());
    EXPECT_EQ(completed->outcome().provider(), idp::ProviderId{"provider-a"});
    EXPECT_EQ(completed->identity(), core::IdentityId{"identity-1"});
    EXPECT_EQ(fixture.implementation->completeCalls, 1);

    const auto replay = service.complete(started->transactionId(),
                                         started->continuationToken(), binding, response);
    ASSERT_FALSE(replay.has_value());
    EXPECT_EQ(fixture.implementation->completeCalls, 1)
        << "a replay must be rejected before provider verification runs again";
}

TEST(AuthenticationServiceTest, RefusesAProviderWithoutIndependentTrustPolicy)
{
    Fixture fixture;
    auth::ProviderTrustPolicy emptyPolicy;
    auth::AuthenticationService service{fixture.registry, fixture.transactions,
                                        fixture.identities, fixture.clock,
                                        std::move(emptyPolicy), kServiceLifetime};

    const auto started = service.begin(fixture.request(), bindingOf("agent"),
                                       fnd::CorrelationId{"corr-1"});

    ASSERT_FALSE(started.has_value());
    EXPECT_EQ(started.error().code(), fnd::ErrorCode::AuthenticationFailed);
    EXPECT_EQ(fixture.implementation->beginCalls, 0);
}

TEST(AuthenticationServiceTest, RefusesRequestedAssuranceAboveTheEffectiveCap)
{
    Fixture fixture;
    auto service = fixture.service(idp::AssuranceLevel::Ial1);

    const auto started = service.begin(fixture.request(idp::AssuranceLevel::Ial2),
                                       bindingOf("agent"), fnd::CorrelationId{"corr-1"});

    ASSERT_FALSE(started.has_value());
    EXPECT_EQ(started.error().code(), fnd::ErrorCode::AssuranceInsufficient);
    EXPECT_EQ(fixture.implementation->beginCalls, 0);
}

TEST(AuthenticationServiceTest, NormalizesProviderErrorsAtBothBrokerBoundaries)
{
    Fixture startFixture;
    startFixture.implementation->failBegin = true;
    auto startService = startFixture.service();
    const auto started = startService.begin(startFixture.request(), bindingOf("agent"),
                                            fnd::CorrelationId{"corr-1"});
    ASSERT_FALSE(started.has_value());
    EXPECT_EQ(started.error().code(), fnd::ErrorCode::AuthenticationFailed);
    EXPECT_EQ(started.error().message(),
              fnd::defaultErrorMessage(fnd::ErrorCode::AuthenticationFailed));

    Fixture completionFixture;
    completionFixture.implementation->failComplete = true;
    auto completionService = completionFixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto pending = completionService.begin(completionFixture.request(), binding,
                                           fnd::CorrelationId{"corr-2"});
    ASSERT_TRUE(pending.has_value());
    const auto completed = completionService.complete(
        pending->transactionId(), pending->continuationToken(), binding,
        validResponse(pending->challenge().id()));
    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
    EXPECT_EQ(completed.error().message(),
              fnd::defaultErrorMessage(fnd::ErrorCode::AuthenticationFailed));
}

TEST(AuthenticationServiceTest, ContainsProviderExceptionsAtBothBrokerBoundaries)
{
    Fixture startFixture;
    startFixture.implementation->throwOnBegin = true;
    auto startService = startFixture.service();
    const auto started = startService.begin(startFixture.request(), bindingOf("agent"),
                                            fnd::CorrelationId{"corr-1"});
    ASSERT_FALSE(started.has_value());
    EXPECT_EQ(started.error().code(), fnd::ErrorCode::AuthenticationFailed);

    Fixture completionFixture;
    completionFixture.implementation->throwOnComplete = true;
    auto completionService = completionFixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto pending = completionService.begin(completionFixture.request(), binding,
                                           fnd::CorrelationId{"corr-2"});
    ASSERT_TRUE(pending.has_value());
    const auto completed = completionService.complete(
        pending->transactionId(), pending->continuationToken(), binding,
        validResponse(pending->challenge().id()));
    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, RefusesAnOutcomeUnderAnotherProviderIdentifier)
{
    Fixture fixture;
    fixture.implementation->outcomeProvider = "attacker-provider";
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(), binding, response);

    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, RefusesAnOutcomeAboveEitherAssuranceCap)
{
    Fixture fixture;
    fixture.implementation->outcomeAssurance = idp::AssuranceLevel::Ial3;
    auto service = fixture.service(idp::AssuranceLevel::Ial2);
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(), binding, response);

    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, RefusesAnExternalSubjectWithoutAnExplicitIdentityLink)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "unlinked-subject";
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(), binding, response);

    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, ChallengeSubstitutionBurnsTheTransaction)
{
    Fixture fixture;
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse substituted =
        validResponse(idp::ChallengeId{"different-challenge"});
    const auto first = service.complete(started->transactionId(),
                                        started->continuationToken(), binding, substituted);
    ASSERT_FALSE(first.has_value());
    EXPECT_EQ(fixture.implementation->completeCalls, 0);

    const idp::AuthenticationResponse correct = validResponse(started->challenge().id());
    const auto second = service.complete(started->transactionId(),
                                         started->continuationToken(), binding, correct);
    ASSERT_FALSE(second.has_value());
    EXPECT_EQ(fixture.implementation->completeCalls, 0);
}

TEST(AuthenticationServiceTest, CrossSessionSubstitutionNeverReachesTheProvider)
{
    Fixture fixture;
    auto service = fixture.service();
    const idp::BindingDigest victimBinding = bindingOf("victim");
    auto started = service.begin(fixture.request(), victimBinding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(),
                                            bindingOf("attacker"), response);

    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(fixture.implementation->completeCalls, 0);
}

TEST(AuthenticationServiceTest, RefusesCompletionBelowTheOriginallyRequestedAssurance)
{
    Fixture fixture;
    fixture.implementation->outcomeAssurance = idp::AssuranceLevel::Ial1;
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(idp::AssuranceLevel::Ial2), binding,
                                 fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(), binding, response);

    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AssuranceInsufficient);
}

TEST(AuthenticationServiceTest, RefusesVerificationTimeOutsideTheTransactionWindow)
{
    Fixture fixture;
    fixture.implementation->verifiedAt = kNow - std::chrono::milliseconds{1};
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started.has_value());

    const idp::AuthenticationResponse response = validResponse(started->challenge().id());
    const auto completed = service.complete(started->transactionId(),
                                            started->continuationToken(), binding, response);

    ASSERT_FALSE(completed.has_value());
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, AllowsProviderToFinishAfterCompletionBegins)
{
    Fixture fixture;
    fixture.implementation->advancingClock = &fixture.clock;
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding,
                                 fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started);

    const auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_TRUE(completed) << completed.error().internalDetail();
    EXPECT_EQ(completed->outcome().verifiedAt(),
              kNow + std::chrono::milliseconds{1});
}

TEST(AuthenticationServiceTest, StillRefusesAProviderTimestampAfterCompletion)
{
    Fixture fixture;
    fixture.implementation->verifiedAt = kNow + std::chrono::minutes{1};
    auto service = fixture.service();
    const idp::BindingDigest binding = bindingOf("agent");
    auto started = service.begin(fixture.request(), binding,
                                 fnd::CorrelationId{"corr-1"});
    ASSERT_TRUE(started);

    const auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_FALSE(completed);
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(ProviderTrustPolicyTest, DuplicateRulesCannotSilentlyReplaceAReviewedCap)
{
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial2)
                    .has_value());

    const fnd::Status duplicate =
        policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial4);

    ASSERT_FALSE(duplicate.has_value());
    EXPECT_EQ(duplicate.error().code(), fnd::ErrorCode::AlreadyExists);
    EXPECT_EQ(policy.maximumFor(idp::ProviderId{"provider-a"}), idp::AssuranceLevel::Ial2);
}

}

TEST(ProviderTrustPolicyTest, DenyListRestrictsOnlySelectedProviders)
{
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"google"}, idp::AssuranceLevel::Ial1, true));
    ASSERT_TRUE(policy.trust(idp::ProviderId{"farcaster"}, idp::AssuranceLevel::Ial1, true));
    ASSERT_TRUE(policy.trust(idp::ProviderId{"passkey"}, idp::AssuranceLevel::Ial2, false));

    ASSERT_TRUE(policy.disableSelfProvisioningFor(" google , passkey ").has_value());
    EXPECT_FALSE(policy.maySelfProvision(idp::ProviderId{"google"}));
    EXPECT_FALSE(policy.maySelfProvision(idp::ProviderId{"passkey"}));
    EXPECT_TRUE(policy.maySelfProvision(idp::ProviderId{"farcaster"}));
    EXPECT_EQ(policy.maximumFor(idp::ProviderId{"google"}), idp::AssuranceLevel::Ial1);
}

TEST(ProviderTrustPolicyTest, VerifiedEmailConvergenceHasIndependentDenyPolicy)
{
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"google"}, idp::AssuranceLevel::Ial1, true));
    ASSERT_TRUE(policy.trust(idp::ProviderId{"github"}, idp::AssuranceLevel::Ial1, true));
    ASSERT_TRUE(policy.trust(idp::ProviderId{"passkey"}, idp::AssuranceLevel::Ial2));
    EXPECT_TRUE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"google"}));
    EXPECT_FALSE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"passkey"}));
    EXPECT_FALSE(policy.disableVerifiedEmailConvergenceFor("google,unknown"));
    EXPECT_TRUE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"google"}));
    ASSERT_TRUE(policy.disableVerifiedEmailConvergenceFor(" google "));
    EXPECT_FALSE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"google"}));
    EXPECT_TRUE(policy.maySelfProvision(idp::ProviderId{"google"}));
    EXPECT_TRUE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"github"}));
    EXPECT_FALSE(policy.disableVerifiedEmailConvergenceFor("github,github"));
    EXPECT_TRUE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"github"}));
    ASSERT_TRUE(policy.disableVerifiedEmailConvergenceFor("*"));
    EXPECT_FALSE(policy.mayConvergeOnVerifiedEmail(idp::ProviderId{"github"}));
    EXPECT_TRUE(policy.maySelfProvision(idp::ProviderId{"github"}));
}

TEST(ProviderTrustPolicyTest, DenyListValidationIsFailClosedAndAtomic)
{
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"google"}, idp::AssuranceLevel::Ial1, true));
    ASSERT_TRUE(policy.trust(idp::ProviderId{"farcaster"}, idp::AssuranceLevel::Ial1, true));
    constexpr std::string_view invalid[] = {
        "", " ", ",google", "google,", "google,,farcaster",
        "google,google", "google,unknown", "google,*", "*,google"};
    for (const auto list : invalid) {
        const auto result = policy.disableSelfProvisioningFor(list);
        EXPECT_FALSE(result.has_value()) << list;
        EXPECT_TRUE(policy.maySelfProvision(idp::ProviderId{"google"})) << list;
        EXPECT_TRUE(policy.maySelfProvision(idp::ProviderId{"farcaster"})) << list;
    }
    ASSERT_TRUE(policy.disableSelfProvisioningFor(" * ").has_value());
    EXPECT_FALSE(policy.maySelfProvision(idp::ProviderId{"google"}));
    EXPECT_FALSE(policy.maySelfProvision(idp::ProviderId{"farcaster"}));
}

TEST(AuthenticationServiceTest, DisabledSelfProvisioningPreservesLinkedWalletLoginButRejectsUnknown)
{
    Fixture fixture;
    core::InMemoryIdentityRepository lifecycle;
    const core::OrganizationId organization{"organization-a"};
    auto canonical = core::Identity::create(core::IdentityId{"identity-1"},
                                            core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()).has_value());
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    ASSERT_TRUE(policy.disableSelfProvisioningFor("provider-a").has_value());
    EXPECT_FALSE(policy.maySelfProvision(idp::ProviderId{"provider-a"}));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization};
    const auto existingBinding = bindingOf("linked-wallet-login");
    auto existing = service.begin(
        fixture.request(), existingBinding, fnd::CorrelationId{"corr-linked-wallet"});
    ASSERT_TRUE(existing);
    auto authenticated = service.complete(
        existing->transactionId(), existing->continuationToken(), existingBinding,
        validResponse(existing->challenge().id()));
    ASSERT_TRUE(authenticated);
    EXPECT_EQ(authenticated->identity(), core::IdentityId{"identity-1"});

    fixture.implementation->outcomeSubject = "unlinked-new-wallet";
    fixture.implementation->challengeId = "new-wallet-challenge";
    const auto unknownBinding = bindingOf("new-wallet-login");
    auto unknown = service.begin(
        fixture.request(), unknownBinding, fnd::CorrelationId{"corr-new-wallet"});
    ASSERT_TRUE(unknown);
    auto refused = service.complete(
        unknown->transactionId(), unknown->continuationToken(), unknownBinding,
        validResponse(unknown->challenge().id()));
    ASSERT_FALSE(refused.has_value());
    EXPECT_EQ(refused.error().code(), fnd::ErrorCode::AuthenticationFailed);
    EXPECT_EQ(lifecycle.size(), 1U); // No second canonical identity was created.
}

TEST(AuthenticationServiceTest, SelfProvisioningCreatesOnlyANewCanonicalIdentityForVerifiedSubject)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "new-federated-subject";
    core::InMemoryIdentityRepository lifecycle;
    const core::OrganizationId organization{"organization-a"};
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization};
    const auto binding = bindingOf("federated-browser");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-federated"});
    ASSERT_TRUE(started);

    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_TRUE(completed);
    EXPECT_EQ(lifecycle.size(), 1U);
    auto owner = fixture.identities.ownerOf(core::ExternalIdentityRef{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"new-federated-subject"}});
    ASSERT_TRUE(owner);
    ASSERT_TRUE(owner->has_value());
    EXPECT_EQ(owner->value(), completed->identity());
    auto canonical = lifecycle.findById(organization, completed->identity());
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(canonical->has_value());
    EXPECT_TRUE(canonical->value().canAuthenticate());
}

TEST(AuthenticationServiceTest, ConnectionCeremonyAttachesToItsServerBoundIdentity)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "subject-2";
    auto service = fixture.service();
    const auto binding = bindingOf("authenticated-browser");
    auto started = service.beginConnection(
        fixture.request(), binding, fnd::CorrelationId{"corr-connect"},
        core::IdentityId{"identity-1"});
    ASSERT_TRUE(started) << started.error().internalDetail();

    auto connected = service.completeConnection(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_TRUE(connected) << connected.error().internalDetail();
    EXPECT_EQ(connected->providerId(), idp::ProviderId{"provider-a"});
    EXPECT_EQ(connected->subject(), idp::ExternalSubject{"subject-2"});
    auto owner = fixture.identities.ownerOf(*connected);
    ASSERT_TRUE(owner);
    ASSERT_TRUE(owner->has_value());
    EXPECT_EQ(owner->value(), core::IdentityId{"identity-1"});
}

TEST(AuthenticationServiceTest, LoginAndConnectionCeremoniesCannotBeSwapped)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "subject-2";
    auto service = fixture.service();
    const auto binding = bindingOf("authenticated-browser");

    auto connection = service.beginConnection(
        fixture.request(), binding, fnd::CorrelationId{"corr-connect"},
        core::IdentityId{"identity-1"});
    ASSERT_TRUE(connection);
    auto connectionAsLogin = service.complete(
        connection->transactionId(), connection->continuationToken(), binding,
        validResponse(connection->challenge().id()));
    ASSERT_FALSE(connectionAsLogin);
    EXPECT_EQ(connectionAsLogin.error().code(), fnd::ErrorCode::AuthenticationFailed);

    auto login = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-login"});
    ASSERT_TRUE(login);
    auto loginAsConnection = service.completeConnection(
        login->transactionId(), login->continuationToken(), binding,
        validResponse(login->challenge().id()));
    ASSERT_FALSE(loginAsConnection);
    EXPECT_EQ(loginAsConnection.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, ConnectionRefusesAnAccountOwnedByAnotherIdentity)
{
    Fixture fixture;
    auto service = fixture.service();
    const auto binding = bindingOf("authenticated-browser");
    auto started = service.beginConnection(
        fixture.request(), binding, fnd::CorrelationId{"corr-connect"},
        core::IdentityId{"identity-2"});
    ASSERT_TRUE(started);

    auto connected = service.completeConnection(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_FALSE(connected);
    EXPECT_EQ(connected.error().code(), fnd::ErrorCode::Conflict);
    auto owner = fixture.identities.ownerOf(core::ExternalIdentityRef{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"subject-1"}});
    ASSERT_TRUE(owner);
    ASSERT_TRUE(owner->has_value());
    EXPECT_EQ(owner->value(), core::IdentityId{"identity-1"});
}

TEST(AuthenticationServiceTest, DisconnectRefusesTheLastSignInMethod)
{
    Fixture fixture;
    auto service = fixture.service();
    const core::ExternalIdentityRef first{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"subject-1"}};

    auto last = service.disconnect(core::IdentityId{"identity-1"}, first);
    ASSERT_FALSE(last);
    EXPECT_EQ(last.error().code(), fnd::ErrorCode::FailedPrecondition);

    fixture.implementation->outcomeSubject = "subject-2";
    const auto binding = bindingOf("authenticated-browser");
    auto started = service.beginConnection(
        fixture.request(), binding, fnd::CorrelationId{"corr-connect"},
        core::IdentityId{"identity-1"});
    ASSERT_TRUE(started);
    auto second = service.completeConnection(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_TRUE(second);

    auto removed = service.disconnect(core::IdentityId{"identity-1"}, *second);
    ASSERT_TRUE(removed) << removed.error().internalDetail();
    auto remaining = service.connections(core::IdentityId{"identity-1"});
    ASSERT_TRUE(remaining);
    ASSERT_EQ(remaining->size(), 1U);
    EXPECT_EQ(remaining->front().providerId(), first.providerId());
    EXPECT_EQ(remaining->front().subject(), first.subject());
}

TEST(AuthenticationServiceTest, SelfProvisioningPersistsVerifiedProfileClaims)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "new-profile-subject";
    fixture.implementation->claims.set(idp::ClaimName::DisplayName, "Ada Example");
    fixture.implementation->claims.set(idp::ClaimName::PreferredUsername, "ada");
    fixture.implementation->claims.set(idp::ClaimName::Email, "ada@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");
    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};
    const auto binding = bindingOf("federated-browser");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-profile"});
    ASSERT_TRUE(started);

    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_TRUE(completed) << completed.error().internalDetail();
    auto stored = profiles.find(completed->identity());
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().displayName(), "Ada Example");
    EXPECT_EQ(stored->value().preferredUsername(), "ada");
    EXPECT_EQ(stored->value().email(), "ada@example.test");
    EXPECT_TRUE(stored->value().emailVerified());
}

TEST(AuthenticationServiceTest, SelfProvisioningUsesProviderUsernameAsInitialDisplayName)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "username-only-subject";
    fixture.implementation->claims.set(idp::ClaimName::PreferredUsername, "provider-handle");
    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(
        idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};
    const auto binding = bindingOf("username-fallback-browser");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-username-fallback"});
    ASSERT_TRUE(started);

    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_TRUE(completed) << completed.error().internalDetail();
    auto stored = profiles.find(completed->identity());
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().preferredUsername(), "provider-handle");
    EXPECT_EQ(stored->value().displayName(), "provider-handle");
}

TEST(AuthenticationServiceTest, SelfProvisioningConvergesOnSingleActiveVerifiedEmail)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "google-subject-new";
    fixture.implementation->claims.set(idp::ClaimName::Email, "person@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");

    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    const core::IdentityId existingIdentity{"existing-local-identity"};

    auto canonical = core::Identity::create(
        existingIdentity, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));

    auto current = profile::IdentityProfile::create(existingIdentity, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(current->setEmail("person@example.test", true, kNow));
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(
        idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const auto binding = bindingOf("verified-email-convergence");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-email-convergence"});
    ASSERT_TRUE(started);

    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_TRUE(completed) << completed.error().internalDetail();
    EXPECT_EQ(completed->identity(), existingIdentity);

    auto owner = fixture.identities.ownerOf(core::ExternalIdentityRef{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"google-subject-new"}});
    ASSERT_TRUE(owner);
    ASSERT_TRUE(owner->has_value());
    EXPECT_EQ(owner->value(), existingIdentity);
}

TEST(AuthenticationServiceTest, DisabledEmailConvergenceRejectsUnsolicitedLinkWithoutDuplicate)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "unlinked-google-subject";
    fixture.implementation->claims.set(idp::ClaimName::Email, "person@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");

    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    const core::IdentityId existingIdentity{"existing-local-identity"};
    auto canonical = core::Identity::create(existingIdentity, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));
    auto current = profile::IdentityProfile::create(existingIdentity, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(current->setEmail("person@example.test", true, kNow));
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    ASSERT_TRUE(policy.disableVerifiedEmailConvergenceFor("provider-a"));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const auto binding = bindingOf("email-convergence-disabled");
    auto started = service.begin(fixture.request(), binding, fnd::CorrelationId{"corr-deny-email"});
    ASSERT_TRUE(started);
    auto rejected = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_FALSE(rejected);
    EXPECT_EQ(rejected.error().code(), fnd::ErrorCode::AuthenticationFailed);
    EXPECT_EQ(lifecycle.size(), 1U);
    const core::ExternalIdentityRef unlinked{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"unlinked-google-subject"}};
    auto owner = fixture.identities.ownerOf(unlinked);
    ASSERT_TRUE(owner);
    EXPECT_FALSE(owner->has_value());

    // Explicit connection is still permitted when the user is authenticated.
    fixture.implementation->challengeId = "connection-challenge";
    const auto connectBinding = bindingOf("explicit-account-connection");
    auto connection = service.beginConnection(
        fixture.request(), connectBinding, fnd::CorrelationId{"corr-explicit-link"},
        existingIdentity);
    ASSERT_TRUE(connection);
    auto connected = service.completeConnection(
        connection->transactionId(), connection->continuationToken(), connectBinding,
        validResponse(connection->challenge().id()));
    ASSERT_TRUE(connected) << connected.error().internalDetail();
    auto linkedOwner = fixture.identities.ownerOf(unlinked);
    ASSERT_TRUE(linkedOwner);
    ASSERT_TRUE(linkedOwner->has_value());
    EXPECT_EQ(linkedOwner->value(), existingIdentity);
    EXPECT_EQ(lifecycle.size(), 1U);

    // An explicitly linked subject retains normal sign-in despite the deny policy.
    fixture.implementation->challengeId = "linked-login-challenge";
    const auto linkedBinding = bindingOf("linked-after-explicit-connection");
    auto linkedLogin = service.begin(
        fixture.request(), linkedBinding, fnd::CorrelationId{"corr-linked-login"});
    ASSERT_TRUE(linkedLogin);
    auto authenticated = service.complete(
        linkedLogin->transactionId(), linkedLogin->continuationToken(), linkedBinding,
        validResponse(linkedLogin->challenge().id()));
    ASSERT_TRUE(authenticated) << authenticated.error().internalDetail();
    EXPECT_EQ(authenticated->identity(), existingIdentity);
    EXPECT_EQ(lifecycle.size(), 1U);
}

TEST(AuthenticationServiceTest, DisabledEmailConvergenceAllowsFirstTimeRegistration)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "unseen-provider-subject";
    fixture.implementation->claims.set(idp::ClaimName::Email, "new@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");
    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    ASSERT_TRUE(policy.disableVerifiedEmailConvergenceFor("*"));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};
    const auto binding = bindingOf("new-email-registration");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-new-email-registration"});
    ASSERT_TRUE(started);
    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_TRUE(completed) << completed.error().internalDetail();
    EXPECT_EQ(lifecycle.size(), 1U);
}

TEST(AuthenticationServiceTest, VerifiedEmailConvergenceRefusesSuspendedIdentity)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "suspended-social-subject";
    fixture.implementation->claims.set(idp::ClaimName::Email, "suspended@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");

    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    const core::IdentityId existingIdentity{"identity-suspended"};

    auto canonical = core::Identity::create(
        existingIdentity, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(canonical->changeStatus(core::IdentityStatus::Suspended));
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));

    auto current = profile::IdentityProfile::create(existingIdentity, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(current->setEmail("suspended@example.test", true, kNow));
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(
        idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const auto binding = bindingOf("suspended-email-convergence");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-email-suspended"});
    ASSERT_TRUE(started);
    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_FALSE(completed);
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::AuthenticationFailed);

    auto owner = fixture.identities.ownerOf(core::ExternalIdentityRef{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"suspended-social-subject"}});
    ASSERT_TRUE(owner);
    EXPECT_FALSE(owner->has_value());
}

TEST(AuthenticationServiceTest, VerifiedEmailConvergenceRefusesAmbiguousActiveIdentities)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "ambiguous-social-subject";
    fixture.implementation->claims.set(idp::ClaimName::Email, "duplicate@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");

    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    for (const char* raw : {"identity-a", "identity-b"}) {
        const core::IdentityId identity{raw};
        auto canonical = core::Identity::create(identity, core::SubjectKind::Human, kNow);
        ASSERT_TRUE(canonical);
        ASSERT_TRUE(lifecycle.add(organization, canonical.value()));
        auto current = profile::IdentityProfile::create(identity, kNow);
        ASSERT_TRUE(current);
        ASSERT_TRUE(current->setEmail("duplicate@example.test", true, kNow));
        ASSERT_TRUE(profiles.save(current.value()));
    }

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(
        idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3, true));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const auto binding = bindingOf("ambiguous-email-convergence");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-email-ambiguous"});
    ASSERT_TRUE(started);
    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));

    ASSERT_FALSE(completed);
    EXPECT_EQ(completed.error().code(), fnd::ErrorCode::Conflict);
}

TEST(AuthenticationServiceTest, ExistingLoginPreservesCanonicalPictureAndRefreshesConnectionPresentation)
{
    Fixture fixture;
    fixture.implementation->claims.set(idp::ClaimName::DisplayName, "Provider Name");
    fixture.implementation->claims.set(idp::ClaimName::PreferredUsername, "provider-name");
    fixture.implementation->claims.set(idp::ClaimName::Email, "provider@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");
    fixture.implementation->claims.set(idp::ClaimName::PictureUrl, "https://cdn.example.test/new.png");

    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    auto canonical = core::Identity::create(
        core::IdentityId{"identity-1"}, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));

    auto current = profile::IdentityProfile::create(core::IdentityId{"identity-1"}, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(current->updateSelfService(
        std::optional<std::string>{"My Chosen Name"},
        std::optional<std::string>{"chosen"},
        std::optional<std::string>{"en"},
        std::optional<std::string>{"https://cdn.example.test/old.png"}, kNow));
    ASSERT_TRUE(current->setEmail("owner@example.test", true, kNow));
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const auto binding = bindingOf("existing-profile-browser");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-profile-refresh"});
    ASSERT_TRUE(started);
    auto completed = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_TRUE(completed) << completed.error().internalDetail();

    auto stored = profiles.find(core::IdentityId{"identity-1"});
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().displayName(), "My Chosen Name");
    EXPECT_EQ(stored->value().preferredUsername(), "chosen");
    EXPECT_EQ(stored->value().email(), "owner@example.test");
    EXPECT_TRUE(stored->value().emailVerified());
    EXPECT_EQ(stored->value().pictureUrl(), "https://cdn.example.test/old.png");

    auto connections = service.connections(core::IdentityId{"identity-1"});
    ASSERT_TRUE(connections);
    ASSERT_EQ(connections->size(), 1U);
    EXPECT_EQ(connections->front().pictureUrl(), "https://cdn.example.test/new.png");
}

TEST(AuthenticationServiceTest, ConnectionFillsMissingPresentationClaimsWithoutImportingEmail)
{
    Fixture fixture;
    fixture.implementation->outcomeSubject = "subject-2";
    fixture.implementation->claims.set(idp::ClaimName::DisplayName, "Connected Name");
    fixture.implementation->claims.set(idp::ClaimName::PreferredUsername, "connected");
    fixture.implementation->claims.set(idp::ClaimName::Email, "other@example.test");
    fixture.implementation->claims.set(idp::ClaimName::EmailVerified, "true");
    fixture.implementation->claims.set(idp::ClaimName::PictureUrl, "https://cdn.example.test/connected.png");

    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    auto canonical = core::Identity::create(
        core::IdentityId{"identity-1"}, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));
    auto current = profile::IdentityProfile::create(core::IdentityId{"identity-1"}, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const auto binding = bindingOf("connection-profile-browser");
    auto started = service.beginConnection(
        fixture.request(), binding, fnd::CorrelationId{"corr-connection-profile"},
        core::IdentityId{"identity-1"});
    ASSERT_TRUE(started);
    auto connected = service.completeConnection(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_TRUE(connected) << connected.error().internalDetail();

    auto stored = profiles.find(core::IdentityId{"identity-1"});
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().displayName(), "Connected Name");
    EXPECT_EQ(stored->value().preferredUsername(), "connected");
    EXPECT_FALSE(stored->value().email().has_value());
    EXPECT_FALSE(stored->value().emailVerified());
    EXPECT_EQ(stored->value().pictureUrl(), "https://cdn.example.test/connected.png");
}

TEST(AuthenticationServiceTest, PresentationUpdateSeedsEmptyCanonicalProfile)
{
    Fixture fixture;
    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    const core::IdentityId identity{"identity-1"};

    auto canonical = core::Identity::create(identity, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));
    auto current = profile::IdentityProfile::create(identity, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const core::ExternalIdentityRef external{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"subject-1"}};
    auto updated = service.updateConnectionPresentation(
        external, std::optional<std::string>{"Farcaster Rider"},
        std::optional<std::string>{"rider"},
        std::optional<std::string>{"https://cdn.example.test/rider.png"});
    ASSERT_TRUE(updated) << updated.error().internalDetail();

    auto stored = profiles.find(identity);
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().displayName(), "Farcaster Rider");
    EXPECT_EQ(stored->value().preferredUsername(), "rider");
    EXPECT_EQ(stored->value().pictureUrl(), "https://cdn.example.test/rider.png");
    EXPECT_FALSE(stored->value().email().has_value());

    auto connections = service.connections(identity);
    ASSERT_TRUE(connections);
    ASSERT_EQ(connections->size(), 1U);
    EXPECT_EQ(connections->front().displayName(), "Farcaster Rider");
    EXPECT_EQ(connections->front().preferredUsername(), "rider");
    EXPECT_EQ(connections->front().pictureUrl(), "https://cdn.example.test/rider.png");
}

TEST(AuthenticationServiceTest, PresentationUpdatePreservesCanonicalUserChoices)
{
    Fixture fixture;
    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    const core::IdentityId identity{"identity-1"};

    auto canonical = core::Identity::create(identity, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));
    auto current = profile::IdentityProfile::create(identity, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(current->updateSelfService(
        std::optional<std::string>{"Chosen Name"},
        std::optional<std::string>{"chosen"},
        std::optional<std::string>{"fa-IR"},
        std::optional<std::string>{"https://cdn.example.test/chosen.png"}, kNow));
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const core::ExternalIdentityRef external{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"subject-1"}};
    auto updated = service.updateConnectionPresentation(
        external, std::optional<std::string>{"Provider Name"},
        std::optional<std::string>{"provider-handle"},
        std::optional<std::string>{"https://cdn.example.test/provider.png"});
    ASSERT_TRUE(updated) << updated.error().internalDetail();

    auto stored = profiles.find(identity);
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().displayName(), "Chosen Name");
    EXPECT_EQ(stored->value().preferredUsername(), "chosen");
    EXPECT_EQ(stored->value().locale(), "fa-IR");
    EXPECT_EQ(stored->value().pictureUrl(), "https://cdn.example.test/chosen.png");

    auto connections = service.connections(identity);
    ASSERT_TRUE(connections);
    ASSERT_EQ(connections->size(), 1U);
    EXPECT_EQ(connections->front().displayName(), "Provider Name");
    EXPECT_EQ(connections->front().preferredUsername(), "provider-handle");
    EXPECT_EQ(connections->front().pictureUrl(), "https://cdn.example.test/provider.png");
}

TEST(AuthenticationServiceTest, PresentationUpdateUsesUsernameAsCanonicalDisplayFallback)
{
    Fixture fixture;
    core::InMemoryIdentityRepository lifecycle;
    profile::InMemoryIdentityProfileRepository profiles;
    const core::OrganizationId organization{"organization-a"};
    const core::IdentityId identity{"identity-1"};

    auto canonical = core::Identity::create(identity, core::SubjectKind::Human, kNow);
    ASSERT_TRUE(canonical);
    ASSERT_TRUE(lifecycle.add(organization, canonical.value()));
    auto current = profile::IdentityProfile::create(identity, kNow);
    ASSERT_TRUE(current);
    ASSERT_TRUE(profiles.save(current.value()));

    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"provider-a"}, idp::AssuranceLevel::Ial3));
    auth::AuthenticationService service{
        fixture.registry, fixture.transactions, fixture.identities, fixture.clock,
        std::move(policy), kServiceLifetime, &lifecycle, organization, &profiles};

    const core::ExternalIdentityRef external{
        idp::ProviderId{"provider-a"}, idp::ExternalSubject{"subject-1"}};
    auto updated = service.updateConnectionPresentation(
        external, std::nullopt, std::optional<std::string>{"handle-only"}, std::nullopt);
    ASSERT_TRUE(updated) << updated.error().internalDetail();

    auto stored = profiles.find(identity);
    ASSERT_TRUE(stored);
    ASSERT_TRUE(stored->has_value());
    EXPECT_EQ(stored->value().preferredUsername(), "handle-only");
    EXPECT_EQ(stored->value().displayName(), "handle-only");
}

TEST(AuthenticationServiceTest, MobileWalletAuthenticationHandoffSeparatesPublishAndRedeemSecrets)
{
    Fixture fixture;
    fixture.implementation->model = idp::InteractionModel::ChallengeResponse;
    auto service = fixture.service();

    auto handoff = service.issueBrowserAuthenticationHandoff(
        idp::ProviderId{"provider-a"}, fnd::CorrelationId{"corr-mobile-wallet"});
    ASSERT_TRUE(handoff) << handoff.error().internalDetail();
    EXPECT_EQ(handoff->expiresAt(), kNow + std::chrono::minutes{2});
    EXPECT_NE(handoff->publisherTicket().expose(), handoff->redeemTicket().expose());

    const auto binding = bindingOf("mobile-wallet-browser");
    auto started = service.begin(
        fixture.request(), binding, fnd::CorrelationId{"corr-wallet-proof"});
    ASSERT_TRUE(started);
    auto verified = service.complete(
        started->transactionId(), started->continuationToken(), binding,
        validResponse(started->challenge().id()));
    ASSERT_TRUE(verified) << verified.error().internalDetail();

    auto published = service.publishBrowserAuthenticationHandoff(
        handoff->publisherTicket(), verified.value());
    ASSERT_TRUE(published) << published.error().internalDetail();

    auto redeemed = service.redeemBrowserAuthenticationHandoff(
        handoff->redeemTicket());
    ASSERT_TRUE(redeemed) << redeemed.error().internalDetail();
    EXPECT_EQ(redeemed->identity(), core::IdentityId{"identity-1"});
    EXPECT_EQ(redeemed->outcome().provider(), idp::ProviderId{"provider-a"});
    EXPECT_EQ(redeemed->outcome().subject(), idp::ExternalSubject{"subject-1"});
    EXPECT_TRUE(redeemed->outcome().strength().isPhishingResistant());

    auto replay = service.redeemBrowserAuthenticationHandoff(
        handoff->redeemTicket());
    ASSERT_FALSE(replay);
}

TEST(AuthenticationServiceTest, BrowserConnectionHandoffIsBoundAndSingleUse)
{
    Fixture fixture;
    auto service = fixture.service();
    auto issued = service.issueBrowserConnectionHandoff(
        core::IdentityId{"identity-1"}, idp::ProviderId{"provider-a"},
        "/connections?completed=1", fnd::CorrelationId{"corr-handoff"});
    ASSERT_TRUE(issued) << issued.error().internalDetail();
    EXPECT_EQ(issued->expiresAt(), kNow + std::chrono::minutes{2});

    auto consumed = service.consumeBrowserConnectionHandoff(issued->ticket());
    ASSERT_TRUE(consumed) << consumed.error().internalDetail();
    EXPECT_EQ(consumed->identity, core::IdentityId{"identity-1"});
    EXPECT_EQ(consumed->providerId, idp::ProviderId{"provider-a"});
    EXPECT_EQ(consumed->returnTarget, "/connections?completed=1");

    auto replay = service.consumeBrowserConnectionHandoff(issued->ticket());
    ASSERT_FALSE(replay);
    EXPECT_EQ(replay.error().code(), fnd::ErrorCode::AuthenticationFailed);
}

TEST(AuthenticationServiceTest, BrowserConnectionHandoffExpiresClosed)
{
    Fixture fixture;
    auto service = fixture.service();
    auto issued = service.issueBrowserConnectionHandoff(
        core::IdentityId{"identity-1"}, idp::ProviderId{"provider-a"},
        "/connections", fnd::CorrelationId{"corr-handoff"});
    ASSERT_TRUE(issued);
    fixture.clock.advance(std::chrono::minutes{2});

    auto expired = service.consumeBrowserConnectionHandoff(issued->ticket());

    ASSERT_FALSE(expired);
    EXPECT_EQ(expired.error().code(), fnd::ErrorCode::AuthenticationFailed);
}
