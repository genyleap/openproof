#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>
#include <boost/json.hpp>
#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>


import openproof.authentication;
import openproof.authentication.http.federated_start;
import openproof.authentication.http.federated_callback;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.security;
import openproof.session;

namespace {

namespace asio = boost::asio;

namespace auth = openproof::authentication;

namespace fnd = openproof::foundation;

namespace ids = openproof::identity::core;

namespace idp = openproof::identity::provider;

namespace security = openproof::security;

constexpr fnd::Instant kNow{std::chrono::milliseconds{1770000000000LL}};

constexpr fnd::Duration kLifetime{std::chrono::minutes{5}};

[[nodiscard]] idp::BindingDigest binding(std::string_view text)
{
    auto digest = security::sha256(text);
    EXPECT_TRUE(digest);
    return digest.value_or(idp::BindingDigest{});
}

class ProofProvider : public idp::AuthenticationProvider {
public:
    [[nodiscard]] idp::ProviderId id() const override { return idp::ProviderId{providerName}; }
    std::string providerName{"async-test"};
    [[nodiscard]] idp::InteractionModel interactionModel() const noexcept override
    { return model; }
    idp::InteractionModel model{idp::InteractionModel::Redirect};
    [[nodiscard]] idp::AssuranceLevel maximumClaimableAssurance() const noexcept override
    { return idp::AssuranceLevel::Ial2; }
    [[nodiscard]] fnd::Result<idp::AuthenticationChallenge>
    beginAuthentication(const idp::AuthenticationRequest&) override
    {
        ++syncCalls;
        return idp::AuthenticationChallenge{idp::ChallengeId{"server-challenge"},
                                            kNow + kLifetime};
    }
    [[nodiscard]] fnd::Result<idp::AuthenticationOutcome>
    completeAuthentication(const idp::AuthenticationResponse&) override
    {
        ++syncCalls;
        return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
    }
    int syncCalls{};
};

class NativeProofProvider final : public ProofProvider,
                                  public idp::CoroutineAuthenticationProvider {
public:
    [[nodiscard]] idp::RedirectProofKind redirectProofKind() const noexcept override
    { return providerName=="x" ? idp::RedirectProofKind::OAuth1
        : providerName=="saml" ? idp::RedirectProofKind::SamlAssertion
                               : idp::RedirectProofKind::AuthorizationCode; }
    [[nodiscard]] asio::awaitable<fnd::Result<idp::AuthenticationChallenge>>
    beginAuthenticationAsync(idp::AuthenticationRequest request) override
    {
        ++nativeBeginCalls;
        co_await asio::post(asio::use_awaitable);
        if (request.provider() != id()) co_return fnd::fail(fnd::ErrorCode::InvalidArgument);
        idp::AuthenticationChallenge challenge{
            idp::ChallengeId{"server-challenge"}, kNow + kLifetime};
        challenge.setParameter("authorization_url", authorizationUrl);
        co_return challenge;
    }

    [[nodiscard]] asio::awaitable<fnd::Result<idp::AuthenticationOutcome>>
    completeAuthenticationAsync(idp::AuthenticationResponse response) override
    {
        ++nativeCompleteCalls;
        co_await asio::post(asio::use_awaitable);
        const auto& fields = response.parameters();
        if (fields.contains("user")) receivedUser=fields.at("user").expose();
        const bool proof = fields.contains("proof");
        const bool oauth2 = fields.contains("code") && fields.contains("state")
            && fields.at("code").expose() == "valid-code"
            && fields.at("state").expose() == "matching-state";
        const bool oauth1=providerName=="x" && fields.contains("oauth_token")
            && fields.contains("oauth_verifier") && fields.at("oauth_token").expose()=="fixture-token"
            && fields.at("oauth_verifier").expose()=="fixture-verifier";
        const bool saml=providerName=="saml" && fields.contains("SAMLResponse")
            && fields.contains("RelayState") && fields.at("SAMLResponse").expose()=="fixture-assertion"
            && fields.at("RelayState").expose()=="fixture-relay";
        if (!proof && !oauth2 && !oauth1 && !saml) {
            co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        }
        co_return idp::AuthenticationOutcome::create(
            idp::ProviderId{forgedProvider ? "forged" : providerName},
            idp::ExternalSubject{externalSubject}, idp::VerifiedClaims{},
            idp::AssuranceLevel::Ial2,
            idp::AuthenticationStrength{idp::AuthenticationFactor::Possession, false},
            idp::ProviderEvidence{}, kNow, requiredOwner);
    }

    // Allow a single native provider instance to verify different wallet-like
    // subjects in the same process. Existing links must stay usable when the
    // operator disallows first-time identity creation.
    std::string authorizationUrl{"https://example.test/authorize"};
    std::string externalSubject{"verified-subject"};
    std::optional<std::string> requiredOwner;
    bool forgedProvider{};
    std::string receivedUser;
    int nativeBeginCalls{};
    int nativeCompleteCalls{};
};

// Test-only implementation: the directory is memory-backed and guarded by
// its own short critical section. Never use this adapter with PostgreSQL.

class MemoryNativeCanonicalFinalizer final
    : public auth::CoroutineCanonicalIdentityFinalizer {
public:
    explicit MemoryNativeCanonicalFinalizer(
        ids::InMemoryExternalIdentityDirectory& directory)
        : m_directory(&directory) {}

    [[nodiscard]] asio::awaitable<fnd::Result<ids::IdentityId>>
    finishLoginAsync(const idp::AuthenticationOutcome& outcome,
                     fnd::Instant) override
    {
        ++calls;
        co_await asio::post(asio::use_awaitable);
        ids::ExternalIdentityRef external{outcome.provider(), outcome.subject()};
        auto owner = m_directory->ownerOf(external);
        if (!owner) co_return fnd::fail(owner.error());
        if (!owner->has_value())
            co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        auto updated = m_directory->updatePresentation(external);
        if (!updated) co_return fnd::fail(updated.error());
        co_return owner->value();
    }

    [[nodiscard]] bool nativeConnectionsEnabled() const noexcept override {
        return true;
    }

    [[nodiscard]] asio::awaitable<fnd::Status>
    authorizeHandoffOwnerAsync(ids::IdentityId owner,ids::ExternalIdentityRef external) override
    {
        co_await asio::post(asio::use_awaitable);
        auto current=m_directory->ownerOf(external);
        if (!current) co_return fnd::fail(current.error());
        if (!current->has_value() || current->value()!=owner)
            co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        co_return fnd::ok();
    }

    [[nodiscard]] asio::awaitable<fnd::Status>
    authorizeConnectionTargetAsync(ids::IdentityId target) override
    {
        co_await asio::post(asio::use_awaitable);
        if (target.empty()) co_return fnd::fail(fnd::ErrorCode::InvalidArgument);
        // No lifecycle repository exists in this test fixture. Production
        // implementations must validate the active tenant-scoped aggregate.
        co_return fnd::ok();
    }

    [[nodiscard]] asio::awaitable<fnd::Result<ids::ExternalIdentityRef>>
    finishConnectionAsync(const idp::AuthenticationOutcome& outcome,
                          ids::IdentityId target, fnd::Instant now) override
    {
        co_await asio::post(asio::use_awaitable);
        ids::ExternalIdentityRef external{outcome.provider(), outcome.subject()};
        auto current = m_directory->ownerOf(external);
        if (!current) co_return fnd::fail(current.error());
        if (current->has_value() && current->value() != target)
            co_return fnd::fail(fnd::ErrorCode::Conflict);
        if (!current->has_value()) {
            auto link = ids::IdentityLink::request(
                target, external, now, std::chrono::minutes{5});
            if (!link) co_return fnd::fail(link.error());
            auto required = link->requireVerification(now);
            if (!required) co_return fnd::fail(required.error());
            auto verified = link->markVerified(now);
            if (!verified) co_return fnd::fail(verified.error());
            auto completed = link->complete(now);
            if (!completed) co_return fnd::fail(completed.error());
            auto attached = m_directory->attach(link.value());
            if (!attached) co_return fnd::fail(attached.error());
        }
        auto updated = m_directory->updatePresentation(external);
        if (!updated) co_return fnd::fail(updated.error());
        co_return external;
    }

    int calls{};
private:
    ids::InMemoryExternalIdentityDirectory* m_directory;
};

struct Fixture {
    explicit Fixture(bool native = true, bool trusted = true)
        : clock(kNow)
    {
        if (native) {
            auto owned = std::make_unique<NativeProofProvider>();
            coroutineProvider = owned.get();
            EXPECT_TRUE(providers.registerProvider(std::move(owned)));
        } else {
            auto owned = std::make_unique<ProofProvider>();
            synchronousProvider = owned.get();
            EXPECT_TRUE(providers.registerProvider(std::move(owned)));
        }
        if (trusted) {
            EXPECT_TRUE(policy.trust(idp::ProviderId{"async-test"}, idp::AssuranceLevel::Ial2));
        }

        auto link = ids::IdentityLink::request(
            ids::IdentityId{"canonical-identity"},
            ids::ExternalIdentityRef{
                idp::ProviderId{"async-test"}, idp::ExternalSubject{"verified-subject"}},
            kNow, kLifetime);
        EXPECT_TRUE(link);
        if (!link) return;
        EXPECT_TRUE(link->requireVerification(kNow));
        EXPECT_TRUE(link->markVerified(kNow));
        EXPECT_TRUE(link->complete(kNow));
        EXPECT_TRUE(identities.attach(link.value()));
    }

    [[nodiscard]] auth::AuthenticationService service()
    {
        return auth::AuthenticationService{
            providers, transactions, identities, clock, std::move(policy),
            kLifetime, nullptr, {}, nullptr, &nativeCanonical};
    }

    [[nodiscard]] idp::AuthenticationRequest request()
    {
        return idp::AuthenticationRequest{idp::ProviderId{"async-test"}, idp::ClientContext{}};
    }

    idp::ProviderRegistry providers;
    idp::InMemoryAuthenticationTransactionStore transactions;
    ids::InMemoryExternalIdentityDirectory identities;
    MemoryNativeCanonicalFinalizer nativeCanonical{identities};
    fnd::ManualClockSource clock;
    auth::ProviderTrustPolicy policy;
    NativeProofProvider* coroutineProvider{};
    ProofProvider* synchronousProvider{};
};

[[nodiscard]] idp::AuthenticationResponse proof(std::string challenge)
{
    idp::AuthenticationResponse response{
        idp::ChallengeId{std::move(challenge)}, idp::ClientContext{}};
    response.setParameter("proof", idp::CredentialValue{"valid"});
    return response;
}

asio::awaitable<void> successfulFlow(auth::AuthenticationService& service,
                                     Fixture& fixture, bool& passed)
{
    const auto bound = binding("my-pinned-client");
    auto started = co_await service.beginAsync(
        fixture.request(), bound, fnd::CorrelationId{"native-test"});
    if (!started) co_return;
    auto id = idp::TransactionId{std::string{started->transactionId().value()}};
    auto token = started->continuationToken().clone();
    auto challenge = std::string{started->challenge().id().value()};
    auto verified = co_await service.completeAsync(
        id, token.clone(), bound, proof(challenge));
    if (!verified) co_return;
    auto replay = co_await service.completeAsync(
        std::move(id), std::move(token), bound, proof(challenge));
    passed = verified->identity() == ids::IdentityId{"canonical-identity"}
        && !replay
        && fixture.coroutineProvider->nativeBeginCalls == 1
        && fixture.coroutineProvider->nativeCompleteCalls == 1
        && fixture.coroutineProvider->syncCalls == 0;
}

asio::awaitable<void> ownerConstraintFlow(auth::AuthenticationService& service,
    Fixture& fixture, bool& denied)
{
    const auto bound = binding("owner-constraint-client");
    auto started = co_await service.beginAsync(
        fixture.request(), bound, fnd::CorrelationId{"native-owner-constraint"});
    if (!started) co_return;
    auto result = co_await service.completeAsync(
        started->transactionId(), started->continuationToken().clone(), bound,
        proof(std::string{started->challenge().id().value()}));
    denied = !result && result.error().code() == fnd::ErrorCode::AuthenticationFailed
        && fixture.nativeCanonical.calls == 1;
}

TEST(TrustedAuthenticationCoroutineTest, RejectsFinalizerSubstitutionOfCredentialOwner)
{
    Fixture fixture;
    fixture.coroutineProvider->requiredOwner = "previous-credential-owner";
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(io, ownerConstraintFlow(service, fixture, denied), asio::use_future);
    io.run();
    future.get();
    EXPECT_TRUE(denied);
}

asio::awaitable<void> checkNativeWalletHandoff(auth::AuthenticationService& service,
    Fixture& fixture,bool detachBeforeRedeem,bool& passed)
{
    auto ticket=co_await service.issueBrowserAuthenticationHandoffAsync(
        idp::ProviderId{"async-test"},fnd::CorrelationId{"native-mobile-handoff"});
    if (!ticket) co_return;
    EXPECT_NE(ticket->publisherTicket().expose(),ticket->redeemTicket().expose());
    EXPECT_EQ(ticket->expiresAt(),kNow+std::chrono::minutes{2});
    auto pending=co_await service.redeemBrowserAuthenticationHandoffAsync(ticket->redeemTicket().clone());
    EXPECT_FALSE(pending);
    const auto bound=binding("native-wallet-browser");
    auto started=co_await service.beginAsync(fixture.request(),bound,
        fnd::CorrelationId{"wallet-proof"});
    if (!started) co_return;
    auto verified=co_await service.completeAsync(started->transactionId(),
        started->continuationToken().clone(),bound,
        proof(std::string{started->challenge().id().value()}));
    if (!verified) co_return;
    auto published=co_await service.publishBrowserAuthenticationHandoffAsync(
        ticket->publisherTicket().clone(),std::move(verified).value());
    if (!published) co_return;
    if (detachBeforeRedeem) {
        const auto detached=fixture.identities.detach(ids::ExternalIdentityRef{
            idp::ProviderId{"async-test"},idp::ExternalSubject{"verified-subject"}},
            ids::IdentityId{"canonical-identity"});
        if (!detached) co_return;
    }
    auto redeemed=co_await service.redeemBrowserAuthenticationHandoffAsync(ticket->redeemTicket().clone());
    auto replay=co_await service.redeemBrowserAuthenticationHandoffAsync(ticket->redeemTicket().clone());
    if (detachBeforeRedeem) {
        passed=!redeemed && redeemed.error().code()==fnd::ErrorCode::AuthenticationFailed && !replay;
    } else {
        passed=redeemed && redeemed->identity().value()=="canonical-identity"
            && redeemed->outcome().requiredCanonicalOwner()==std::optional<std::string>{"canonical-identity"}
            && !replay;
    }
    passed=passed && fixture.coroutineProvider->syncCalls==0;
}

TEST(TrustedAuthenticationCoroutineTest, NativeWalletHandoffRedeemsOnceAndRechecksOwner)
{
    for (bool detached:{false,true}) {
        Fixture fixture;
        fixture.coroutineProvider->model=idp::InteractionModel::ChallengeResponse;
        auto service=fixture.service();
        bool passed=false;
        asio::io_context io;
        auto done=asio::co_spawn(io,checkNativeWalletHandoff(service,fixture,detached,passed),
            asio::use_future);
        io.run();
        ASSERT_NO_THROW(done.get());
        EXPECT_TRUE(passed) << "owner detached before redemption: " << detached;
    }
}

TEST(TrustedAuthenticationCoroutineTest, VerifiesNativeProofAndConsumesTransactionOnce)
{
    Fixture fixture;
    auto service = fixture.service();
    bool passed = false;
    asio::io_context io;
    auto future = asio::co_spawn(io, successfulFlow(service, fixture, passed), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(passed);
}

// Regression for the RC7 wallet onboarding switch. Native verification must
// authenticate an explicitly linked subject and reject a verified but
// unlinked subject without creating any canonical identity. No sync provider
// method may be called on the coroutine reactor.

asio::awaitable<void> optOutKeepsLinkedAndRejectsUnknown(
    auth::AuthenticationService& service, Fixture& fixture,
    bool& linkedAllowed, bool& unknownRefused)
{
    const auto existingBinding = binding("opt-out-linked-wallet");
    auto existing = co_await service.beginAsync(
        fixture.request(), existingBinding,
        fnd::CorrelationId{"opt-out-existing-native"});
    if (!existing) co_return;
    auto verified = co_await service.completeAsync(
        idp::TransactionId{std::string{existing->transactionId().value()}},
        existing->continuationToken().clone(), existingBinding,
        proof(std::string{existing->challenge().id().value()}));
    linkedAllowed = verified
        && verified->identity() == ids::IdentityId{"canonical-identity"};

    fixture.coroutineProvider->externalSubject = "unlinked-native-wallet";
    const auto freshBinding = binding("opt-out-unknown-wallet");
    auto newAttempt = co_await service.beginAsync(
        fixture.request(), freshBinding,
        fnd::CorrelationId{"opt-out-new-native"});
    if (!newAttempt) co_return;
    auto refused = co_await service.completeAsync(
        idp::TransactionId{std::string{newAttempt->transactionId().value()}},
        newAttempt->continuationToken().clone(), freshBinding,
        proof(std::string{newAttempt->challenge().id().value()}));
    auto owner = fixture.identities.ownerOf(ids::ExternalIdentityRef{
        idp::ProviderId{"async-test"},
        idp::ExternalSubject{"unlinked-native-wallet"}});
    unknownRefused = !refused
        && refused.error().code() == fnd::ErrorCode::AuthenticationFailed
        && owner && !owner->has_value()
        && fixture.coroutineProvider->nativeBeginCalls == 2
        && fixture.coroutineProvider->nativeCompleteCalls == 2
        && fixture.coroutineProvider->syncCalls == 0
        && fixture.nativeCanonical.calls == 2;
}

TEST(TrustedAuthenticationCoroutineTest,
     WalletSelfProvisioningOptOutRetainsLinkedNativeLoginAndDeniesUnlinked)
{
    Fixture fixture;
    const auto provider = idp::ProviderId{"async-test"};
    // Default to the operator's explicit no-self-provision policy; the
    // provider is trusted to verify proof, NOT to register unknown identities.
    ASSERT_FALSE(fixture.policy.maySelfProvision(provider));
    auto service = fixture.service();
    bool linkedAllowed = false;
    bool unknownRefused = false;
    asio::io_context io;
    auto future = asio::co_spawn(
        io, optOutKeepsLinkedAndRejectsUnknown(
            service, fixture, linkedAllowed, unknownRefused), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(linkedAllowed);
    EXPECT_TRUE(unknownRefused);
}

// Disabling automatic wallet identity creation must NOT disable the explicit
// owner-authorized link ceremony. After a verified new wallet has been bound to
// an existing canonical identity, a normal native login can reuse that link.

asio::awaitable<void> optOutAllowsExplicitNativeWalletLink(
    auth::AuthenticationService& service, Fixture& fixture, bool& accepted)
{
    const idp::ExternalSubject unknown{"new-linkable-wallet"};
    const ids::ExternalIdentityRef external{idp::ProviderId{"async-test"}, unknown};
    auto before = fixture.identities.ownerOf(external);
    if (!before || before->has_value()) co_return;

    const auto connectionBinding = binding("opt-out-explicit-link");
    auto connection = co_await service.beginConnectionAsync(
        fixture.request(), connectionBinding,
        fnd::CorrelationId{"opt-out-link-native"},
        ids::IdentityId{"canonical-identity"});
    if (!connection) co_return;
    auto linked = co_await service.completeConnectionAsync(
        idp::TransactionId{std::string{connection->transactionId().value()}},
        connection->continuationToken().clone(), connectionBinding,
        proof(std::string{connection->challenge().id().value()}));
    if (!linked || linked->subject() != unknown) co_return;
    auto owner = fixture.identities.ownerOf(external);
    if (!owner || !owner->has_value()
        || owner->value() != ids::IdentityId{"canonical-identity"}) {
        co_return;
    }

    const auto loginBinding = binding("opt-out-login-after-link");
    auto started = co_await service.beginAsync(
        fixture.request(), loginBinding,
        fnd::CorrelationId{"opt-out-after-link"});
    if (!started) co_return;
    auto loggedIn = co_await service.completeAsync(
        idp::TransactionId{std::string{started->transactionId().value()}},
        started->continuationToken().clone(), loginBinding,
        proof(std::string{started->challenge().id().value()}));
    accepted = loggedIn
        && loggedIn->identity() == ids::IdentityId{"canonical-identity"}
        && fixture.coroutineProvider->nativeBeginCalls == 2
        && fixture.coroutineProvider->nativeCompleteCalls == 2
        && fixture.coroutineProvider->syncCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest,
     WalletSelfProvisioningOptOutStillAllowsVerifiedExplicitNativeLink)
{
    Fixture fixture;
    ASSERT_FALSE(fixture.policy.maySelfProvision(
        idp::ProviderId{"async-test"}));
    fixture.coroutineProvider->externalSubject = "new-linkable-wallet";
    auto service = fixture.service();
    bool accepted = false;
    asio::io_context io;
    auto future = asio::co_spawn(
        io, optOutAllowsExplicitNativeWalletLink(service, fixture, accepted),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(accepted);
}

asio::awaitable<void> noFallback(
    auth::AuthenticationService& service, Fixture& fixture, bool& denied)
{
    auto result = co_await service.beginAsync(
        fixture.request(), binding("pinned"), fnd::CorrelationId{"no-fallback"});
    denied = !result && fixture.synchronousProvider->syncCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, SynchronousProviderIsNeverDispatchedOnReactor)
{
    Fixture fixture{false};
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(io, noFallback(service, fixture, denied), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(denied);
}

asio::awaitable<void> wrongPurpose(
    auth::AuthenticationService& service, Fixture& fixture, bool& denied)
{
    const auto bound = binding("pinned");
    auto started = co_await service.beginConnectionAsync(
        fixture.request(), bound, fnd::CorrelationId{"connection-only"},
        ids::IdentityId{"canonical-identity"});
    if (!started) co_return;
    auto completed = co_await service.completeAsync(
        idp::TransactionId{std::string{started->transactionId().value()}},
        started->continuationToken().clone(), bound,
        proof(std::string{started->challenge().id().value()}));
    denied = !completed && fixture.coroutineProvider->nativeCompleteCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, ConnectionTransactionCannotBecomeLoginSession)
{
    Fixture fixture;
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(io, wrongPurpose(service, fixture, denied), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(denied);
}

asio::awaitable<void> untrustedRejected(
    auth::AuthenticationService& service, Fixture& fixture, bool& denied)
{
    auto result = co_await service.beginAsync(
        fixture.request(), binding("pinned"), fnd::CorrelationId{"untrusted"});
    denied = !result && fixture.coroutineProvider->nativeBeginCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, UntrustedProviderRejectedBeforeItsCodeRuns)
{
    Fixture fixture{true, false};
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(io, untrustedRejected(service, fixture, denied),
                                 asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(denied);
}

asio::awaitable<void> forgedOutcome(
    auth::AuthenticationService& service, Fixture& fixture, bool& denied)
{
    auto bound = binding("pinned");
    auto started = co_await service.beginAsync(
        fixture.request(), bound, fnd::CorrelationId{"forged-outcome"});
    if (!started) co_return;
    auto completed = co_await service.completeAsync(
        idp::TransactionId{std::string{started->transactionId().value()}},
        started->continuationToken().clone(), bound,
        proof(std::string{started->challenge().id().value()}));
    denied = !completed && fixture.coroutineProvider->syncCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, ForgedOutcomeProviderCannotBeAccepted)
{
    Fixture fixture;
    fixture.coroutineProvider->forgedProvider = true;
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(io, forgedOutcome(service, fixture, denied),
                                 asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(denied);
}

asio::awaitable<void> nativeConnection(
    auth::AuthenticationService& service, Fixture& fixture, bool& accepted)
{
    const auto bound = binding("linked-client");
    auto started = co_await service.beginConnectionAsync(
        fixture.request(), bound, fnd::CorrelationId{"link-native"},
        ids::IdentityId{"canonical-identity"});
    if (!started) co_return;
    auto id = idp::TransactionId{std::string{started->transactionId().value()}};
    auto token = started->continuationToken().clone();
    auto challenge = std::string{started->challenge().id().value()};
    auto linked = co_await service.completeConnectionAsync(
        id, token.clone(), bound, proof(challenge));
    auto replay = co_await service.completeConnectionAsync(
        std::move(id), std::move(token), bound, proof(challenge));
    accepted = linked
        && linked->providerId() == idp::ProviderId{"async-test"}
        && linked->subject() == idp::ExternalSubject{"verified-subject"}
        && !replay && fixture.coroutineProvider->nativeCompleteCalls == 1
        && fixture.coroutineProvider->syncCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, NativeConnectionBindsCanonicalIdentityAndPreventsReplay)
{
    Fixture fixture;
    auto service = fixture.service();
    bool accepted = false;
    asio::io_context io;
    auto future = asio::co_spawn(
        io, nativeConnection(service, fixture, accepted), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(accepted);
}

asio::awaitable<void> loginIsNotConnection(
    auth::AuthenticationService& service, Fixture& fixture, bool& denied)
{
    const auto bound = binding("login-only");
    auto started = co_await service.beginAsync(
        fixture.request(), bound, fnd::CorrelationId{"no-link-upgrade"});
    if (!started) co_return;
    auto connected = co_await service.completeConnectionAsync(
        idp::TransactionId{std::string{started->transactionId().value()}},
        started->continuationToken().clone(), bound,
        proof(std::string{started->challenge().id().value()}));
    denied = !connected && fixture.coroutineProvider->nativeCompleteCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, LoginTransactionCannotBecomeConnection)
{
    Fixture fixture;
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(
        io, loginIsNotConnection(service, fixture, denied), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(denied);
}

asio::awaitable<void> wrongChallengeBurnsTransaction(
    auth::AuthenticationService& service, Fixture& fixture, bool& denied)
{
    const auto bound = binding("challenge-bound");
    auto started = co_await service.beginAsync(
        fixture.request(), bound, fnd::CorrelationId{"invalid-challenge"});
    if (!started) co_return;
    auto token = started->continuationToken().clone();
    auto id = idp::TransactionId{std::string{started->transactionId().value()}};
    auto invalid = co_await service.completeAsync(
        id, token.clone(), bound, proof("wrong-challenge"));
    auto valid = co_await service.completeAsync(
        std::move(id), std::move(token), bound,
        proof(std::string{started->challenge().id().value()}));
    denied = !invalid && !valid
        && fixture.coroutineProvider->nativeCompleteCalls == 0;
}

TEST(TrustedAuthenticationCoroutineTest, IncorrectChallengeBurnsTransactionBeforeProviderIo)
{
    Fixture fixture;
    auto service = fixture.service();
    bool denied = false;
    asio::io_context io;
    auto future = asio::co_spawn(
        io, wrongChallengeBurnsTransaction(service, fixture, denied),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(denied);
}

// Convert move-only non-default-constructible domain results into
// awaitable<void> completion flags so Boost.Asio co_spawn never needs to
// default-construct std::expected<AuthenticationStart/VerifiedAuthentication>.

asio::awaitable<void> startRacingTransaction(
    auth::AuthenticationService& service, idp::AuthenticationRequest request,
    idp::BindingDigest bound, fnd::CorrelationId correlation,
    std::optional<fnd::Result<auth::AuthenticationStart>>& destination)
{
    destination.emplace(co_await service.beginAsync(
        std::move(request), bound, std::move(correlation)));
}

asio::awaitable<void> completeRacingTransaction(
    auth::AuthenticationService& service, idp::TransactionId id,
    fnd::SecretString continuation, idp::BindingDigest bound,
    std::string challenge, bool& accepted)
{
    auto completed = co_await service.completeAsync(
        std::move(id), std::move(continuation), bound, proof(std::move(challenge)));
    accepted = completed.has_value();
}

TEST(TrustedAuthenticationCoroutineTest, ConcurrentCompletionsVerifyOnlyOnce)
{
    Fixture fixture;
    auto service = fixture.service();
    const auto bound = binding("two-racing-handlers");
    asio::io_context io;
    std::optional<fnd::Result<auth::AuthenticationStart>> startResult;
    auto startedFuture = asio::co_spawn(
        io, startRacingTransaction(service, fixture.request(), bound,
             fnd::CorrelationId{"race-test"}, startResult),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(startedFuture.get());
    ASSERT_TRUE(startResult.has_value());
    auto started = std::move(*startResult);
    ASSERT_TRUE(started);

    const auto id = idp::TransactionId{
        std::string{started->transactionId().value()}};
    const auto challenge = std::string{started->challenge().id().value()};

    bool firstAccepted = false, secondAccepted = false;
    io.restart();
    auto first = asio::co_spawn(io,
        completeRacingTransaction(
            service, id, started->continuationToken().clone(), bound,
            challenge, firstAccepted), asio::use_future);
    auto second = asio::co_spawn(io,
        completeRacingTransaction(
            service, id, started->continuationToken().clone(), bound,
            challenge, secondAccepted), asio::use_future);
    io.run();
    ASSERT_NO_THROW(first.get());
    ASSERT_NO_THROW(second.get());

    EXPECT_NE(firstAccepted, secondAccepted);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
}

// A forged callback is consumed before any provider coroutine suspends,
// so a correct callback cannot redeem the same continuation afterward.

TEST(TrustedAuthenticationCoroutineTest, ConcurrentForgedCallbackNeverDuplicatesVerification)
{
    Fixture fixture;
    auto service = fixture.service();
    const auto bound = binding("forged-racing-handler");
    asio::io_context io;
    std::optional<fnd::Result<auth::AuthenticationStart>> startResult;
    auto startedFuture = asio::co_spawn(
        io, startRacingTransaction(service, fixture.request(), bound,
             fnd::CorrelationId{"forged-race"}, startResult),
        asio::use_future);
    io.run();
    ASSERT_NO_THROW(startedFuture.get());
    ASSERT_TRUE(startResult.has_value());
    auto started = std::move(*startResult);
    ASSERT_TRUE(started);

    const auto id = idp::TransactionId{
        std::string{started->transactionId().value()}};
    const auto challenge = std::string{started->challenge().id().value()};
    bool forgedAccepted = false, validAccepted = false;
    io.restart();
    auto forged = asio::co_spawn(io,
        completeRacingTransaction(
            service, id, started->continuationToken().clone(), bound,
            "attacker-replaced-challenge", forgedAccepted), asio::use_future);
    auto valid = asio::co_spawn(io,
        completeRacingTransaction(
            service, id, started->continuationToken().clone(), bound,
            challenge, validAccepted), asio::use_future);
    io.run();
    ASSERT_NO_THROW(forged.get());
    ASSERT_NO_THROW(valid.get());

    EXPECT_FALSE(forgedAccepted);
    EXPECT_LE(fixture.coroutineProvider->nativeCompleteCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls,
              validAccepted ? 1 : 0);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
}

class LegacyOnlyTransactionStore final : public idp::AuthenticationTransactionStore {
public:
    [[nodiscard]] fnd::Status begin(idp::AuthenticationTransaction) override
    { ++blockingCalls; return fnd::ok(); }

    [[nodiscard]] fnd::Result<idp::AuthenticationTransaction>
    consume(const idp::TransactionId&, const fnd::SecretString&,
            const idp::BindingDigest&, fnd::Instant) override
    {
        ++blockingCalls;
        return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
    }

    [[nodiscard]] fnd::Result<std::optional<idp::AuthenticationTransaction>>
    find(const idp::TransactionId&) const override
    { return std::optional<idp::AuthenticationTransaction>{}; }

    [[nodiscard]] std::size_t purgeExpired(fnd::Instant) override { return 0U; }
    [[nodiscard]] std::size_t size() const override { return 0U; }
    int blockingCalls{};
};

asio::awaitable<void> missingNativeStore(
    auth::AuthenticationService& service, bool& rejected)
{
    auto started = co_await service.beginAsync(
        idp::AuthenticationRequest{idp::ProviderId{"async-test"}, idp::ClientContext{}},
        binding("must-not-fall-back"), fnd::CorrelationId{"legacy-store-rejection"});
    rejected = !started && started.error().code() == fnd::ErrorCode::Unavailable;
}

TEST(TrustedAuthenticationCoroutineTest, BlockingTransactionStoreCannotRunOnReactor)
{
    idp::ProviderRegistry providers;
    auto owned = std::make_unique<NativeProofProvider>();
    auto* native = owned.get();
    ASSERT_TRUE(providers.registerProvider(std::move(owned)));
    LegacyOnlyTransactionStore legacy;
    ids::InMemoryExternalIdentityDirectory identities;
    fnd::ManualClockSource clock{kNow};
    auth::ProviderTrustPolicy policy;
    ASSERT_TRUE(policy.trust(idp::ProviderId{"async-test"}, idp::AssuranceLevel::Ial2));
    auth::AuthenticationService service{
        providers, legacy, identities, clock, std::move(policy), kLifetime};
    bool rejected = false;
    asio::io_context io;
    auto future = asio::co_spawn(
        io, missingNativeStore(service, rejected), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(rejected);
    EXPECT_EQ(legacy.blockingCalls, 0);
    EXPECT_EQ(native->nativeBeginCalls, 0);
    EXPECT_EQ(native->syncCalls, 0);
}

TEST(TrustedAuthenticationCoroutineTest, MissingNativeConnectionFinalizerPreservesProof)
{
    Fixture fixture;
    auto configured = fixture.service();
    auth::ProviderTrustPolicy trust;
    ASSERT_TRUE(trust.trust(
        idp::ProviderId{"async-test"}, idp::AssuranceLevel::Ial2));
    auth::AuthenticationService disabled{
        fixture.providers, fixture.transactions, fixture.identities,
        fixture.clock, std::move(trust), kLifetime};
    EXPECT_TRUE(configured.nativeConnectionCompletionEnabled());
    EXPECT_FALSE(disabled.nativeConnectionCompletionEnabled());
    bool startDenied = false, completionDenied = false, stillRedeemable = false;
    asio::io_context io;
    auto check = [&]() -> asio::awaitable<void> {
        auto rejected = co_await disabled.beginConnectionAsync(
            fixture.request(), binding("pinned"),
            fnd::CorrelationId{"native-connection-disabled"},
            ids::IdentityId{"canonical-identity"});
        startDenied = !rejected
            && rejected.error().code() == fnd::ErrorCode::Unavailable;
        auto started = co_await configured.beginConnectionAsync(
            fixture.request(), binding("pinned"),
            fnd::CorrelationId{"native-connection-enabled"},
            ids::IdentityId{"canonical-identity"});
        if (!started) co_return;
        const auto id = std::string{started->transactionId().value()};
        const auto challenge = std::string{started->challenge().id().value()};
        auto refused = co_await disabled.completeConnectionAsync(
            idp::TransactionId{id}, started->continuationToken().clone(),
            binding("pinned"), proof(challenge));
        completionDenied = !refused
            && refused.error().code() == fnd::ErrorCode::Unavailable;
        auto completed = co_await configured.completeConnectionAsync(
            idp::TransactionId{id}, started->continuationToken().clone(),
            binding("pinned"), proof(challenge));
        stillRedeemable = completed
            && completed->subject() == idp::ExternalSubject{"verified-subject"};
    };
    auto operation = check();
    auto future = asio::co_spawn(io, std::move(operation), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(startDenied);
    EXPECT_TRUE(completionDenied);
    EXPECT_TRUE(stillRedeemable);
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
}

TEST(TrustedAuthenticationCoroutineTest, MissingNativeCanonicalRefusesBeforeProofRedemption)
{
    Fixture fixture;
    // A trusted service creates a legitimate, unconsumed transaction.
    // An unconfigured service must reject completion without burning it.
    auto configured = fixture.service();
    auth::ProviderTrustPolicy trust;
    ASSERT_TRUE(trust.trust(
        idp::ProviderId{"async-test"}, idp::AssuranceLevel::Ial2));
    auth::AuthenticationService disabled{
        fixture.providers, fixture.transactions, fixture.identities,
        fixture.clock, std::move(trust), kLifetime};
    EXPECT_FALSE(disabled.nativeCanonicalCompletionEnabled());
    EXPECT_TRUE(configured.nativeCanonicalCompletionEnabled());
    int deniedStart = 0, deniedCompletion = 0, canStillComplete = 0;
    asio::io_context io;
    auto check = [&]() -> asio::awaitable<void> {
        auto start = co_await disabled.beginAsync(
            fixture.request(), binding("pinned"),
            fnd::CorrelationId{"canonical-guard"});
        deniedStart = !start
            && start.error().code() == fnd::ErrorCode::Unavailable;
        auto validStart = co_await configured.beginAsync(
            fixture.request(), binding("pinned"),
            fnd::CorrelationId{"proof-must-survive"});
        if (!validStart) co_return;
        const auto challenge = std::string{validStart->challenge().id().value()};
        const auto transactionId = std::string{validStart->transactionId().value()};
        auto complete = co_await disabled.completeAsync(
            idp::TransactionId{transactionId},
            validStart->continuationToken().clone(), binding("pinned"),
            proof(challenge));
        deniedCompletion = !complete
            && complete.error().code() == fnd::ErrorCode::Unavailable;
        auto validCompletion = co_await configured.completeAsync(
            idp::TransactionId{transactionId},
            validStart->continuationToken().clone(), binding("pinned"),
            proof(challenge));
        canStillComplete = validCompletion.has_value();
    };
    // Coroutine lambda is only used as a test harness, with its closure
    // alive for the entire co_spawn execution.
    auto operation = check();
    auto future = asio::co_spawn(io, std::move(operation), asio::use_future);
    io.run();
    ASSERT_NO_THROW(future.get());
    EXPECT_TRUE(deniedStart);
    EXPECT_TRUE(deniedCompletion);
    EXPECT_TRUE(canStillComplete);
    EXPECT_EQ(fixture.transactions.size(), 1U);
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 1);
    EXPECT_EQ(fixture.nativeCanonical.calls, 1);
}

class FederatedNoFallback final : public openproof::gateway::http::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabledFor(
        const openproof::gateway::HttpRequest&) const noexcept override { return false; }
    [[nodiscard]] openproof::gateway::HttpResponse
    handle(openproof::gateway::HttpRequest) override
    {
        ++syncCalls;
        return openproof::gateway::HttpResponse{500, {}, {}};
    }
    [[nodiscard]] asio::awaitable<openproof::gateway::HttpResponse>
    handleAsync(openproof::gateway::HttpRequest) override
    {
        ++asyncCalls;
        co_return openproof::gateway::HttpResponse{500, {}, {}};
    }
    int syncCalls{};
    int asyncCalls{};
};

[[nodiscard]] openproof::gateway::HttpRequest makeFederatedStart(std::string target)
{
    auto request = openproof::gateway::HttpRequest::create(
        openproof::gateway::HttpMethod::Get, std::move(target), {}, {},
        "127.0.0.1", fnd::CorrelationId{"native-federated-start-test"});
    EXPECT_TRUE(request);
    return std::move(request).value();
}

// Boost.Asio's use_future co_spawn completion requires a default-constructible
// T. HttpResponse deliberately has no default constructor, so deliver it via
// an owned optional and an awaitable<void> instead.

asio::awaitable<void> collectFederatedResponse(
    auth::http::federated_start::CoroutineFederatedStartAdapter& adapter,
    openproof::gateway::HttpRequest request,
    std::optional<openproof::gateway::HttpResponse>& result)
{
    result.emplace(co_await adapter.handleAsync(std::move(request)));
    co_return;
}

[[nodiscard]] openproof::gateway::HttpResponse invokeFederated(
    auth::http::federated_start::CoroutineFederatedStartAdapter& adapter,
    openproof::gateway::HttpRequest request)
{
    asio::io_context io;
    std::optional<openproof::gateway::HttpResponse> result;
    auto completion = asio::co_spawn(
        io, collectFederatedResponse(adapter, std::move(request), result),
        asio::use_future);
    io.run();
    completion.get();
    if (!result) throw std::runtime_error{"missing federated HTTP response"};
    return std::move(*result);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedStartUsesNativeProviderNoSyncFallback)
{
    Fixture fixture;
    auto service = fixture.service();
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter adapter{
        service, fixture.providers, limiter.value(), fallback};
    auto request = makeFederatedStart(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount");
    EXPECT_TRUE(adapter.nativeEnabledFor(request));
    EXPECT_FALSE(adapter.nativeEnabled());
    auto response = invokeFederated(adapter, std::move(request));
    EXPECT_EQ(response.status(), 302);
    EXPECT_EQ(response.headers().at("location"), "https://example.test/authorize");
    EXPECT_EQ(response.headers().at("cache-control"), "no-store");
    ASSERT_TRUE(response.headers().contains("set-cookie"));
    EXPECT_EQ(response.repeatedHeaders().size(), 5U);
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);
}

namespace {
class BrowserErrorTransactionStore final : public idp::AuthenticationTransactionStore,
    public idp::CoroutineAuthenticationTransactionStore {
public:
    [[nodiscard]] fnd::Status begin(idp::AuthenticationTransaction) override
    { return fnd::fail(fnd::ErrorCode::Unavailable); }

    [[nodiscard]] fnd::Result<idp::AuthenticationTransaction>
    consume(const idp::TransactionId&, const fnd::SecretString&,
            const idp::BindingDigest&, fnd::Instant) override
    { return fnd::fail(fnd::ErrorCode::Unavailable); }

    [[nodiscard]] fnd::Result<std::optional<idp::AuthenticationTransaction>>
    find(const idp::TransactionId& id) const override
    { return m_transactions.find(id); }

    [[nodiscard]] std::size_t purgeExpired(fnd::Instant now) override
    { return m_transactions.purgeExpired(now); }

    [[nodiscard]] std::size_t size() const override { return m_transactions.size(); }

    [[nodiscard]] asio::awaitable<fnd::Status>
    beginAsync(idp::AuthenticationTransaction transaction) override
    {
        if (failure) co_return fnd::fail(*failure);
        co_return co_await m_transactions.beginAsync(std::move(transaction));
    }

    [[nodiscard]] asio::awaitable<fnd::Result<idp::AuthenticationTransaction>>
    consumeAsync(idp::TransactionId id, fnd::SecretString nonce,
                 idp::BindingDigest binding, fnd::Instant now) override
    {
        co_return co_await m_transactions.consumeAsync(
            std::move(id), std::move(nonce), std::move(binding), now);
    }
    std::optional<fnd::ErrorCode> failure;
private:
    idp::InMemoryAuthenticationTransactionStore m_transactions;
};
} // namespace

TEST(TrustedAuthenticationCoroutineTest, FederatedStartOptInBrowserUnavailableReturn)
{
    Fixture fixture;
    BrowserErrorTransactionStore transactions;
    auth::AuthenticationService service{
        fixture.providers, transactions, fixture.identities, fixture.clock, std::move(fixture.policy),
        kLifetime, nullptr, {}, nullptr, &fixture.nativeCanonical};
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    int authenticationCalls{};
    auth::http::federated_start::CoroutineFederatedStartAdapter adapter{
        service, fixture.providers, limiter.value(), fallback,
        [&](fnd::SecretString) -> asio::awaitable<fnd::Result<openproof::session::Session>> {
            ++authenticationCalls;
            co_return fnd::fail(fnd::ErrorCode::AuthenticationRequired);
        }};
    transactions.failure = fnd::ErrorCode::Unavailable;
    const auto start = [&](std::string target) {
        return invokeFederated(adapter, makeFederatedStart(std::move(target)));
    };
    const auto api = start(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount");
    EXPECT_EQ(api.status(), 503);
    EXPECT_FALSE(api.headers().contains("location"));
    EXPECT_EQ(api.headers().at("content-type"), "application/json");
    const auto browser = start(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount%3Flang%3Dfa&on_error=return_to");
    ASSERT_EQ(browser.status(), 303);
    EXPECT_EQ(browser.headers().at("location"), "/account?lang=fa&op_login_error=UNAVAILABLE");
    EXPECT_EQ(browser.headers().at("cache-control"), "no-store");
    EXPECT_EQ(browser.headers().at("referrer-policy"), "no-referrer");
    EXPECT_EQ(browser.headers().at("set-cookie"), api.headers().at("set-cookie"));
    EXPECT_EQ(browser.repeatedHeaders().size(), 5U);
    EXPECT_EQ(browser.repeatedHeaders(), api.repeatedHeaders());
    EXPECT_EQ(transactions.size(), 0U);

    const int before = fixture.coroutineProvider->nativeBeginCalls;
    for (const auto malformed : {
            "/auth/federated/start?provider=async-test&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2Faccount&on_error=other",
            "/auth/federated/start?provider=async-test&return_to=https%3A%2F%2Fevil.test&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2F%2Fevil.test&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2F%5Cevil.test&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2Faccount%2F..%2Fother&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2Faccount%3Flang%3Dfa%26lang%3Den&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2F%252Fevil.test&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2Faccount%23fragment&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2Faccount%3Fop_login_error%3Dother&on_error=return_to",
            "/auth/federated/start?provider=async-test&return_to=%2Faccount%3F%256Fp_login_error%3Dother&on_error=return_to",
            "/account/connections/start?provider=async-test&return_to=%2Faccount&on_error=return_to"}) {
        auto denied = start(malformed);
        EXPECT_EQ(denied.status(), 400) << malformed;
        EXPECT_FALSE(denied.headers().contains("location")) << malformed;
    }
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, before);
    EXPECT_EQ(authenticationCalls, 0);
    EXPECT_EQ(transactions.size(), 0U);

    transactions.failure = fnd::ErrorCode::AuthenticationFailed;
    const auto rejected = start(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount&on_error=return_to");
    EXPECT_GE(rejected.status(), 400);
    EXPECT_FALSE(rejected.headers().contains("location"));
    EXPECT_EQ(transactions.size(), 0U);

    transactions.failure.reset();
    const auto success = start(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount&on_error=return_to");
    ASSERT_EQ(success.status(), 302);
    EXPECT_EQ(success.headers().at("location"), "https://example.test/authorize");
    EXPECT_EQ(transactions.size(), 1U);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedStartRejectsInvalidQueryAndLegacyProvider)
{
    Fixture fixture{false};
    auto service = fixture.service();
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter adapter{
        service, fixture.providers, limiter.value(), fallback};
    EXPECT_EQ(adapter.handle(makeFederatedStart(
        "/auth/federated/start?provider=async-test")).status(), 503);
    for (const auto bad : {
            "/auth/federated/start?provider=async-test&provider=async-test",
            "/auth/federated/start?provider=async-test&return_to=%2F%2Fevil.test",
            "/auth/federated/start?provider=async-test&return_to=%ZZ",
            "/auth/federated/start?provider=async-test"}) {
        auto response = invokeFederated(adapter, makeFederatedStart(bad));
        EXPECT_GE(response.status(), 400);
    }
    EXPECT_EQ(fixture.synchronousProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);
}

// The native service must reject untrusted or malformed provider redirects
// before writing any authentication transaction (including in PostgreSQL).
// A mere "https://" prefix is insufficient to protect the Location header.

TEST(TrustedAuthenticationCoroutineTest, FederatedStartUnsafeRedirectDoesNotPersistTransaction)
{
    Fixture fixture;
    auto service = fixture.service();
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter adapter{
        service, fixture.providers, limiter.value(), fallback};

    // A connection or callback intent must not silently become an ordinary
    // anonymous login and create a durable transaction.
    for (const auto unsupported : {
            "/auth/federated/start?provider=async-test&intent=connect",
            "/auth/federated/start?provider=async-test&return_to=%2F&mode=link",
            "/auth/federated/start?provider=async-test&state=caller-controlled"}) {
        auto response = invokeFederated(adapter, makeFederatedStart(unsupported));
        EXPECT_GE(response.status(), 400);
        EXPECT_FALSE(response.headers().contains("location"));
        EXPECT_EQ(fixture.transactions.size(), 0U);
    }
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, 0);

    for (const std::string_view invalid : {
            std::string_view{"https://example.test/authorize\\r\\nset-cookie: compromised=1"},
            std::string_view{"https://trusted.test@attacker.test/authorize"},
            std::string_view{"https://example.test/authorize#fragment"},
            std::string_view{"https://example.test/authorize with space"},
            std::string_view{"https://example.test/authorize\\backslash"},
            std::string_view{"https:///missing-authority"},
            std::string_view{"https://example.test%0d.invalid/authorize"},
            std::string_view{"http://example.test/authorize"},
            std::string_view{""}}) {
        fixture.coroutineProvider->authorizationUrl = invalid;
        auto response = invokeFederated(adapter, makeFederatedStart(
            "/auth/federated/start?provider=async-test&return_to=%2Faccount"));
        EXPECT_GE(response.status(), 400) << invalid;
        EXPECT_FALSE(response.headers().contains("location"));
        EXPECT_FALSE(response.headers().contains("authorization"));
        EXPECT_EQ(fixture.transactions.size(), 0U)
            << "Bad provider response must not persist a one-time transaction";
    }
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);

    fixture.coroutineProvider->authorizationUrl =
        "https://example.test/authorize?state=valid%2B123";
    auto good = invokeFederated(adapter, makeFederatedStart(
        "/auth/federated/start?provider=async-test"));
    EXPECT_EQ(good.status(), 302);
    EXPECT_EQ(good.headers().at("location"),
              "https://example.test/authorize?state=valid%2B123");
    EXPECT_EQ(fixture.transactions.size(), 1U);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedStartRealHttpLoopbackPreservesRedirectAndBoundState)
{
    namespace beast = boost::beast;
    namespace wire = beast::http;
    Fixture fixture;
    auto service = fixture.service();
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter adapter{
        service, fixture.providers, limiter.value(), fallback};
    auto config = openproof::gateway::http::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 8192U, std::chrono::seconds{2},
        std::chrono::seconds{2}, 32U, 2U);
    ASSERT_TRUE(config);
    openproof::gateway::http::BeastHttpServer server{
        adapter, std::move(config).value()};
    ASSERT_TRUE(server.start());

    asio::io_context io;
    beast::tcp_stream stream{io};
    stream.expires_after(std::chrono::seconds{3});
    asio::ip::tcp::resolver resolver{io};
    stream.connect(resolver.resolve(
        "127.0.0.1", std::to_string(server.boundPort())));
    wire::request<wire::string_body> request{
        wire::verb::get,
        "/auth/federated/start?provider=async-test&return_to=%2Faccount", 11};
    request.set(wire::field::host, "localhost");
    wire::write(stream, request);
    beast::flat_buffer buffer;
    wire::response<wire::string_body> response;
    wire::read(stream, buffer, response);

    EXPECT_EQ(response.result(), wire::status::found);
    EXPECT_EQ(response.at(wire::field::location), "https://example.test/authorize");
    EXPECT_EQ(response.at(wire::field::cache_control), "no-store");
    int cookieCount = 0;
    for (const auto& field : response) {
        if (field.name() == wire::field::set_cookie) ++cookieCount;
    }
    EXPECT_EQ(cookieCount, 6);
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);
    server.stop();
}

// Test-only native session issuer: verifies that callback really suspends on
// a native issuer, never touching the synchronous SessionService.

class FederatedNativeSessionIssuer final
    : public openproof::session::CoroutineReplacingSessionIssuer {
public:
    [[nodiscard]] asio::awaitable<fnd::Result<openproof::session::CoroutineIssuedSession>>
    issueAsync(const auth::VerifiedAuthentication& verification,
               idp::ClientContext client) override
    {
        co_return co_await issueReplacingAsync(
            verification, std::move(client), std::nullopt);
    }

    [[nodiscard]] asio::awaitable<fnd::Result<openproof::session::CoroutineIssuedSession>>
    issueReplacingAsync(
        const auth::VerifiedAuthentication& verification,
        idp::ClientContext,
        std::optional<fnd::SecretString> previousToken) override
    {
        ++calls;
        sawPrevious = previousToken && previousToken->expose() == "prior-session";
        co_await asio::post(asio::use_awaitable);
        if (verification.identity() != ids::IdentityId{"canonical-identity"})
            co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
        co_return openproof::session::CoroutineIssuedSession{
            openproof::session::SessionId{"test-session-1"},
            fnd::SecretString{"new-session-1"}};
    }

    int calls{};
    bool sawPrevious{};
};

[[nodiscard]] std::string federatedCookies(
    const openproof::gateway::HttpResponse& response)
{
    std::string result;
    const auto append = [&result](std::string_view field) {
        if (field.find("Max-Age=0")!=std::string_view::npos) return;
        const auto semi = field.find(';');
        if (!result.empty()) result.append("; ");
        result.append(field.substr(0U, semi));
    };
    const auto first = response.headers().find("set-cookie");
    if (first != response.headers().end()) append(first->second);
    for (const auto& [name, value] : response.repeatedHeaders())
        if (name == "set-cookie") append(value);
    return result;
}

[[nodiscard]] openproof::gateway::HttpRequest makeFederatedCallback(
    std::string target, std::string cookieHeader)
{
    auto request = openproof::gateway::HttpRequest::create(
        openproof::gateway::HttpMethod::Get, std::move(target),
        {{"cookie", std::move(cookieHeader)}}, {},
        "127.0.0.1", fnd::CorrelationId{"native-federated-callback-test"});
    EXPECT_TRUE(request);
    return std::move(request).value();
}

asio::awaitable<void> collectCallbackResponse(
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter& adapter,
    openproof::gateway::HttpRequest request,
    std::optional<openproof::gateway::HttpResponse>& result)
{
    result.emplace(co_await adapter.handleAsync(std::move(request)));
    co_return;
}

[[nodiscard]] openproof::gateway::HttpResponse invokeCallback(
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter& adapter,
    openproof::gateway::HttpRequest request)
{
    asio::io_context io;
    std::optional<openproof::gateway::HttpResponse> result;
    auto completed = asio::co_spawn(io,
        collectCallbackResponse(adapter, std::move(request), result),
        asio::use_future);
    io.run();
    completed.get();
    if (!result) throw std::runtime_error{"missing native callback HTTP response"};
    return std::move(*result);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedCallbackConsumesProofAndIssuesNativeSessionOnce)
{
    Fixture fixture;
    auto service = fixture.service();
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter start{
        service, fixture.providers, limiter.value(), fallback};
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{
        service, issuer, fallback};

    auto started = invokeFederated(start, makeFederatedStart(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount"));
    ASSERT_EQ(started.status(), 302);
    auto cookies = federatedCookies(started);
    ASSERT_FALSE(cookies.empty());
    auto first = makeFederatedCallback(
        "/auth/federated/callback?code=valid-code&state=matching-state",
        cookies + "; __Host-openproof-session=prior-session");
    EXPECT_TRUE(callback.nativeEnabledFor(first));
    EXPECT_FALSE(callback.nativeEnabled());
    auto response = invokeCallback(callback, std::move(first));
    EXPECT_EQ(response.status(), 302);
    EXPECT_EQ(response.headers().at("location"), "/account");
    const auto newCookie = federatedCookies(response);
    EXPECT_NE(newCookie.find("__Host-openproof-session=new-session-1"),
              std::string::npos);
    EXPECT_EQ(issuer.calls, 1);
    EXPECT_TRUE(issuer.sawPrevious);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);
    // The in-memory store retains a Consumed tombstone for replay detection.
    EXPECT_EQ(fixture.transactions.size(), 1U);

    // A one-time transaction cannot mint a second session from replay.
    auto replay = invokeCallback(callback, makeFederatedCallback(
        "/auth/federated/callback?code=valid-code&state=matching-state", cookies));
    EXPECT_GE(replay.status(), 400);
    EXPECT_EQ(issuer.calls, 1);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 1);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedConnectionHandoffIsSingleUseAndNeverIssuesLogin)
{
    namespace gw=openproof::gateway;
    namespace sess=openproof::session;
    Fixture fixture;
    auto service=fixture.service();
    auto limiter=gw::TokenBucketRateLimiter::create(fixture.clock,100.0,100.0,100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter start{
        service,fixture.providers,limiter.value(),fallback,
        [](fnd::SecretString token)->asio::awaitable<fnd::Result<sess::Session>> {
            if (token.expose()!="fixture-session")
                co_return fnd::fail(fnd::ErrorCode::AuthenticationFailed);
            co_return sess::Session::create(sess::SessionId{"link-session"},
                ids::IdentityId{"canonical-identity"},idp::ProviderId{"local"},
                idp::AssuranceLevel::Ial1,
                idp::AuthenticationStrength{idp::AuthenticationFactor::Knowledge,false},
                kNow,sess::TokenDigest{binding("fixture-session")},kNow,
                std::chrono::hours{8},std::chrono::minutes{30});
        },
        [](fnd::SecretString token)->asio::awaitable<fnd::Result<sess::Session>> {
            if (token.expose()!="scoped-fixture")
                co_return fnd::fail(fnd::ErrorCode::PermissionDenied);
            co_return sess::Session::create(sess::SessionId{"delegated-link-session"},
                ids::IdentityId{"canonical-identity"},idp::ProviderId{"local"},
                idp::AssuranceLevel::Ial1,
                idp::AuthenticationStrength{idp::AuthenticationFactor::Knowledge,false},
                kNow,sess::TokenDigest{binding("scoped-fixture")},kNow,
                std::chrono::hours{8},std::chrono::minutes{30});
        }};
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{service,issuer,fallback};
    const auto bearerStart=[&](std::string authHeader) {
        return invokeFederated(start,gw::HttpRequest::create(gw::HttpMethod::Get,
            "/account/connections/start?provider=async-test&return_to=%2Faccount",
            {{"authorization",std::move(authHeader)}},{},"127.0.0.1",
            fnd::CorrelationId{"scoped-handoff"}).value());
    };
    EXPECT_EQ(bearerStart("Bearer no-scope-fixture").status(),403);
    EXPECT_EQ(bearerStart("DPoP scoped-fixture").status(),401);
    const auto bearerTicket=bearerStart("Bearer scoped-fixture");
    ASSERT_EQ(bearerTicket.status(),302);
    const std::string prefix="/account/connections/handoff?ticket=";
    const std::string bearerLocation{bearerTicket.headers().at("location")};
    ASSERT_TRUE(bearerLocation.starts_with(prefix));
    EXPECT_EQ(bearerTicket.headers().at("cache-control"),"no-store");
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls,0);
    // An API credential must not be presented during browser redemption.
    EXPECT_EQ(invokeFederated(start,gw::HttpRequest::create(gw::HttpMethod::Get,
        bearerLocation,{{"authorization","Bearer scoped-fixture"}},{},"127.0.0.1",
        fnd::CorrelationId{"bearer-redemption"}).value()).status(),400);
    // The rejected request did not burn the ticket. Verify the native
    // durable state binds its owner, provider and return target exactly once.
    asio::io_context handoffIo;
    auto checkTicket=[&]()->asio::awaitable<void> {
        auto target=co_await service.consumeBrowserConnectionHandoffAsync(
            fnd::SecretString{bearerLocation.substr(prefix.size())});
        EXPECT_TRUE(target);
        if (target) {
            EXPECT_EQ(target->identity.value(),"canonical-identity");
            EXPECT_EQ(target->providerId.value(),"async-test");
            EXPECT_EQ(target->returnTarget,"/account");
        }
        auto replay=co_await service.consumeBrowserConnectionHandoffAsync(
            fnd::SecretString{bearerLocation.substr(prefix.size())});
        EXPECT_FALSE(replay);
    };
    auto checked=asio::co_spawn(handoffIo,checkTicket(),asio::use_future);
    handoffIo.run();
    checked.get();
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls,0);
    const auto bearerPost=invokeFederated(start,gw::HttpRequest::create(gw::HttpMethod::Post,
        "/account/connections/handoff",{{"authorization","Bearer scoped-fixture"},{"content-type","application/json"}},
        R"({"provider":"async-test","return_to":"/account"})","127.0.0.1",fnd::CorrelationId{"scoped-handoff-post"}).value());
    EXPECT_EQ(bearerPost.status(),201);
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls,0);
    EXPECT_EQ(invokeFederated(start,makeFederatedStart("/account/connections/complete")).status(),204);
    auto issue=[&](std::string token){
        return invokeFederated(start,gw::HttpRequest::create(gw::HttpMethod::Post,
            "/account/connections/handoff",
            {{"cookie","__Host-openproof-session="+std::move(token)},{"content-type","application/json"}},
            R"({"provider":"async-test","return_to":"/account"})",
            "127.0.0.1",fnd::CorrelationId{"handoff-test"}).value());
    };
    EXPECT_EQ(issue("wrong").status(),401);
    const auto ticket=issue("fixture-session");
    ASSERT_EQ(ticket.status(),201);
    const auto handoff=boost::json::parse(ticket.body()).as_object().at("handoff_url").as_string();
    const std::string target{handoff.data(),handoff.size()};
    ASSERT_TRUE(target.starts_with("/account/connections/handoff?ticket="));
    const auto linked=invokeFederated(start,makeFederatedStart(target));
    ASSERT_EQ(linked.status(),302);
    const auto cookies=federatedCookies(linked);
    ASSERT_NE(cookies.find("__Host-openproof-federation-mode=link"),std::string::npos);
    EXPECT_GE(invokeFederated(start,makeFederatedStart(target)).status(),400);
    const auto completed=invokeCallback(callback,makeFederatedCallback(
        "/auth/federated/callback?code=valid-code&state=matching-state",cookies));
    EXPECT_EQ(completed.status(),302);
    EXPECT_EQ(completed.headers().at("location"),"/account");
    EXPECT_EQ(issuer.calls,0);
    EXPECT_EQ(federatedCookies(completed).find("__Host-openproof-session="),std::string::npos);
    const auto replay=invokeCallback(callback,makeFederatedCallback(
        "/auth/federated/callback?code=valid-code&state=matching-state",cookies));
    EXPECT_EQ(replay.status(),302);
    EXPECT_NE(replay.headers().at("location").find("op_error="),std::string::npos);
    EXPECT_EQ(issuer.calls,0);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls,1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls,0);
    EXPECT_EQ(fallback.syncCalls,0);
}

TEST(TrustedAuthenticationCoroutineTest, NativeOAuth1CallbackBindsRegisteredProviderAndConsumesOnce)
{
    Fixture fixture;
    auto x=std::make_unique<NativeProofProvider>();
    x->providerName="x";
    auto* nativeX=x.get();
    ASSERT_TRUE(fixture.providers.registerProvider(std::move(x)));
    ASSERT_TRUE(fixture.policy.trust(idp::ProviderId{"x"},idp::AssuranceLevel::Ial2));
    auto link=ids::IdentityLink::request(ids::IdentityId{"canonical-identity"},
        ids::ExternalIdentityRef{idp::ProviderId{"x"},idp::ExternalSubject{"verified-subject"}},
        kNow,kLifetime);
    ASSERT_TRUE(link);
    ASSERT_TRUE(link->requireVerification(kNow));
    ASSERT_TRUE(link->markVerified(kNow));
    ASSERT_TRUE(link->complete(kNow));
    ASSERT_TRUE(fixture.identities.attach(link.value()));
    auto service=fixture.service();
    auto limiter=openproof::gateway::TokenBucketRateLimiter::create(fixture.clock,100.0,100.0,100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter start{service,fixture.providers,limiter.value(),fallback};
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{service,issuer,fallback};
    const auto begin=[&](std::string provider){
        return invokeFederated(start,makeFederatedStart("/auth/federated/start?provider="+provider));
    };
    const auto target="/auth/federated/callback?oauth_token=fixture-token&oauth_verifier=fixture-verifier";
    auto wrong=begin("async-test");
    ASSERT_EQ(wrong.status(),302);
    EXPECT_GE(invokeCallback(callback,makeFederatedCallback(target,federatedCookies(wrong))).status(),400);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls,0);
    auto wrongShape=begin("x");
    ASSERT_EQ(wrongShape.status(),302);
    EXPECT_GE(invokeCallback(callback,makeFederatedCallback(
        "/auth/federated/callback?code=valid-code&state=matching-state",federatedCookies(wrongShape))).status(),400);
    EXPECT_EQ(nativeX->nativeCompleteCalls,0);
    auto started=begin("x");
    ASSERT_EQ(started.status(),302);
    auto cookies=federatedCookies(started);
    EXPECT_EQ(invokeCallback(callback,makeFederatedCallback(target,cookies)).status(),302);
    EXPECT_GE(invokeCallback(callback,makeFederatedCallback(target,cookies)).status(),400);
    EXPECT_EQ(nativeX->nativeCompleteCalls,1);
    EXPECT_EQ(nativeX->syncCalls,0);
    EXPECT_EQ(issuer.calls,1);
    EXPECT_EQ(fallback.syncCalls,0);
}

TEST(TrustedAuthenticationCoroutineTest, NativeSamlPostIsBoundToItsTransactionProvider)
{
    namespace gw=openproof::gateway;
    Fixture fixture;
    auto saml=std::make_unique<NativeProofProvider>();
    saml->providerName="saml";
    auto* nativeSaml=saml.get();
    ASSERT_TRUE(fixture.providers.registerProvider(std::move(saml)));
    ASSERT_TRUE(fixture.policy.trust(idp::ProviderId{"saml"},idp::AssuranceLevel::Ial2));
    auto link=ids::IdentityLink::request(ids::IdentityId{"canonical-identity"},
        ids::ExternalIdentityRef{idp::ProviderId{"saml"},idp::ExternalSubject{"verified-subject"}},
        kNow,kLifetime);
    ASSERT_TRUE(link);
    ASSERT_TRUE(link->requireVerification(kNow));
    ASSERT_TRUE(link->markVerified(kNow));
    ASSERT_TRUE(link->complete(kNow));
    ASSERT_TRUE(fixture.identities.attach(link.value()));
    auto service=fixture.service();
    auto limiter=gw::TokenBucketRateLimiter::create(fixture.clock,100.0,100.0,100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter start{service,fixture.providers,limiter.value(),fallback};
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{service,issuer,start};
    const auto begin=[&](std::string provider){
        return invokeFederated(start,makeFederatedStart("/auth/federated/start?provider="+provider));
    };
    const auto post=[](std::string body,std::string cookies){
        return gw::HttpRequest::create(gw::HttpMethod::Post,"/auth/federated/callback",
            {{"cookie",std::move(cookies)},{"content-type","application/x-www-form-urlencoded"}},
            std::move(body),"127.0.0.1",fnd::CorrelationId{"native-saml-post"}).value();
    };
    const std::string proof="SAMLResponse=fixture-assertion&RelayState=fixture-relay";
    auto wrong=begin("async-test");
    ASSERT_EQ(wrong.status(),302);
    EXPECT_GE(invokeCallback(callback,post(proof,federatedCookies(wrong))).status(),400);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls,0);
    auto wrongShape=begin("saml");
    ASSERT_EQ(wrongShape.status(),302);
    EXPECT_GE(invokeCallback(callback,post("code=valid-code&state=matching-state",
        federatedCookies(wrongShape))).status(),400);
    EXPECT_EQ(nativeSaml->nativeCompleteCalls,0);
    auto started=begin("saml");
    ASSERT_EQ(started.status(),302);
    const auto cookies=federatedCookies(started);
    EXPECT_GE(invokeCallback(callback,makeFederatedCallback(
        "/auth/federated/callback?"+proof,cookies)).status(),400);
    EXPECT_GE(invokeCallback(callback,post(proof+"&code=ambiguous",cookies)).status(),400);
    EXPECT_EQ(nativeSaml->nativeCompleteCalls,0);
    EXPECT_EQ(invokeCallback(callback,post(proof,cookies)).status(),302);
    EXPECT_GE(invokeCallback(callback,post(proof,cookies)).status(),400);
    EXPECT_EQ(nativeSaml->nativeCompleteCalls,1);
    EXPECT_EQ(nativeSaml->syncCalls,0);
    EXPECT_EQ(issuer.calls,1);
    EXPECT_EQ(fallback.syncCalls,0);
}

TEST(TrustedAuthenticationCoroutineTest, NativeFormPostCallbackPreservesUserAndRejectsAmbiguousProof)
{
    namespace gw=openproof::gateway;
    Fixture fixture;
    auto service=fixture.service();
    auto limiter=gw::TokenBucketRateLimiter::create(fixture.clock,100.0,100.0,100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter start{service,fixture.providers,limiter.value(),fallback};
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{service,issuer,start};
    const auto begin=[&] {
        return invokeFederated(start,makeFederatedStart(
            "/auth/federated/start?provider=async-test&return_to=%2Faccount"));
    };
    const auto post=[](std::string body,std::string cookies,
                       std::string type="application/x-www-form-urlencoded",
                       std::string target="/auth/federated/callback") {
        return gw::HttpRequest::create(gw::HttpMethod::Post,std::move(target),
            {{"cookie",std::move(cookies)},{"content-type",std::move(type)}},
            std::move(body),"127.0.0.1",fnd::CorrelationId{"native-form-post"}).value();
    };
    auto started=begin();
    ASSERT_EQ(started.status(),302);
    const auto cookies=federatedCookies(started);
    const std::string proof="code=valid-code&state=matching-state&user=%7B%22name%22%3A%22Ada%22%7D";
    for (const auto& invalid:std::vector<std::string>{
        "code=valid-code&state=matching-state&state=duplicate",
        "oauth_token=fixture-token&oauth_verifier=fixture-verifier",
        "code=valid-code&state=%00",
        "code=valid-code&state=matching-state&SAMLResponse=ambiguous",
        "code=valid-code&state=matching-state&user="+std::string(17U*1024U,'x')}) {
        EXPECT_GE(invokeCallback(callback,post(invalid,cookies)).status(),400);
    }
    EXPECT_GE(invokeCallback(callback,post(proof,cookies,
        "application/x-www-form-urlencoded-invalid")).status(),400);
    EXPECT_GE(invokeCallback(callback,post(proof,cookies,"application/x-www-form-urlencoded",
        "/auth/federated/callback?code=second&state=second")).status(),400);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls,0);
    EXPECT_EQ(issuer.calls,0);
    auto accepted=invokeCallback(callback,post(proof,cookies,
        "application/x-www-form-urlencoded; charset=UTF-8","/auth/federated/callback?provider=ignored"));
    EXPECT_EQ(accepted.status(),302);
    EXPECT_EQ(accepted.headers().at("location"),"/account");
    EXPECT_EQ(fixture.coroutineProvider->receivedUser,R"({"name":"Ada"})");
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls,1);
    EXPECT_EQ(issuer.calls,1);
    EXPECT_GE(invokeCallback(callback,post(proof,cookies)).status(),400);
    EXPECT_EQ(issuer.calls,1);
    EXPECT_EQ(fallback.syncCalls,0);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedCallbackRejectsMalformedAndMissingState)
{
    Fixture fixture;
    auto service = fixture.service();
    FederatedNoFallback fallback;
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{
        service, issuer, fallback};
    EXPECT_EQ(callback.handle(makeFederatedCallback(
        "/auth/federated/callback?code=valid-code&state=matching-state",
        "cookie-name=cookie-value")).status(), 503);
    for (const auto target : {
        "/auth/federated/callback?code=valid-code&state=matching-state",
        "/auth/federated/callback?code=valid-code&code=again&state=matching-state",
        "/auth/federated/callback?code=valid-code&state=matching-state&oauth_token=ambiguous",
        "/auth/federated/callback?oauth_token=only",
        "/auth/federated/callback?oauth_verifier=only",
        "/auth/federated/callback?oauth_token=a&oauth_verifier=b&code=c",
        "/auth/federated/callback?oauth_token=a&oauth_verifier=%00",
        "/auth/federated/callback?code=valid-code&state=matching-state&SAMLResponse=ambiguous",
        "/auth/federated/callback?code=valid-code&state=%ZZ",
        "/auth/federated/callback?code=valid-code"}) {
        auto response = invokeCallback(
            callback, makeFederatedCallback(target, "cookie-name=cookie-value"));
        EXPECT_GE(response.status(), 400);
    }
    EXPECT_EQ(issuer.calls, 0);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);
}

TEST(TrustedAuthenticationCoroutineTest, FederatedCallbackRealHttpLoopbackIssuesSession)
{
    namespace beast = boost::beast;
    namespace wire = beast::http;
    Fixture fixture;
    auto service = fixture.service();
    auto limiter = openproof::gateway::TokenBucketRateLimiter::create(
        fixture.clock, 100.0, 100.0, 100U);
    ASSERT_TRUE(limiter);
    FederatedNoFallback fallback;
    auth::http::federated_start::CoroutineFederatedStartAdapter start{
        service, fixture.providers, limiter.value(), fallback};
    FederatedNativeSessionIssuer issuer;
    auth::http::federated_callback::CoroutineFederatedCallbackAdapter callback{
        service, issuer, start};
    auto config = openproof::gateway::http::ServerConfig::create(
        "127.0.0.1", 0U, 8192U, 8192U, std::chrono::seconds{2},
        std::chrono::seconds{2}, 32U, 2U);
    ASSERT_TRUE(config);
    openproof::gateway::http::BeastHttpServer server{
        callback, std::move(config).value()};
    ASSERT_TRUE(server.start());

    const auto exchange = [&server](
        std::string target, std::optional<std::string> cookies)
        -> wire::response<wire::string_body> {
        asio::io_context io;
        beast::tcp_stream stream{io};
        stream.expires_after(std::chrono::seconds{3});
        asio::ip::tcp::resolver resolver{io};
        stream.connect(resolver.resolve(
            "127.0.0.1", std::to_string(server.boundPort())));
        wire::request<wire::string_body> request{
            wire::verb::get, std::move(target), 11};
        request.set(wire::field::host, "localhost");
        if (cookies) request.set(wire::field::cookie, *cookies);
        wire::write(stream, request);
        beast::flat_buffer buffer;
        wire::response<wire::string_body> response;
        wire::read(stream, buffer, response);
        return response;
    };

    auto authorization = exchange(
        "/auth/federated/start?provider=async-test&return_to=%2Faccount",
        std::nullopt);
    EXPECT_EQ(authorization.result(), wire::status::found);
    EXPECT_EQ(authorization.at(wire::field::location),
              "https://example.test/authorize");
    std::string cookies;
    std::size_t count = 0U;
    for (const auto& field : authorization) {
        if (field.name() != wire::field::set_cookie) continue;
        ++count;
        const std::string value{
            field.value().data(), field.value().size()};
        if (value.find("Max-Age=0")!=std::string::npos) continue;
        if (!cookies.empty()) cookies.append("; ");
        cookies.append(value.substr(0U, value.find(';')));
    }
    EXPECT_EQ(count, 6U);
    ASSERT_FALSE(cookies.empty());

    auto finished = exchange(
        "/auth/federated/callback?code=valid-code&state=matching-state",
        cookies);
    EXPECT_EQ(finished.result(), wire::status::found);
    EXPECT_EQ(finished.at(wire::field::location), "/account");
    bool foundSession = false;
    for (const auto& field : finished) {
        if (field.name() == wire::field::set_cookie
            && field.value().starts_with(
                "__Host-openproof-session=new-session-1")) {
            foundSession = true;
        }
    }
    EXPECT_TRUE(foundSession);
    EXPECT_EQ(issuer.calls, 1);
    EXPECT_EQ(fixture.coroutineProvider->nativeBeginCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->nativeCompleteCalls, 1);
    EXPECT_EQ(fixture.coroutineProvider->syncCalls, 0);
    EXPECT_EQ(fallback.syncCalls, 0);
    EXPECT_EQ(fallback.asyncCalls, 0);

    auto replay = exchange(
        "/auth/federated/callback?code=valid-code&state=matching-state",
        cookies);
    EXPECT_GE(replay.result_int(), 400);
    EXPECT_EQ(issuer.calls, 1);
    server.stop();
}

} // namespace
