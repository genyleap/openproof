#include "../../src/gateway/asio_service_ids_extern.hpp"
#include <gtest/gtest.h>

#include <chrono>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <boost/asio/detail/call_stack.hpp>
#include "../../src/gateway/asio_thread_context_extern.hpp"
#include <boost/asio.hpp>
#include <boost/json.hpp>

import openproof.administration.http.native_read;
import openproof.administration;
import openproof.administration.http;
import openproof.foundation;
import openproof.gateway;
import openproof.gateway.http;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.organization;
import openproof.security;
import openproof.session;

namespace {

namespace admin = openproof::administration;

namespace adminHttp = openproof::administration::http;

namespace core = openproof::identity::core;

namespace fnd = openproof::foundation;

namespace gw = openproof::gateway;

namespace idp = openproof::identity::provider;

namespace org = openproof::organization;

namespace sec = openproof::security;

namespace sess = openproof::session;

namespace json = boost::json;

namespace asio = boost::asio;

constexpr fnd::Instant kNow{std::chrono::milliseconds{1'770'000'000'000}};

constexpr std::string_view kSessionKey =
    "0123456789abcdef0123456789abcdef";

class Fallback final : public gw::http::CoroutineHttpHandler {
public:
    [[nodiscard]] bool nativeEnabled() const noexcept override { return true; }
    [[nodiscard]] gw::HttpResponse handle(gw::HttpRequest request) override
    {
        return gw::HttpResponse{request.path().starts_with("/admin/") ? 404 : 418, {}, "fallback"};
    }
    asio::awaitable<gw::HttpResponse> handleAsync(gw::HttpRequest request) override
    {
        co_return handle(std::move(request));
    }
};

class RecordingProvisioner final : public admin::LocalMemberAdministrator {
public:
    [[nodiscard]] fnd::Status provision(
        const core::IdentityId& actor,
        const admin::LocalMemberEnrollment& enrollment) override
    {
        called = true;
        actorId = std::string{actor.value()};
        identityId = std::string{enrollment.identity().id().value()};
        password = std::string{enrollment.generatedPassword().expose()};
        totpBase32 = std::string{
            enrollment.generatedTotp().enrollmentBase32().expose()};
        roles.clear();
        for (const org::Role& role : enrollment.membership().roles()) {
            roles.emplace_back(role.value());
        }
        if (failure.has_value()) {
            return fnd::fail(*failure, "provisioning refused");
        }
        return fnd::ok();
    }

    [[nodiscard]] fnd::Status replaceRoles(
        const core::IdentityId& actor,
        const admin::MemberRoleReplacement& replacement) override
    {
        called = true;
        operation = "roles";
        actorId = std::string{actor.value()};
        identityId = std::string{replacement.identityId().value()};
        roles.clear();
        for (const org::Role& role : replacement.roles()) {
            roles.emplace_back(role.value());
        }
        return result();
    }

    [[nodiscard]] fnd::Status changeLifecycle(
        const core::IdentityId& actor,
        const admin::MemberLifecycleChange& change) override
    {
        called = true;
        operation = std::string{admin::memberLifecycleActionName(change.action())};
        actorId = std::string{actor.value()};
        identityId = std::string{change.identityId().value()};
        return result();
    }

    [[nodiscard]] fnd::Status resetCredentials(
        const core::IdentityId& actor,
        const admin::LocalCredentialReset& reset) override
    {
        called = true;
        operation = "reset";
        actorId = std::string{actor.value()};
        identityId = std::string{reset.identityId().value()};
        password = std::string{reset.generatedPassword().expose()};
        totpBase32 = std::string{
            reset.generatedTotp().enrollmentBase32().expose()};
        return result();
    }

private:
    [[nodiscard]] fnd::Status result() const
    {
        return failure.has_value()
            ? fnd::Status{fnd::fail(*failure, "administration refused")}
            : fnd::ok();
    }

public:

    bool called{false};
    std::optional<fnd::ErrorCode> failure;
    std::string operation;
    std::string actorId;
    std::string identityId;
    std::string password;
    std::string totpBase32;
    std::vector<std::string> roles;
};

[[nodiscard]] gw::HttpRequest request(
    std::string path, std::string body = {}, std::string token = {},
    gw::HttpMethod method = gw::HttpMethod::Post)
{
    std::vector<std::pair<std::string, std::string>> headers;
    if (!body.empty()) headers.emplace_back("content-type", "application/json");
    if (!token.empty()) {
        headers.emplace_back("authorization", "Bearer " + std::move(token));
    }
    return gw::HttpRequest::create(
        method, std::move(path), std::move(headers),
        std::move(body), "127.0.0.1", fnd::CorrelationId{"request"}).value();
}

struct Fixture {
    Fixture()
        : clock(kNow),
          sessions(repository, clock,
              sess::SessionKey::create(
                  fnd::SecretString{std::string{kSessionKey}}).value(),
              sess::SessionPolicy::create(std::chrono::hours{8},
                                          std::chrono::minutes{30}).value()),
          limiter(gw::TokenBucketRateLimiter::create(
              clock, 1000.0, 1000.0, 1000U).value()),
          api(fallback,limiter,
              [this](fnd::SecretString token)->asio::awaitable<fnd::Result<sess::Session>> {
                  auto authenticated=sessions.authenticate(token);
                  if (!authenticated) co_return fnd::fail(authenticated.error());
                  co_return authenticated->session();
              },
              [this](core::IdentityId actor)->asio::awaitable<fnd::Result<admin::MemberListing>> {
                  auto owner=memberships.find(core::OrganizationId{"org"},actor);
                  if (!owner) co_return fnd::fail(owner.error());
                  if (!owner->has_value() || !owner->value().hasRole(org::Role{"owner"}))
                      co_return fnd::fail(fnd::ErrorCode::PermissionDenied);
                  co_return admin::MemberListing{actor,{{actor,core::IdentityStatus::Active,
                      owner->value().state(),owner->value().roles()}}};
              },
              adminHttp::CoroutineAdministrationReadAdapter::MutationContext{
                  core::OrganizationId{"org"},idp::ProviderId{"local"},&clock,
                  [this](core::IdentityId actor,const adminHttp::CoroutineAdministrationReadAdapter::Command& command)
                      ->asio::awaitable<fnd::Status> {
                      if (const auto* enrollment=std::get_if<admin::LocalMemberEnrollment>(&command))
                          co_return provisioner.provision(actor,*enrollment);
                      if (const auto* replacement=std::get_if<admin::MemberRoleReplacement>(&command))
                          co_return provisioner.replaceRoles(actor,*replacement);
                      if (const auto* change=std::get_if<admin::MemberLifecycleChange>(&command))
                          co_return provisioner.changeLifecycle(actor,*change);
                      co_return provisioner.resetCredentials(actor,std::get<admin::LocalCredentialReset>(command));
                  }})
    {
    }

    static asio::awaitable<std::optional<gw::HttpResponse>> dispatch(
        adminHttp::CoroutineAdministrationReadAdapter& handler,gw::HttpRequest input)
    {
        co_return std::optional<gw::HttpResponse>{co_await handler.handleAsync(std::move(input))};
    }

    gw::HttpResponse run(gw::HttpRequest input)
    {
        asio::io_context io;
        auto pending=asio::co_spawn(io,dispatch(api,std::move(input)),asio::use_future);
        io.run();
        return std::move(pending.get()).value();
    }

    void addSession(std::string_view token, idp::AssuranceLevel assurance,
                    std::string_view identity = "owner")
    {
        auto digest = sec::hmacSha256(
            fnd::SecretString{std::string{kSessionKey}}, token).value();
        auto session = sess::Session::create(
            sess::SessionId{"session-" + std::string{identity}},
            core::IdentityId{std::string{identity}}, idp::ProviderId{"local"},
            assurance,
            idp::AuthenticationStrength{
                assurance == idp::AssuranceLevel::Ial2
                    ? idp::AuthenticationFactor::Knowledge
                        | idp::AuthenticationFactor::Possession
                    : idp::AuthenticationFactor::Knowledge,
                false},
            kNow, sess::TokenDigest{digest}, kNow, std::chrono::hours{8},
            std::chrono::minutes{30}).value();
        ASSERT_TRUE(repository.add(std::move(session)));
    }

    void addMembership(std::string_view identity, std::string_view role,
                       bool suspend = false,
                       std::string_view organization = "org")
    {
        auto member = org::Membership::invite(
            core::OrganizationId{std::string{organization}},
            core::IdentityId{std::string{identity}}, kNow);
        ASSERT_TRUE(member);
        ASSERT_TRUE(member->grantRole(org::Role{std::string{role}}));
        ASSERT_TRUE(member->accept());
        if (suspend) {
            ASSERT_TRUE(member->suspend());
        }
        ASSERT_TRUE(memberships.add(std::move(member).value()));
    }

    fnd::ManualClockSource clock;
    sess::InMemorySessionRepository repository;
    sess::SessionService sessions;
    RecordingProvisioner provisioner;
    core::InMemoryIdentityRepository identities;
    org::InMemoryMembershipRepository memberships;
    gw::TokenBucketRateLimiter limiter;
    Fallback fallback;
    adminHttp::CoroutineAdministrationReadAdapter api;
};

constexpr std::string_view kValidBody =
    R"({"identity_id":"identity-2","subject":"bob@example.test","roles":["viewer","member"]})";

TEST(AdministrationHttpApiTest, MemberEnumerationRequiresActiveOwner)
{
    Fixture anonymousOwner;
    anonymousOwner.addSession("owner-token", idp::AssuranceLevel::Ial2);
    const auto missing = anonymousOwner.run(request(
        "/admin/local-members", {}, "owner-token", gw::HttpMethod::Get));
    EXPECT_EQ(missing.status(), 403);
    EXPECT_EQ(missing.body().find("identity_id"), std::string::npos);

    Fixture viewer;
    viewer.addSession("viewer-token", idp::AssuranceLevel::Ial2, "viewer");
    auto viewerMembership = org::Membership::invite(
        core::OrganizationId{"org"}, core::IdentityId{"viewer"}, kNow).value();
    ASSERT_TRUE(viewerMembership.grantRole(org::Role{"viewer"}));
    ASSERT_TRUE(viewerMembership.accept());
    ASSERT_TRUE(viewer.memberships.add(std::move(viewerMembership)));
    const auto denied = viewer.run(request(
        "/admin/local-members", {}, "viewer-token", gw::HttpMethod::Get));
    EXPECT_EQ(denied.status(), 403);
    EXPECT_EQ(denied.body().find("identity_id"), std::string::npos);

    Fixture suspended;
    suspended.addSession("suspended-token", idp::AssuranceLevel::Ial2);
    auto suspendedOwner = org::Membership::invite(
        core::OrganizationId{"org"}, core::IdentityId{"owner"}, kNow).value();
    ASSERT_TRUE(suspendedOwner.grantRole(org::Role{"owner"}));
    ASSERT_TRUE(suspendedOwner.accept());
    ASSERT_TRUE(suspendedOwner.suspend());
    ASSERT_TRUE(suspended.memberships.add(std::move(suspendedOwner)));
    const auto inactive = suspended.run(request(
        "/admin/local-members", {}, "suspended-token", gw::HttpMethod::Get));
    EXPECT_EQ(inactive.status(), 403);
}

TEST(AdministrationHttpApiTest, MemberEnumerationIsTenantScopedToActiveOwner)
{
    Fixture foreignOwner;
    foreignOwner.addSession("owner-token", idp::AssuranceLevel::Ial2);
    auto foreign = org::Membership::invite(
        core::OrganizationId{"different-org"}, core::IdentityId{"owner"}, kNow).value();
    ASSERT_TRUE(foreign.grantRole(org::Role{"owner"}));
    ASSERT_TRUE(foreign.accept());
    ASSERT_TRUE(foreignOwner.memberships.add(std::move(foreign)));
    const auto denied = foreignOwner.run(request(
        "/admin/local-members", {}, "owner-token", gw::HttpMethod::Get));
    EXPECT_EQ(denied.status(), 403);

    Fixture owner;
    owner.addSession("owner-token", idp::AssuranceLevel::Ial2);
    auto membership = org::Membership::invite(
        core::OrganizationId{"org"}, core::IdentityId{"owner"}, kNow).value();
    ASSERT_TRUE(membership.grantRole(org::Role{"owner"}));
    ASSERT_TRUE(membership.accept());
    ASSERT_TRUE(owner.memberships.add(std::move(membership)));
    const auto permitted = owner.run(request(
        "/admin/local-members", {}, "owner-token", gw::HttpMethod::Get));
    ASSERT_EQ(permitted.status(), 200) << permitted.body();
    EXPECT_EQ(permitted.headers().at("cache-control"), "no-store");
    const auto payload = json::parse(permitted.body()).as_object();
    ASSERT_TRUE(payload.at("members").is_array());
}

TEST(AdministrationHttpApiTest, RequiresAnIal2SessionBeforeProvisioning)
{
    Fixture fixture;
    EXPECT_EQ(fixture.run(request(
                  "/admin/local-members", std::string{kValidBody})).status(),
              401);
    EXPECT_FALSE(fixture.provisioner.called);

    fixture.addSession("ial1-token", idp::AssuranceLevel::Ial1);
    EXPECT_EQ(fixture.run(request(
                  "/admin/local-members", std::string{kValidBody},
                  "ial1-token")).status(),
              403);
    EXPECT_FALSE(fixture.provisioner.called);
}

TEST(AdministrationHttpApiTest, ListingMembersRequiresActiveOwnerNotJustIal2)
{
    Fixture noToken;
    EXPECT_EQ(noToken.run(request(
        "/admin/local-members", {}, {}, gw::HttpMethod::Get)).status(), 401);

    Fixture lowAssurance;
    lowAssurance.addSession("ial1-token", idp::AssuranceLevel::Ial1);
    lowAssurance.addMembership("owner", "owner");
    EXPECT_EQ(lowAssurance.run(request(
        "/admin/local-members", {}, "ial1-token", gw::HttpMethod::Get)).status(), 403);

    Fixture ordinaryMember;
    ordinaryMember.addSession("member-token", idp::AssuranceLevel::Ial2, "member");
    ordinaryMember.addMembership("member", "member");
    EXPECT_EQ(ordinaryMember.run(request(
        "/admin/local-members", {}, "member-token", gw::HttpMethod::Get)).status(), 403);

    Fixture unrelatedUser;
    unrelatedUser.addSession("visitor-token", idp::AssuranceLevel::Ial2, "visitor");
    EXPECT_EQ(unrelatedUser.run(request(
        "/admin/local-members", {}, "visitor-token", gw::HttpMethod::Get)).status(), 403);

    Fixture anotherTenantOwner;
    anotherTenantOwner.addSession("other-token", idp::AssuranceLevel::Ial2, "other");
    anotherTenantOwner.addMembership("other", "owner", false, "another-org");
    EXPECT_EQ(anotherTenantOwner.run(request(
        "/admin/local-members", {}, "other-token", gw::HttpMethod::Get)).status(), 403);

    Fixture suspendedOwner;
    suspendedOwner.addSession("owner-token", idp::AssuranceLevel::Ial2);
    suspendedOwner.addMembership("owner", "owner", true);
    EXPECT_EQ(suspendedOwner.run(request(
        "/admin/local-members", {}, "owner-token", gw::HttpMethod::Get)).status(), 403);

    Fixture activeOwner;
    activeOwner.addSession("owner-token", idp::AssuranceLevel::Ial2);
    activeOwner.addMembership("owner", "owner");
    const auto response = activeOwner.run(request(
        "/admin/local-members", {}, "owner-token", gw::HttpMethod::Get));
    EXPECT_EQ(response.status(), 200) << response.body();
    EXPECT_NE(response.body().find("\"members\""), std::string::npos);
}

TEST(AdministrationHttpApiTest, GeneratesCredentialsAndReturnsThemOnlyAfterSuccess)
{
    Fixture fixture;
    fixture.addSession("owner-token", idp::AssuranceLevel::Ial2);
    const auto response = fixture.run(request(
        "/admin/local-members", std::string{kValidBody}, "owner-token"));

    ASSERT_EQ(response.status(), 201) << response.body();
    ASSERT_TRUE(fixture.provisioner.called);
    EXPECT_EQ(fixture.provisioner.actorId, "owner");
    EXPECT_EQ(fixture.provisioner.identityId, "identity-2");
    EXPECT_EQ(fixture.provisioner.roles,
              (std::vector<std::string>{"member", "viewer"}));
    EXPECT_GE(fixture.provisioner.password.size(), 43U);
    EXPECT_EQ(fixture.provisioner.totpBase32.size(), 32U);
    const json::object body = json::parse(response.body()).as_object();
    EXPECT_EQ(std::string{body.at("initial_password").as_string()},
              fixture.provisioner.password);
    EXPECT_EQ(std::string{body.at("totp_secret_base32").as_string()},
              fixture.provisioner.totpBase32);
    EXPECT_EQ(response.headers().at("cache-control"), "no-store");
}

TEST(AdministrationHttpApiTest, DoesNotReturnGeneratedSecretsWhenOwnerCheckFails)
{
    Fixture fixture;
    fixture.addSession("member-token", idp::AssuranceLevel::Ial2, "member");
    fixture.provisioner.failure = fnd::ErrorCode::PermissionDenied;
    const auto response = fixture.run(request(
        "/admin/local-members", std::string{kValidBody}, "member-token"));

    EXPECT_EQ(response.status(), 403);
    EXPECT_TRUE(fixture.provisioner.called);
    EXPECT_EQ(response.body().find("initial_password"), std::string::npos);
    EXPECT_EQ(response.body().find("totp_secret"), std::string::npos);
}

TEST(AdministrationHttpApiTest, RejectsUnknownFieldsAndReservesAdminNamespace)
{
    Fixture fixture;
    fixture.addSession("owner-token", idp::AssuranceLevel::Ial2);
    const auto malformed = fixture.run(request(
        "/admin/local-members",
        R"({"identity_id":"identity-2","subject":"bob","roles":["member"],"password":"chosen"})",
        "owner-token"));
    EXPECT_EQ(malformed.status(), 400);
    EXPECT_FALSE(fixture.provisioner.called);
    EXPECT_EQ(fixture.run(request(
                  "/admin/unknown", {}, "owner-token")).status(),
              404);
    EXPECT_EQ(fixture.run(request("/outside")).status(), 418);
}

TEST(AdministrationHttpApiTest, ReplacesRolesThroughTheExplicitPutRoute)
{
    Fixture fixture;
    fixture.addSession("owner-token", idp::AssuranceLevel::Ial2);
    const auto response = fixture.run(request(
        "/admin/local-members/roles",
        R"({"identity_id":"identity-2","roles":["viewer","member"]})",
        "owner-token", gw::HttpMethod::Put));

    EXPECT_EQ(response.status(), 204) << response.body();
    EXPECT_EQ(fixture.provisioner.operation, "roles");
    EXPECT_EQ(fixture.provisioner.identityId, "identity-2");
    EXPECT_EQ(fixture.provisioner.roles,
              (std::vector<std::string>{"member", "viewer"}));
}

TEST(AdministrationHttpApiTest, DispatchesEachExplicitLifecycleTransition)
{
    Fixture fixture;
    fixture.addSession("owner-token", idp::AssuranceLevel::Ial2);
    for (const auto& [path, operation] :
         std::vector<std::pair<std::string, std::string>>{
             {"/admin/local-members/suspend", "suspend"},
             {"/admin/local-members/reinstate", "reinstate"},
             {"/admin/local-members/remove", "remove"}}) {
        const auto response = fixture.run(request(
            path, R"({"identity_id":"identity-2"})", "owner-token"));
        EXPECT_EQ(response.status(), 204) << response.body();
        EXPECT_EQ(fixture.provisioner.operation, operation);
    }
}

TEST(AdministrationHttpApiTest, RetiredSynchronousAbiNeverInvokesStorage)
{
    Fixture fixture;
    fixture.addSession("owner-token",idp::AssuranceLevel::Ial2);
    adminHttp::AdministrationHttpApi retired{fixture.sessions,fixture.provisioner,
        fixture.identities,fixture.memberships,fixture.limiter,core::OrganizationId{"org"},
        idp::ProviderId{"local"},fixture.clock,fixture.fallback};
    EXPECT_EQ(retired.handle(request("/admin/local-members",std::string{kValidBody},"owner-token")).status(),503);
    EXPECT_EQ(retired.handle(request("/admin/local-members",{},"owner-token",gw::HttpMethod::Get)).status(),503);
    EXPECT_FALSE(fixture.provisioner.called);
    EXPECT_EQ(retired.handle(request("/outside")).status(),418);
}

TEST(AdministrationHttpApiTest, CredentialResetReturnsSecretsOnlyAfterSuccess)
{
    Fixture fixture;
    fixture.addSession("owner-token", idp::AssuranceLevel::Ial2);
    const auto response = fixture.run(request(
        "/admin/local-members/credentials/reset",
        R"({"identity_id":"identity-2"})", "owner-token"));
    ASSERT_EQ(response.status(), 200) << response.body();
    EXPECT_EQ(fixture.provisioner.operation, "reset");
    const json::object body = json::parse(response.body()).as_object();
    EXPECT_EQ(std::string{body.at("initial_password").as_string()},
              fixture.provisioner.password);
    EXPECT_EQ(std::string{body.at("totp_secret_base32").as_string()},
              fixture.provisioner.totpBase32);

    Fixture denied;
    denied.addSession("owner-token", idp::AssuranceLevel::Ial2);
    denied.provisioner.failure = fnd::ErrorCode::FailedPrecondition;
    const auto refused = denied.run(request(
        "/admin/local-members/credentials/reset",
        R"({"identity_id":"identity-2"})", "owner-token"));
    EXPECT_EQ(refused.status(), 412);
    EXPECT_EQ(refused.body().find("initial_password"), std::string::npos);
    EXPECT_EQ(refused.body().find("totp_secret"), std::string::npos);
}

}
