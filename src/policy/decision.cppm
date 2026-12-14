/*!
 * @file        src/policy/decision.cppm
 * @brief       Authorization decision model and engine.
 *
 * @details
 * Represents policy requests, context and authorization outcomes.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

export module openproof.policy:decision;

import openproof.foundation;
import openproof.authentication;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.organization;
import openproof.session;

export namespace openproof::policy {

/** @brief Tag for an action name such as "session.revoke". */
struct ActionTag {};

/** @brief What the subject is attempting, for example "agent.execute". */
using Action = foundation::StrongId<ActionTag>;

/** @brief Tag for a resource identifier. */
struct ResourceTag {};

/** @brief What is being acted upon, for example "billing:invoice/42". */
using Resource = foundation::StrongId<ResourceTag>;

/** @brief Tag for an entitlement key such as "analytics.pro". */
struct EntitlementTag {};

/**
 * @brief A capability granted to a subject by a system outside this platform.
 *
 * Entitlements enter from a billing or subscription system through an adapter.
 * This platform consumes them and never computes them: no pricing, plan or
 * payment logic belongs on this side of the boundary.
 */
using Entitlement = foundation::StrongId<EntitlementTag>;

/** @brief A role held by a subject *within a specific organization*. */
using Role = organization::Role;

/** @brief Tag for a permission name. */
struct PermissionTag {};

/** @brief A discrete permission, for example "session.revoke". */
using Permission = foundation::StrongId<PermissionTag>;

/**
 * @brief What the platform knows about how the subject authenticated.
 *
 * Separate from the subject's identity on purpose. "Who are you" and "how
 * strongly did you prove it" are different questions, and collapsing them is how
 * a long-lived low-assurance session ends up authorising a high-risk operation.
 */
class AuthenticationContext final {
public:
    /** @brief Always true: this context can only be built from broker-verified authentication.
     * @return True when the context contains an authenticated subject.
     */
    [[nodiscard]] bool isAuthenticated() const noexcept;

    /** @return A reference to the provider ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& providerId() const noexcept;

    /**
     * @brief The assurance the provider claimed.
     *
     * Named "claimed" throughout: it is an assertion by the provider, and the
     * policy engine decides whether that provider is trusted to make it.
     * @return Claimed assurance associated with this authentication context.
     */
    [[nodiscard]] identity::provider::AssuranceLevel claimedAssurance() const noexcept;

    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::AuthenticationStrength& strength() const noexcept;
    /** @return Authenticated at associated with this authentication context. */
    [[nodiscard]] foundation::Instant authenticatedAt() const noexcept;

private:
    friend class AuthorizationRequest;
    friend class AuthorizationContextSource;

    explicit AuthenticationContext(
        const authentication::VerifiedAuthentication& authentication);
    explicit AuthenticationContext(const session::AuthenticatedSession& session);

    identity::provider::ProviderId m_providerId;
    identity::provider::AssuranceLevel m_claimedAssurance{identity::provider::AssuranceLevel::Ial0};
    identity::provider::AuthenticationStrength m_strength;
    foundation::Instant m_authenticatedAt{};
};

/**
 * @brief Everything a policy may consider when deciding one request.
 *
 * Assembled once from server-owned, validated domain values and passed whole, so
 * that a policy never reaches back into a database mid-decision and the same
 * inputs always produce the same decision. Client headers and request bodies
 * cannot populate authentication state, roles or entitlements through this API.
 *
 * Organization context is a required field rather than an optional extra:
 * roles in this platform are organization-scoped, and a decision made without
 * knowing the organization is a decision made without knowing the roles.
 */
class AuthorizationRequest final {
public:
    /**
     * @brief Builds a request exclusively from server-owned domain objects.
     *
     * The factory resolves the broker-authenticated canonical identity, tenant
     * and membership through their authoritative repositories. All three must be
     * active. There is intentionally no overload accepting caller-assembled
     * aggregates and no setter accepting client-supplied roles, permissions,
     * entitlements or authentication state.
     * @param authentication Authentication.
     * @param organization Organization defining the tenant scope.
     * @param organizations Organizations.
     * @param identities Identities.
     * @param memberships Memberships.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @return @c AuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationRequest>
    create(const authentication::VerifiedAuthentication& authentication,
           const identity::core::OrganizationId& organization,
           const organization::OrganizationRepository& organizations,
           const identity::core::IdentityRepository& identities,
           const organization::MembershipRepository& memberships,
           Action action, Resource resource);

    /** Builds the same trusted context from a server-validated revocable session.
     * @param session Session.
     * @param organization Organization defining the tenant scope.
     * @param organizations Organizations.
     * @param identities Identities.
     * @param memberships Memberships.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @return @c AuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationRequest>
    create(const session::AuthenticatedSession& session,
           const identity::core::OrganizationId& organization,
           const organization::OrganizationRepository& organizations,
           const identity::core::IdentityRepository& identities,
           const organization::MembershipRepository& memberships,
           Action action, Resource resource);

    /** @return A reference to the subject. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& subject() const noexcept;
    /** @return A reference to the action. Keep its owner alive while using it. */
    [[nodiscard]] const Action& action() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const Resource& resource() const noexcept;

    /** @brief The organization verified by the active membership.
     * @return A reference to the organization. Keep its owner alive while using it.
     */
    [[nodiscard]] const identity::core::OrganizationId& organization() const noexcept;

    /** @return A reference to the authentication. Keep its owner alive while using it. */
    [[nodiscard]] const AuthenticationContext& authentication() const noexcept;

    /** @brief Roles held by the subject *in this organization*.
     * @return A reference to the roles. Keep its owner alive while using it.
     */
    [[nodiscard]] const std::vector<Role>& roles() const noexcept;

    /** @return A reference to the permissions. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<Permission>& permissions() const noexcept;

    /** @return A reference to the entitlements. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<Entitlement>& entitlements() const noexcept;

    /** @brief Whether the subject holds @p entitlement.
     * @param entitlement Entitlement.
     * @return True when the principal holds the requested entitlement.
     */
    [[nodiscard]] bool hasEntitlement(const Entitlement& entitlement) const;

    /** @brief Whether the subject holds @p role in this organization.
     * @param role Role.
     * @return True when the principal holds the requested role.
     */
    [[nodiscard]] bool hasRole(const Role& role) const;

private:
    friend class AuthorizationContextSource;
    [[nodiscard]] static foundation::Result<AuthorizationRequest>
    createResolved(identity::core::IdentityId authenticatedIdentity,
                   AuthenticationContext authentication,
                   const identity::core::OrganizationId& organization,
                   const organization::OrganizationRepository& organizations,
                   const identity::core::IdentityRepository& identities,
                   const organization::MembershipRepository& memberships,
                   Action action, Resource resource);

    AuthorizationRequest(identity::core::IdentityId subject,
                         identity::core::OrganizationId organization,
                         AuthenticationContext authentication, std::vector<Role> roles,
                         Action action, Resource resource);

    identity::core::IdentityId m_subject;
    Action m_action;
    Resource m_resource;
    identity::core::OrganizationId m_organization;
    AuthenticationContext m_authentication;
    std::vector<Role> m_roles;
    std::vector<Permission> m_permissions;
    std::vector<Entitlement> m_entitlements;
};

/** Server-owned adapter seam for a native authoritative authorization read.
 * Implementations must obtain an active identity, active tenant and active
 * membership in one trusted storage snapshot before calling this helper.
 * No public AuthorizationRequest factory accepts caller-assembled roles.
 * The helper rechecks the subject, tenant and effective membership state.
 */
class AuthorizationContextSource {
protected:
    /** Construct the authorization context source in its initial state. */
    AuthorizationContextSource() = default;
    /**
     * From active membership.
     * @param authenticated Authenticated.
     * @param tenant Tenant.
     * @param membership Membership.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @return @c AuthorizationRequest on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationRequest>
    fromActiveMembership(const session::AuthenticatedSession& authenticated,
                         const identity::core::OrganizationId& tenant,
                         const organization::Membership& membership,
                         Action action, Resource resource);
};

/**
 * @brief The four outcomes a policy evaluation can have.
 *
 * Collapsing these into a boolean is the defect this enumeration exists to
 * prevent. "No policy matched" and "the policy engine could not run" are not the
 * same as "denied", and an operator debugging a production incident needs to
 * tell them apart. They are all *resolved* to deny for protected operations --
 * see @c isPermitted -- but they are recorded distinctly.
 */
enum class DecisionKind {
    Allow,         ///< A policy explicitly permitted the request.
    Deny,          ///< A policy explicitly refused the request.
    NotApplicable, ///< No policy matched. Not a permission.
    Indeterminate, ///< Evaluation could not complete. Not a permission.
};

/** @brief Returns the stable wire name of @p kind, for example "not_applicable".
 * @param kind Variant selecting the operation's interpretation.
 * @return A non-owning view of the decision kind name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view decisionKindName(DecisionKind kind) noexcept;

/**
 * @brief The result of evaluating one authorization request.
 *
 * Carries the reason as well as the outcome, because "denied" without a reason
 * is unactionable for an operator and indistinguishable from a bug.
 */
class AuthorizationDecision final {
public:
    /** @brief An explicit permit.
     * @param reason Reason.
     * @return The resulting @c AuthorizationDecision.
     */
    [[nodiscard]] static AuthorizationDecision allow(std::string reason);

    /** @brief An explicit refusal.
     * @param reason Reason.
     * @return The resulting @c AuthorizationDecision.
     */
    [[nodiscard]] static AuthorizationDecision deny(std::string reason);

    /** @brief No policy matched the request.
     * @param reason Reason.
     * @return The resulting @c AuthorizationDecision.
     */
    [[nodiscard]] static AuthorizationDecision notApplicable(std::string reason);

    /**
     * @brief Evaluation could not complete.
     *
     * Used when a dependency the policy needed was unavailable. It must never be
     * produced to mean "nothing was wrong".
     * @param reason Reason.
     * @return The resulting @c AuthorizationDecision.
     */
    [[nodiscard]] static AuthorizationDecision indeterminate(std::string reason);

    /** @return Kind associated with this authorization decision. */
    [[nodiscard]] DecisionKind kind() const noexcept;
    /** @return A non-owning view of the reason. Keep the backing storage valid. */
    [[nodiscard]] std::string_view reason() const noexcept;

    /**
     * @brief Whether this decision permits the operation.
     *
     * True only for @c Allow. This is the single place the four-valued outcome
     * collapses to a boolean, so that no call site invents its own rule and
     * accidentally treats @c NotApplicable or @c Indeterminate as permission.
     *
     * Infrastructure failure never becomes authorization success.
     * @return True when the decision allows the operation.
     */
    [[nodiscard]] bool isPermitted() const noexcept;

private:
    AuthorizationDecision(DecisionKind kind, std::string reason);

    DecisionKind m_kind{DecisionKind::Indeterminate};
    std::string m_reason;
};

/**
 * @brief The contract every policy implementation satisfies.
 *
 * Route handlers, and later the OpenProof gateway, ask this interface. They never inspect a
 * role, a subscription or an "isAdmin" flag themselves: a rule expressed at a
 * call site is a rule that cannot be reviewed, tested or changed centrally.
 *
 * @note Implementations must be safe to call concurrently and should not perform
 *       I/O: the request carries everything the decision needs.
 */
class PolicyEngine {
public:
    PolicyEngine(const PolicyEngine&) = delete;
    PolicyEngine& operator=(const PolicyEngine&) = delete;
    PolicyEngine(PolicyEngine&&) = delete;
    PolicyEngine& operator=(PolicyEngine&&) = delete;

    /** Release the resources held by this policy engine. */
    virtual ~PolicyEngine() = default;

    /**
     * @brief Evaluates @p request.
     *
     * An implementation that cannot reach a conclusion returns
     * @c Indeterminate. It must not throw, and it must not return @c Allow to
     * express uncertainty.
     * @param request Request data supplied by the caller.
     * @return The resulting @c AuthorizationDecision.
     */
    [[nodiscard]] virtual AuthorizationDecision evaluate(const AuthorizationRequest& request) = 0;

protected:
    /** Construct the policy engine in its initial state. */
    PolicyEngine() = default;
};

/** How the required role set of one route is interpreted. */
enum class RoleMatchMode {
    Any,
    All,
};

/**
 * Role match mode name.
 * @param mode Mode.
 * @return A non-owning view of the role match mode name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view roleMatchModeName(RoleMatchMode mode) noexcept;

/**
 * Immutable authorization rule bound to one exact trusted action/resource pair.
 * Rules are constructed only from validated operator configuration.
 */
class RolePolicyRule final {
public:
    /**
     * Validate the inputs and construct the role policy rule.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @param requiredRoles Required roles.
     * @param roleMatch Role match.
     * @param minimumAssurance Minimum assurance.
     * @return @c RolePolicyRule on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<RolePolicyRule>
    create(Action action, Resource resource, std::vector<Role> requiredRoles,
           RoleMatchMode roleMatch,
           identity::provider::AssuranceLevel minimumAssurance);

    /** @return A reference to the action. Keep its owner alive while using it. */
    [[nodiscard]] const Action& action() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const Resource& resource() const noexcept;
    /** @return A reference to the required roles. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<Role>& requiredRoles() const noexcept;
    /** @return Role match associated with this role policy rule. */
    [[nodiscard]] RoleMatchMode roleMatch() const noexcept;
    /** @return Minimum assurance associated with this role policy rule. */
    [[nodiscard]] identity::provider::AssuranceLevel minimumAssurance() const noexcept;

private:
    RolePolicyRule(Action action, Resource resource,
                   std::vector<Role> requiredRoles, RoleMatchMode roleMatch,
                   identity::provider::AssuranceLevel minimumAssurance);
    Action m_action;
    Resource m_resource;
    std::vector<Role> m_requiredRoles;
    RoleMatchMode m_roleMatch{RoleMatchMode::Any};
    identity::provider::AssuranceLevel m_minimumAssurance{
        identity::provider::AssuranceLevel::Ial1};
};

/** Exact-match, fail-closed RBAC and assurance policy engine. */
class RolePolicyEngine final : public PolicyEngine {
public:
    /**
     * Validate the inputs and construct the role policy engine.
     * @param rules Rules.
     * @return A handle to @c RolePolicyEngine on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<std::unique_ptr<RolePolicyEngine>>
    create(std::vector<RolePolicyRule> rules);

    [[nodiscard]] AuthorizationDecision
    evaluate(const AuthorizationRequest& request) override;

private:
    explicit RolePolicyEngine(std::vector<RolePolicyRule> rules);
    std::vector<RolePolicyRule> m_rules;
};

/** Durable observer for authorization decisions that must be security-audited. */
class AuthorizationDecisionSink {
public:
    AuthorizationDecisionSink(const AuthorizationDecisionSink&) = delete;
    AuthorizationDecisionSink& operator=(const AuthorizationDecisionSink&) = delete;
    /** Release the resources held by this authorization decision sink. */
    virtual ~AuthorizationDecisionSink() = default;
    /**
     * @param authenticatedSession Authenticated session.
     * @param organization Organization defining the tenant scope.
     * @param action Action requested on the resource.
     * @param resource Resource addressed by this operation.
     * @param decision Decision.
     * @param correlation Identifier linking events for the same request.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status record(
        const session::AuthenticatedSession& authenticatedSession,
        const identity::core::OrganizationId& organization,
        const Action& action, const Resource& resource,
        const AuthorizationDecision& decision,
        const foundation::CorrelationId& correlation) = 0;
protected:
    /** Construct the authorization decision sink in its initial state. */
    AuthorizationDecisionSink() = default;
};

/**
 * @brief Evaluates a protected operation, failing closed on every non-Allow outcome.
 *
 * The single entry point protected operations should use. It exists so that
 * "protected operations default to deny when authorization cannot be
 * established" is implemented once rather than restated at every call site.
 *
 * A null engine is treated as @c Indeterminate rather than dereferenced: a
 * misconfigured composition root must deny, not crash and not permit.
 * @param engine Engine.
 * @param request Request data supplied by the caller.
 * @return The resulting @c AuthorizationDecision.
 */
[[nodiscard]] AuthorizationDecision evaluateProtected(PolicyEngine* engine,
                                                      const AuthorizationRequest& request);

}
