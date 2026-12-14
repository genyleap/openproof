/*!
 * @file        src/organization/membership.cppm
 * @brief       Organization membership and roles.
 *
 * @details
 * Represents tenant-specific identity membership and assigned roles.
 *
 * @author      Kambiz Asadzadeh
 * @since       06 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <chrono>
#include <string_view>
#include <vector>

export module openproof.organization.membership;

import openproof.foundation;
import openproof.identity.core;

export namespace openproof::organization {

/** @brief The canonical identity key, owned by the identity domain. */
using IdentityId = identity::core::IdentityId;

/** @brief The tenant key, owned by the identity vocabulary. */
using OrganizationId = identity::core::OrganizationId;

/** @brief Tag for a role name, always interpreted within an organization. */
struct RoleTag {};

/**
 * @brief A role assigned through an organization membership.
 *
 * Organization owns assignment and lifecycle; policy only interprets this
 * vocabulary. Keeping the type here avoids a dependency from organization up
 * into the authorization layer.
 */
using Role = foundation::StrongId<RoleTag>;

/**
 * @brief Lifecycle of one identity's membership in one organization.
 *
 * An invitation is not a membership. Modelling them as separate states stops
 * "was invited" from being mistaken for "is a member", which is the difference
 * between an offer and an access grant.
 */
enum class MembershipState {
    Invited,   ///< Offered, not accepted. Grants nothing.
    Active,    ///< Accepted and in force.
    Suspended, ///< Temporarily barred; roles are retained but grant nothing.
    Removed,   ///< Terminal. Roles are dropped.
};

/** @brief Returns the stable wire name of @p state, for example "suspended".
 * @param state State associated with the current exchange.
 * @return A non-owning view of the membership state name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view membershipStateName(MembershipState state) noexcept;

/**
 * @brief Returns whether @p state lets the member act in the organization.
 *
 * Only @c Active does. Written as an allow-list so a state added later grants
 * nothing until someone deliberately permits it.
 * @param state State associated with the current exchange.
 * @return True when the current state allows access.
 */
[[nodiscard]] bool permitsAccess(MembershipState state) noexcept;

/**
 * @brief An identity's membership of an organization, with its roles.
 *
 * Roles are held here rather than on the identity, because §23 makes them
 * organization-scoped: the same person may be an owner of one tenant and a
 * viewer of another, and a role stored on the identity would leak across both.
 *
 * This aggregate assigns roles; it never interprets them. Deciding what a role
 * permits is the policy engine's job, and keeping that separation is what stops
 * authorization logic from accumulating here.
 */
class Membership final {
public:
    /**
     * @brief Creates a membership in state @c Invited, holding no roles.
     * @return ErrorCode::InvalidArgument when either key is empty.
     * @param organization Organization defining the tenant scope.
     * @param identity Canonical identity to which the operation applies.
     * @param invitedAt Invited at.
     */
    [[nodiscard]] static foundation::Result<Membership>
    invite(OrganizationId organization, IdentityId identity, foundation::Instant invitedAt);

    /** @return A reference to the organization. Keep its owner alive while using it. */
    [[nodiscard]] const OrganizationId& organization() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const IdentityId& identity() const noexcept;
    /** @return State associated with this membership. */
    [[nodiscard]] MembershipState state() const noexcept;
    /** @return Invited at associated with this membership. */
    [[nodiscard]] foundation::Instant invitedAt() const noexcept;

    /** @brief Roles granted in this organization, in stable order.
     * @return A reference to the roles. Keep its owner alive while using it.
     */
    [[nodiscard]] const std::vector<Role>& roles() const noexcept;

    /**
     * @brief Returns whether the member effectively holds @p role.
     *
     * False whenever the membership does not permit access, regardless of what
     * is stored. A suspended member keeps their roles so that reinstating them
     * does not require re-granting, but those roles grant nothing meanwhile --
     * and a caller that inspected @ref roles() directly could miss that.
     * @param role Role.
     * @return True when the principal holds the requested role.
     */
    [[nodiscard]] bool hasRole(const Role& role) const noexcept;

    /** @brief @c Invited -> @c Active.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status accept();

    /** @brief @c Active -> @c Suspended. Roles are retained but inert.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status suspend();

    /** @brief @c Suspended -> @c Active.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status reinstate();

    /**
     * @brief Ends the membership. Terminal, and drops every role.
     *
     * Roles are dropped rather than retained so that a removed member who is
     * later re-invited starts with none. Silently restoring an owner role on
     * re-invitation is exactly the kind of privilege resurrection §52 warns
     * about.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status remove();

    /**
     * @brief Grants @p role.
     * @return ErrorCode::FailedPrecondition when the membership is terminal.
     *         Granting a role to a removed member would leave authority
     *         attached to a relationship that no longer exists.
     * @param role Role.
     */
    [[nodiscard]] foundation::Status grantRole(Role role);

    /**
     * @brief Revokes @p role.
     * @return ErrorCode::NotFound when the role was not held. Revocation is
     *         reported honestly rather than treated as idempotent success, so a
     *         caller cannot believe it removed authority it never found.
     * @param role Role.
     */
    [[nodiscard]] foundation::Status revokeRole(const Role& role);

private:
    Membership(OrganizationId organization, IdentityId identity, foundation::Instant invitedAt);

    OrganizationId m_organization;
    IdentityId m_identity;
    MembershipState m_state{MembershipState::Invited};
    foundation::Instant m_invitedAt{};
    std::vector<Role> m_roles;
};

}
