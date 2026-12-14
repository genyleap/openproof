/*!
 * @file        src/administration/administration.cppm
 * @brief       Tenant administration domain.
 *
 * @details
 * Represents and coordinates organization member administration.
 *
 * @author      Kambiz Asadzadeh
 * @since       11 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>
#include <string_view>
#include <vector>

export module openproof.administration;

import openproof.credentials;
import openproof.foundation;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.organization;

export namespace openproof::administration {

/** Read-only tenant membership projection. No credential material. */
struct MemberSummary final {
    /** Canonical identity associated with the record. */
    identity::core::IdentityId identity;
    /** Identity status for this member summary. */
    identity::core::IdentityStatus identityStatus;
    /** Membership state for this member summary. */
    organization::MembershipState membershipState;
    /** Roles for this member summary. */
    std::vector<organization::Role> roles;
};

/** The repository attests the owner whose authorization was checked. */
struct MemberListing final {
    /** Actor for this member listing. */
    identity::core::IdentityId actor;
    /** Members for this member listing. */
    std::vector<MemberSummary> members;
};

/**
 * Validated, one-time ceremony for creating the first tenant owner.
 *
 * This is intentionally not a registration request. The external identity link
 * passes through the explicit verification state machine under operator
 * authority, and the resulting membership always receives the fixed `owner`
 * role. Password and TOTP material remain non-copyable secret types.
 */
class InitialAdministrator final {
public:
    /**
     * Validate the inputs and construct the initial administrator.
     * @param organizationId Organization ID.
     * @param organizationName Organization name.
     * @param identityId Internal identifier of the subject.
     * @param providerId Identifier selecting the identity provider.
     * @param externalSubject External subject.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp TOTP.
     * @param now Reference time used for this decision.
     * @return @c InitialAdministrator on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<InitialAdministrator> create(
        identity::core::OrganizationId organizationId,
        std::string organizationName,
        identity::core::IdentityId identityId,
        identity::provider::ProviderId providerId,
        identity::provider::ExternalSubject externalSubject,
        foundation::SecretString password,
        credentials::TotpSecret totp,
        foundation::Instant now);

    InitialAdministrator(const InitialAdministrator&) = delete;
    InitialAdministrator& operator=(const InitialAdministrator&) = delete;
    /** Transfer state from the source object. */
    InitialAdministrator(InitialAdministrator&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    InitialAdministrator& operator=(InitialAdministrator&&) noexcept = default;
    /** Release the resources held by this initial administrator. */
    ~InitialAdministrator() = default;

    /** @return A reference to the organization. Keep its owner alive while using it. */
    [[nodiscard]] const organization::Organization& organization() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::Identity& identity() const noexcept;
    /** @return A reference to the link. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityLink& link() const noexcept;
    /** @return A reference to the membership. Keep its owner alive while using it. */
    [[nodiscard]] const organization::Membership& membership() const noexcept;
    /** @return A reference to the password. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& password() const noexcept;
    /** @return A reference to the TOTP. Keep its owner alive while using it. */
    [[nodiscard]] const credentials::TotpSecret& totp() const noexcept;

private:
    InitialAdministrator(organization::Organization organization,
                         identity::core::Identity identity,
                         identity::core::IdentityLink link,
                         organization::Membership membership,
                         foundation::SecretString password,
                         credentials::TotpSecret totp);

    organization::Organization m_organization;
    identity::core::Identity m_identity;
    identity::core::IdentityLink m_link;
    organization::Membership m_membership;
    foundation::SecretString m_password;
    credentials::TotpSecret m_totp;
};

/** Atomic persistence boundary for the first-administrator ceremony. */
class BootstrapRepository {
public:
    BootstrapRepository(const BootstrapRepository&) = delete;
    BootstrapRepository& operator=(const BootstrapRepository&) = delete;
    BootstrapRepository(BootstrapRepository&&) = delete;
    BootstrapRepository& operator=(BootstrapRepository&&) = delete;
    /** Release the resources held by this bootstrap repository. */
    virtual ~BootstrapRepository() = default;

    /**
     * Creates every bootstrap aggregate atomically.
     * Implementations must refuse when any organization already exists.
     * @param administrator Administrator.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status
    initialize(const InitialAdministrator& administrator) = 0;

protected:
    /** Construct the bootstrap repository in its initial state. */
    BootstrapRepository() = default;
};

/** Validated secret-bearing command for adding one local organization member. */
class LocalMemberEnrollment final {
public:
    /**
     * Validate the inputs and construct the local member enrollment.
     * @param organizationId Organization ID.
     * @param identityId Internal identifier of the subject.
     * @param providerId Identifier selecting the identity provider.
     * @param externalSubject External subject.
     * @param roles Roles.
     * @param generatedPassword Generated password.
     * @param generatedTotp Generated TOTP.
     * @param now Reference time used for this decision.
     * @return @c LocalMemberEnrollment on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<LocalMemberEnrollment> create(
        identity::core::OrganizationId organizationId,
        identity::core::IdentityId identityId,
        identity::provider::ProviderId providerId,
        identity::provider::ExternalSubject externalSubject,
        std::vector<organization::Role> roles,
        foundation::SecretString generatedPassword,
        credentials::TotpSecret generatedTotp,
        foundation::Instant now);

    LocalMemberEnrollment(const LocalMemberEnrollment&) = delete;
    LocalMemberEnrollment& operator=(const LocalMemberEnrollment&) = delete;
    /** Transfer state from the source object. */
    LocalMemberEnrollment(LocalMemberEnrollment&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    LocalMemberEnrollment& operator=(LocalMemberEnrollment&&) noexcept = default;
    /** Release the resources held by this local member enrollment. */
    ~LocalMemberEnrollment() = default;

    /** @return A reference to the organization ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organizationId() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::Identity& identity() const noexcept;
    /** @return A reference to the link. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityLink& link() const noexcept;
    /** @return A reference to the membership. Keep its owner alive while using it. */
    [[nodiscard]] const organization::Membership& membership() const noexcept;
    /** @return A reference to the generated password. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& generatedPassword() const noexcept;
    /** @return A reference to the generated TOTP. Keep its owner alive while using it. */
    [[nodiscard]] const credentials::TotpSecret& generatedTotp() const noexcept;

private:
    LocalMemberEnrollment(
        identity::core::OrganizationId organizationId,
        identity::core::Identity identity,
        identity::core::IdentityLink link,
        organization::Membership membership,
        foundation::SecretString generatedPassword,
        credentials::TotpSecret generatedTotp);

    identity::core::OrganizationId m_organizationId;
    identity::core::Identity m_identity;
    identity::core::IdentityLink m_link;
    organization::Membership m_membership;
    foundation::SecretString m_generatedPassword;
    credentials::TotpSecret m_generatedTotp;
};

/** Atomic, owner-authorized persistence boundary for local member creation. */
enum class MemberLifecycleAction {
    Suspend,
    Reinstate,
    Remove,
};

/**
 * Member lifecycle action name.
 * @param action Action requested on the resource.
 * @return A non-owning view of the member lifecycle action name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view
memberLifecycleActionName(MemberLifecycleAction action) noexcept;

/** Validated replacement for the complete role set of one local member. */
class MemberRoleReplacement final {
public:
    /**
     * Validate the inputs and construct the member role replacement.
     * @param organizationId Organization ID.
     * @param identityId Internal identifier of the subject.
     * @param roles Roles.
     * @param now Reference time used for this decision.
     * @return @c MemberRoleReplacement on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<MemberRoleReplacement> create(
        identity::core::OrganizationId organizationId,
        identity::core::IdentityId identityId,
        std::vector<organization::Role> roles,
        foundation::Instant now);

    /** @return A reference to the organization ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organizationId() const noexcept;
    /** @return A reference to the identity ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identityId() const noexcept;
    /** @return A reference to the roles. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<organization::Role>& roles() const noexcept;
    /** @return Occurred at associated with this member role replacement. */
    [[nodiscard]] foundation::Instant occurredAt() const noexcept;

private:
    MemberRoleReplacement(identity::core::OrganizationId organizationId,
                          identity::core::IdentityId identityId,
                          std::vector<organization::Role> roles,
                          foundation::Instant now);
    identity::core::OrganizationId m_organizationId;
    identity::core::IdentityId m_identityId;
    std::vector<organization::Role> m_roles;
    foundation::Instant m_occurredAt{};
};

/** Validated request for one explicit membership state transition. */
class MemberLifecycleChange final {
public:
    /**
     * Validate the inputs and construct the member lifecycle change.
     * @param organizationId Organization ID.
     * @param identityId Internal identifier of the subject.
     * @param action Action requested on the resource.
     * @param now Reference time used for this decision.
     * @return @c MemberLifecycleChange on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<MemberLifecycleChange> create(
        identity::core::OrganizationId organizationId,
        identity::core::IdentityId identityId,
        MemberLifecycleAction action,
        foundation::Instant now);

    /** @return A reference to the organization ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organizationId() const noexcept;
    /** @return A reference to the identity ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identityId() const noexcept;
    /** @return Action associated with this member lifecycle change. */
    [[nodiscard]] MemberLifecycleAction action() const noexcept;
    /** @return Occurred at associated with this member lifecycle change. */
    [[nodiscard]] foundation::Instant occurredAt() const noexcept;

private:
    MemberLifecycleChange(identity::core::OrganizationId organizationId,
                          identity::core::IdentityId identityId,
                          MemberLifecycleAction action,
                          foundation::Instant now);
    identity::core::OrganizationId m_organizationId;
    identity::core::IdentityId m_identityId;
    MemberLifecycleAction m_action{MemberLifecycleAction::Suspend};
    foundation::Instant m_occurredAt{};
};

/** Server-generated replacement password and TOTP for one active member. */
class LocalCredentialReset final {
public:
    /**
     * Validate the inputs and construct the local credential reset.
     * @param organizationId Organization ID.
     * @param identityId Internal identifier of the subject.
     * @param generatedPassword Generated password.
     * @param generatedTotp Generated TOTP.
     * @param now Reference time used for this decision.
     * @return @c LocalCredentialReset on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<LocalCredentialReset> create(
        identity::core::OrganizationId organizationId,
        identity::core::IdentityId identityId,
        foundation::SecretString generatedPassword,
        credentials::TotpSecret generatedTotp,
        foundation::Instant now);

    LocalCredentialReset(const LocalCredentialReset&) = delete;
    LocalCredentialReset& operator=(const LocalCredentialReset&) = delete;
    /** Transfer state from the source object. */
    LocalCredentialReset(LocalCredentialReset&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    LocalCredentialReset& operator=(LocalCredentialReset&&) noexcept = default;

    /** @return A reference to the organization ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organizationId() const noexcept;
    /** @return A reference to the identity ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identityId() const noexcept;
    /** @return A reference to the generated password. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& generatedPassword() const noexcept;
    /** @return A reference to the generated TOTP. Keep its owner alive while using it. */
    [[nodiscard]] const credentials::TotpSecret& generatedTotp() const noexcept;
    /** @return Occurred at associated with this local credential reset. */
    [[nodiscard]] foundation::Instant occurredAt() const noexcept;

private:
    LocalCredentialReset(identity::core::OrganizationId organizationId,
                         identity::core::IdentityId identityId,
                         foundation::SecretString generatedPassword,
                         credentials::TotpSecret generatedTotp,
                         foundation::Instant now);
    identity::core::OrganizationId m_organizationId;
    identity::core::IdentityId m_identityId;
    foundation::SecretString m_generatedPassword;
    credentials::TotpSecret m_generatedTotp;
    foundation::Instant m_occurredAt{};
};

/** Atomic, owner-authorized persistence boundary for local-member lifecycle. */
class LocalMemberAdministrator {
public:
    LocalMemberAdministrator(const LocalMemberAdministrator&) = delete;
    LocalMemberAdministrator& operator=(const LocalMemberAdministrator&) = delete;
    LocalMemberAdministrator(LocalMemberAdministrator&&) = delete;
    LocalMemberAdministrator& operator=(LocalMemberAdministrator&&) = delete;
    /** Release the resources held by this local member administrator. */
    virtual ~LocalMemberAdministrator() = default;

    /**
     * Persists @p enrollment only when @p actor is an active owner of its
     * active organization. Authorization and mutation must share a transaction.
     * @param actor Principal performing the operation.
     * @param enrollment Enrollment.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status provision(
        const identity::core::IdentityId& actor,
        const LocalMemberEnrollment& enrollment) = 0;
    /**
     * @param actor Principal performing the operation.
     * @param replacement New value to store in place of the old one.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status replaceRoles(
        const identity::core::IdentityId& actor,
        const MemberRoleReplacement& replacement) = 0;
    /**
     * @param actor Principal performing the operation.
     * @param change Change.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status changeLifecycle(
        const identity::core::IdentityId& actor,
        const MemberLifecycleChange& change) = 0;
    /**
     * @param actor Principal performing the operation.
     * @param reset Reset.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status resetCredentials(
        const identity::core::IdentityId& actor,
        const LocalCredentialReset& reset) = 0;

protected:
    /** Construct the local member administrator in its initial state. */
    LocalMemberAdministrator() = default;
};

}
