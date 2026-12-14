/*!
 * @file        src/enterprise/scim/scim.cppm
 * @brief       SCIM provisioning model and service.
 *
 * @details
 * Represents enterprise provisioning requests, resources and operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <string>
#include <string_view>
#include <vector>

export module openproof.enterprise.scim;

import openproof.foundation;
import openproof.identity.core;
import openproof.identity.profile;
import openproof.organization;

export namespace openproof::enterprise::scim {

/** Distinguishes group ID values from other strongly typed identifiers. */
struct GroupIdTag {};

/** Strongly typed identifier for group records. */
using GroupId = foundation::StrongId<GroupIdTag>;

/** @brief Durable SCIM metadata for one canonical human identity. */
class UserRecord final {
public:
    /**
     * Validate the inputs and construct the user record.
     * @param identity Canonical identity to which the operation applies.
     * @param organization Organization defining the tenant scope.
     * @param userName User name.
     * @param externalId Optional external ID.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @return @c UserRecord on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<UserRecord> create(
        identity::core::IdentityId identity, identity::core::OrganizationId organization,
        std::string userName, std::optional<std::string> externalId,
        foundation::Instant createdAt, foundation::Instant updatedAt);

    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the organization. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organization() const noexcept;
    /** @return A non-owning view of the user name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view userName() const noexcept;
    /** @return A reference to the external ID. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& externalId() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;
    /**
     * @param userName User name.
     * @param externalId Optional external ID.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status rename(std::string userName,
                                            std::optional<std::string> externalId,
                                            foundation::Instant now);

private:
    UserRecord(identity::core::IdentityId identity,
               identity::core::OrganizationId organization,
               std::string userName, std::optional<std::string> externalId,
               foundation::Instant createdAt, foundation::Instant updatedAt);
    identity::core::IdentityId m_identity;
    identity::core::OrganizationId m_organization;
    std::string m_userName;
    std::optional<std::string> m_externalId;
    foundation::Instant m_createdAt{};
    foundation::Instant m_updatedAt{};
};

/** @brief Durable SCIM group metadata; membership is stored separately. */
class GroupRecord final {
public:
    /**
     * Validate the inputs and construct the group record.
     * @param id Identifier of the group record.
     * @param organization Organization defining the tenant scope.
     * @param displayName Human-readable name for presentation.
     * @param externalId Optional external ID.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @return @c GroupRecord on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<GroupRecord> create(
        GroupId id, identity::core::OrganizationId organization,
        std::string displayName, std::optional<std::string> externalId,
        foundation::Instant createdAt, foundation::Instant updatedAt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const GroupId& id() const noexcept;
    /** @return A reference to the organization. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& organization() const noexcept;
    /** @return A non-owning view of the display name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view displayName() const noexcept;
    /** @return A reference to the external ID. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& externalId() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;
    /**
     * @param displayName Human-readable name for presentation.
     * @param externalId Optional external ID.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status rename(std::string displayName,
                                            std::optional<std::string> externalId,
                                            foundation::Instant now);

private:
    GroupRecord(GroupId id, identity::core::OrganizationId organization,
                std::string displayName, std::optional<std::string> externalId,
                foundation::Instant createdAt, foundation::Instant updatedAt);
    GroupId m_id;
    identity::core::OrganizationId m_organization;
    std::string m_displayName;
    std::optional<std::string> m_externalId;
    foundation::Instant m_createdAt{};
    foundation::Instant m_updatedAt{};
};

/** Persistence boundary for directory records. */
class DirectoryRepository {
public:
    DirectoryRepository(const DirectoryRepository&) = delete;
    DirectoryRepository& operator=(const DirectoryRepository&) = delete;
    /** Release the resources held by this directory repository. */
    virtual ~DirectoryRepository() = default;

    /**
     * @param user User.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status addUser(UserRecord user) = 0;
    /**
     * @param user User.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status saveUser(const UserRecord& user) = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @param identity Canonical identity to which the operation applies.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status removeUser(
        const identity::core::OrganizationId& organization,
        const identity::core::IdentityId& identity) = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @param identity Canonical identity to which the operation applies.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<UserRecord>> findUser(
        const identity::core::OrganizationId& organization,
        const identity::core::IdentityId& identity) const = 0;
    /**
     * Find user by name.
     * @param organization Organization defining the tenant scope.
     * @param userName User name. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<UserRecord>> findUserByName(
        const identity::core::OrganizationId& organization,
        std::string_view userName) const = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @return A list of @c UserRecord values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<UserRecord>> users(
        const identity::core::OrganizationId& organization) const = 0;

    /**
     * @param group Group.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status addGroup(GroupRecord group) = 0;
    /**
     * @param group Group.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status saveGroup(const GroupRecord& group) = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @param id Identifier of the directory.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status removeGroup(
        const identity::core::OrganizationId& organization, const GroupId& id) = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @param id Identifier of the directory.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<GroupRecord>> findGroup(
        const identity::core::OrganizationId& organization, const GroupId& id) const = 0;
    /**
     * Find group by name.
     * @param organization Organization defining the tenant scope.
     * @param displayName Human-readable name for presentation. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<GroupRecord>> findGroupByName(
        const identity::core::OrganizationId& organization,
        std::string_view displayName) const = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @return A list of @c GroupRecord values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<GroupRecord>> groups(
        const identity::core::OrganizationId& organization) const = 0;
    /**
     * @param organization Organization defining the tenant scope.
     * @param id Identifier of the directory.
     * @return A list of @c IdentityId values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<identity::core::IdentityId>> groupMembers(
        const identity::core::OrganizationId& organization, const GroupId& id) const = 0;
    /**
     * Replace group members.
     * @param organization Organization defining the tenant scope.
     * @param id Identifier of the directory.
     * @param members Members.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status replaceGroupMembers(
        const identity::core::OrganizationId& organization, const GroupId& id,
        std::vector<identity::core::IdentityId> members) = 0;

protected:
    /** Construct the directory repository in its initial state. */
    DirectoryRepository() = default;
};

/** Selects the read kind used by SCIM. */
enum class ReadKind { Users, Groups };

/** Selects the read selector used by SCIM. */
enum class ReadSelector { All, Id, Name };

/** Read operation and selection criteria for the directory. */
struct ReadRequest final {
    /** Kind for this read request. */
    ReadKind kind;
    /** Selector for this read request. */
    ReadSelector selector;
    /** Value for this read request. */
    std::optional<std::string> value;
};

/** One directory entry selected for a SCIM response. */
struct ReadRow final {
    /** JSON for this read row. */
    std::string json;
    /** Time of the last recorded change. */
    foundation::Instant updatedAt;
};

/** Directory rows and paging information for a SCIM read. */
struct ReadResult final {
    /** Rows for this read result. */
    std::vector<ReadRow> rows;
};

/** Selects the mutation kind used by SCIM. */
enum class MutationKind { Create, Replace, Patch, Remove };

/** Selects the member action used by SCIM. */
enum class MemberAction { Replace, Add, Remove };

/** Requested change to a directory group membership. */
struct MemberChange final {
    /** Action for this member change. */
    MemberAction action;
    /** Members for this member change. */
    std::vector<identity::core::IdentityId> members;
};

/** Directory operation and payload to apply together. */
struct MutationRequest final {
    /** Kind for this mutation request. */
    ReadKind kind;
    /** Operation for this mutation request. */
    MutationKind operation;
    /** ID for this mutation request. */
    std::string id;
    /** Expected version for this mutation request. */
    std::optional<foundation::Instant> expectedVersion;
    /** Name for this mutation request. */
    std::optional<std::string> name;
    /** External ID for this mutation request. */
    std::optional<std::string> externalId;
    /** Active for this mutation request. */
    std::optional<bool> active;
    /** Display name for this mutation request. */
    std::optional<std::string> displayName;
    /** Email for this mutation request. */
    std::optional<std::string> email;
    /** Member changes for this mutation request. */
    std::vector<MemberChange> memberChanges;
};

/** Directory user projection returned to the SCIM transport. */
struct UserView final {
    /** Record for this user view. */
    UserRecord record;
    /** Status for this user view. */
    identity::core::IdentityStatus status{identity::core::IdentityStatus::Active};
    /** Profile for this user view. */
    std::optional<identity::profile::IdentityProfile> profile;
};

/** Group projection used when constructing a SCIM response. */
struct GroupView final {
    /** Record for this group view. */
    GroupRecord record;
    /** Members for this group view. */
    std::vector<identity::core::IdentityId> members;
};

/** @brief SCIM 2.0 provisioning service backed by canonical identity/profile/membership aggregates. */
class Service final {
public:
    /**
     * Initialize the service with the supplied dependencies.
     * @param organization Organization defining the tenant scope.
     * @param directory Directory. Keep the referenced object alive while in use.
     * @param identities Identities. Keep the referenced object alive while in use.
     * @param profiles Profiles. Keep the referenced object alive while in use.
     * @param memberships Memberships. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    Service(identity::core::OrganizationId organization, DirectoryRepository& directory,
            identity::core::IdentityRepository& identities,
            identity::profile::IdentityProfileRepository& profiles,
            organization::MembershipRepository& memberships,
            const foundation::ClockSource& clock);

    /**
     * @param userName User name.
     * @param externalId Optional external ID.
     * @param active Active.
     * @param displayName Human-readable name for presentation.
     * @param email Optional email.
     * @return @c UserView on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<UserView> createUser(
        std::string userName, std::optional<std::string> externalId, bool active,
        std::optional<std::string> displayName, std::optional<std::string> email);
    /**
     * @param id Identifier of the .
     * @param userName User name.
     * @param externalId Optional external ID.
     * @param active Active.
     * @param displayName Human-readable name for presentation.
     * @param email Optional email.
     * @return @c UserView on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<UserView> replaceUser(
        const identity::core::IdentityId& id, std::string userName,
        std::optional<std::string> externalId, bool active,
        std::optional<std::string> displayName, std::optional<std::string> email);
    /**
     * @param id Identifier of the .
     * @return @c UserView on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<UserView> user(const identity::core::IdentityId& id) const;
    /** @return A list of @c UserView values on success, or an error describing the failure. */
    [[nodiscard]] foundation::Result<std::vector<UserView>> users() const;
    /**
     * User by name.
     * @param userName User name. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<UserView>> userByName(std::string_view userName) const;
    /**
     * @param id Identifier of the .
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status removeUser(const identity::core::IdentityId& id);

    /**
     * @param displayName Human-readable name for presentation.
     * @param externalId Optional external ID.
     * @param members Members.
     * @return @c GroupView on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<GroupView> createGroup(
        std::string displayName, std::optional<std::string> externalId,
        std::vector<identity::core::IdentityId> members);
    /**
     * @param id Identifier of the .
     * @param displayName Human-readable name for presentation.
     * @param externalId Optional external ID.
     * @param members Members.
     * @return @c GroupView on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<GroupView> replaceGroup(
        const GroupId& id, std::string displayName, std::optional<std::string> externalId,
        std::vector<identity::core::IdentityId> members);
    /**
     * @param id Identifier of the .
     * @return @c GroupView on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<GroupView> group(const GroupId& id) const;
    /** @return A list of @c GroupView values on success, or an error describing the failure. */
    [[nodiscard]] foundation::Result<std::vector<GroupView>> groups() const;
    /**
     * Group by name.
     * @param displayName Human-readable name for presentation. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<GroupView>> groupByName(std::string_view displayName) const;
    /**
     * @param id Identifier of the .
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status removeGroup(const GroupId& id);

private:
    [[nodiscard]] foundation::Result<UserView> hydrate(const UserRecord& record) const;
    [[nodiscard]] foundation::Status setActive(const identity::core::IdentityId& id, bool active);
    [[nodiscard]] foundation::Status validateMembers(
        const std::vector<identity::core::IdentityId>& members) const;

    identity::core::OrganizationId m_organization;
    DirectoryRepository* m_directory;
    identity::core::IdentityRepository* m_identities;
    identity::profile::IdentityProfileRepository* m_profiles;
    organization::MembershipRepository* m_memberships;
    const foundation::ClockSource* m_clock;
};

} // namespace openproof::enterprise::scim
