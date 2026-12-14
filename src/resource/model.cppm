/*!
 * @file        src/resource/model.cppm
 * @brief       Resource server and service identity models.
 *
 * @details
 * Represents protected resources and machine identities.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <string>
#include <string_view>
#include <vector>

export module openproof.resource:model;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;

export namespace openproof::resource {

/** Distinguishes resource ID values from other strongly typed identifiers. */
struct ResourceIdTag {};

/** Strongly typed identifier for resource records. */
using ResourceId = foundation::StrongId<ResourceIdTag>;

/** Selects the resource status used by resource. */
enum class ResourceStatus { Active, Suspended, Revoked };

/** Selects the resource mutation used by resource. */
enum class ResourceMutation { Create, Suspend, Activate, Revoke };

/** Requested lifecycle operation on a protected resource. */
struct ResourceMutationCommand final {
    /** Operation for this resource mutation command. */
    ResourceMutation operation;
    /** ID for this resource mutation command. */
    ResourceId id;
    /** Audience for this resource mutation command. */
    std::string audience;
    /** Name for this resource mutation command. */
    std::string name;
    /** Scopes for this resource mutation command. */
    std::vector<std::string> scopes;
};

/** @brief Registered OAuth resource server and its audience/scope boundary. */
class ResourceServer final {
public:
    /**
     * Validate the inputs and construct the resource server.
     * @param id Identifier of the resource server.
     * @param audience Intended recipient of the grant or token.
     * @param displayName Human-readable name for presentation.
     * @param scopes Scope names participating in this operation.
     * @param now Reference time used for this decision.
     * @return @c ResourceServer on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ResourceServer> create(
        ResourceId id, std::string audience, std::string displayName,
        std::vector<std::string> scopes, foundation::Instant now);
    /**
     * @param id Identifier of the resource server.
     * @param audience Intended recipient of the grant or token.
     * @param displayName Human-readable name for presentation.
     * @param scopes Scope names participating in this operation.
     * @param status Lifecycle or response status to apply.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @return @c ResourceServer on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ResourceServer> restore(
        ResourceId id, std::string audience, std::string displayName,
        std::vector<std::string> scopes, ResourceStatus status,
        foundation::Instant createdAt, foundation::Instant updatedAt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const ResourceId& id() const noexcept;
    /** @return A non-owning view of the audience. Keep the backing storage valid. */
    [[nodiscard]] std::string_view audience() const noexcept;
    /** @return A non-owning view of the display name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view displayName() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    /** @return Status associated with this resource server. */
    [[nodiscard]] ResourceStatus status() const noexcept;
    /** @return True when the record is active. */
    [[nodiscard]] bool active() const noexcept;
    /**
     * @param scope Scope requested by the caller. Borrows the underlying storage.
     * @return True when the scope is allowed.
     */
    [[nodiscard]] bool permitsScope(std::string_view scope) const noexcept;
    /**
     * @param scopes Scope names participating in this operation.
     * @return True when all requested scopes are allowed.
     */
    [[nodiscard]] bool permitsScopes(const std::vector<std::string>& scopes) const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;
    /**
     * @param status Lifecycle or response status to apply.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status setStatus(ResourceStatus status, foundation::Instant now);

private:
    struct State;
    explicit ResourceServer(std::shared_ptr<State> state);
    std::shared_ptr<State> m_state;
    void detach();
};

/** Selects the service mutation used by resource. */
enum class ServiceMutation { Provision, Activate, Deactivate };

/** Requested change to a registered service. */
struct ServiceMutationCommand final {
    /** Operation for this service mutation command. */
    ServiceMutation operation;
    /** Client ID for this service mutation command. */
    client::ClientId clientId;
    /** Identity ID for this service mutation command. */
    identity::core::IdentityId identityId;
    /** Audiences for this service mutation command. */
    std::vector<std::string> audiences;
    /** Scopes for this service mutation command. */
    std::vector<std::string> scopes;
};

/** @brief Mapping from a confidential service client to one canonical service identity. */
class ServiceIdentity final {
public:
    /**
     * Validate the inputs and construct the service identity.
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audiences Audiences.
     * @param scopes Scope names participating in this operation.
     * @param now Reference time used for this decision.
     * @return @c ServiceIdentity on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ServiceIdentity> create(
        identity::core::IdentityId identity, client::ClientId client,
        std::vector<std::string> audiences, std::vector<std::string> scopes,
        foundation::Instant now);
    /**
     * @param identity Canonical identity to which the operation applies.
     * @param client Client context associated with the request.
     * @param audiences Audiences.
     * @param scopes Scope names participating in this operation.
     * @param active Active.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @return @c ServiceIdentity on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ServiceIdentity> restore(
        identity::core::IdentityId identity, client::ClientId client,
        std::vector<std::string> audiences, std::vector<std::string> scopes,
        bool active, foundation::Instant createdAt, foundation::Instant updatedAt);

    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the client. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& client() const noexcept;
    /** @return A reference to the audiences. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& audiences() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    /** @return True when the record is active. */
    [[nodiscard]] bool active() const noexcept;
    /**
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @return True when the requested audience is allowed.
     */
    [[nodiscard]] bool permitsAudience(std::string_view audience) const noexcept;
    /**
     * @param scopes Scope names participating in this operation.
     * @return True when all requested scopes are allowed.
     */
    [[nodiscard]] bool permitsScopes(const std::vector<std::string>& scopes) const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status deactivate(foundation::Instant now);
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status activate(foundation::Instant now);

private:
    struct State;
    explicit ServiceIdentity(std::shared_ptr<State> state);
    std::shared_ptr<State> m_state;
    void detach();
};

}
