/*!
 * @file        src/resource/service.cppm
 * @brief       Resource registry service.
 *
 * @details
 * Coordinates resource and service identity lifecycle operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>
#include <string_view>
#include <vector>

export module openproof.resource:service;

import openproof.client;
import openproof.foundation;
import openproof.identity.core;
import :model;
import :repository;

export namespace openproof::resource {

/** @brief Validates resource/audience boundaries for delegated and machine grants. */
class ResourceRegistry final {
public:
    /**
     * Initialize the resource registry with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    ResourceRegistry(ResourceRepository& repository, const foundation::ClockSource& clock);
    /**
     * @param audience Intended recipient of the grant or token.
     * @param displayName Human-readable name for presentation.
     * @param scopes Scope names participating in this operation.
     * @return @c ResourceServer on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ResourceServer> registerResource(
        std::string audience, std::string displayName, std::vector<std::string> scopes);
    /**
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @return @c ResourceServer on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ResourceServer> requireActive(std::string_view audience) const;
    /**
     * List resource registry data.
     * @return A list of @c ResourceServer values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<ResourceServer>> list() const;
    /**
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @param status Lifecycle or response status to apply.
     * @return @c ResourceServer on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ResourceServer> setStatus(
        std::string_view audience, ResourceStatus status);
private:
    ResourceRepository* m_repository;
    const foundation::ClockSource* m_clock;
};

/** @brief Provisions and validates canonical non-human identities for service clients. */
class ServiceIdentityService final {
public:
    /**
     * Initialize the service identity service with the supplied dependencies.
     * @param organization Organization defining the tenant scope.
     * @param identities Identities. Keep the referenced object alive while in use.
     * @param resources Resources. Keep the referenced object alive while in use.
     * @param clients Clients. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    ServiceIdentityService(identity::core::OrganizationId organization,
                           identity::core::IdentityRepository& identities,
                           ResourceRepository& resources,
                           client::ClientManager& clients,
                           const foundation::ClockSource& clock);
    /**
     * @param clientId Identifier assigned to the registered client.
     * @param audiences Audiences.
     * @param scopes Scope names participating in this operation.
     * @return @c ServiceIdentity on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ServiceIdentity> provision(
        const client::ClientId& clientId, std::vector<std::string> audiences,
        std::vector<std::string> scopes);
    /**
     * @param clientId Identifier assigned to the registered client.
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @param scopes Scope names participating in this operation.
     * @return @c ServiceIdentity on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ServiceIdentity> requireActive(
        const client::ClientId& clientId, std::string_view audience,
        const std::vector<std::string>& scopes) const;
    /**
     * Look up the requested service identity service record.
     * @param clientId Identifier assigned to the registered client.
     * @return @c ServiceIdentity on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ServiceIdentity> find(
        const client::ClientId& clientId) const;
    /**
     * @param clientId Identifier assigned to the registered client.
     * @param active Active.
     * @return @c ServiceIdentity on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ServiceIdentity> setActive(
        const client::ClientId& clientId, bool active);
private:
    identity::core::OrganizationId m_organization;
    identity::core::IdentityRepository* m_identities;
    ResourceRepository* m_resources;
    client::ClientManager* m_clients;
    const foundation::ClockSource* m_clock;
};

}
