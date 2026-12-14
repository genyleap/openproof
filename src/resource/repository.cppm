/*!
 * @file        src/resource/repository.cppm
 * @brief       Resource registry persistence boundary.
 *
 * @details
 * Defines storage operations for resource servers and service identities.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <string_view>
#include <vector>

export module openproof.resource:repository;

import openproof.client;
import openproof.foundation;
import :model;

export namespace openproof::resource {

/** @brief Persistence boundary for resource servers and service identities. */
class ResourceRepository {
public:
    ResourceRepository(const ResourceRepository&) = delete;
    ResourceRepository& operator=(const ResourceRepository&) = delete;
    /** Release the resources held by this resource repository. */
    virtual ~ResourceRepository() = default;
    /**
     * Add resource data.
     * @param resource Resource addressed by this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(ResourceServer resource) = 0;
    /**
     * Save resource data.
     * @param resource Resource addressed by this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status save(const ResourceServer& resource) = 0;
    /**
     * Find by audience.
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<ResourceServer>>
    findByAudience(std::string_view audience) const = 0;
    /**
     * List resource data.
     * @return A list of @c ResourceServer values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<ResourceServer>> list() const = 0;
    /**
     * @param service Service whose destinations are being addressed.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status saveService(ServiceIdentity service) = 0;
    /**
     * Service for client.
     * @param clientId Identifier assigned to the registered client.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<ServiceIdentity>>
    serviceForClient(const client::ClientId& clientId) const = 0;
protected:
    /** Construct the resource repository in its initial state. */
    ResourceRepository() = default;
};

/** Keeps resource records in memory for the lifetime of this instance. */
class InMemoryResourceRepository final : public ResourceRepository {
public:
    /** Construct the in memory resource repository in its initial state. */
    InMemoryResourceRepository();
    /** Release the resources held by this in memory resource repository. */
    ~InMemoryResourceRepository() override;
    /**
     * Add in memory resource data.
     * @param resource Resource addressed by this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(ResourceServer resource) override;
    /**
     * Save in memory resource data.
     * @param resource Resource addressed by this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status save(const ResourceServer& resource) override;
    /**
     * Find by audience.
     * @param audience Intended recipient of the grant or token. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<ResourceServer>>
    findByAudience(std::string_view audience) const override;
    /**
     * List in memory resource data.
     * @return A list of @c ResourceServer values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<ResourceServer>> list() const override;
    /**
     * @param service Service whose destinations are being addressed.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status saveService(ServiceIdentity service) override;
    /**
     * Service for client.
     * @param clientId Identifier assigned to the registered client.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<ServiceIdentity>>
    serviceForClient(const client::ClientId& clientId) const override;
private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
