/*!
 * @file        src/client/repository.cppm
 * @brief       OAuth client persistence boundary.
 *
 * @details
 * Defines client registry storage and retrieval.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <optional>
#include <vector>

export module openproof.client:repository;

import openproof.application;
import openproof.foundation;
import :model;

export namespace openproof::client {

/** Persistence boundary for client records. */
class ClientRepository {
public:
    ClientRepository(const ClientRepository&) = delete;
    ClientRepository& operator=(const ClientRepository&) = delete;
    /** Release the resources held by this client repository. */
    virtual ~ClientRepository() = default;

    /**
     * Add client data.
     * @param client Client context associated with the request.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(Client client) = 0;
    /**
     * Save client data.
     * @param client Client context associated with the request.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status save(const Client& client) = 0;
    /**
     * Find by ID client data.
     * @param id Identifier of the client.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<Client>>
    findById(const ClientId& id) const = 0;
    /**
     * @param applicationId Application ID.
     * @return A list of @c Client values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<Client>>
    clientsOf(const application::ApplicationId& applicationId) const = 0;

protected:
    /** Construct the client repository in its initial state. */
    ClientRepository() = default;
};

/** Keeps client records in memory for the lifetime of this instance. */
class InMemoryClientRepository final : public ClientRepository {
public:
    /** Construct the in memory client repository in its initial state. */
    InMemoryClientRepository();
    /** Release the resources held by this in memory client repository. */
    ~InMemoryClientRepository() override;
    InMemoryClientRepository(const InMemoryClientRepository&) = delete;
    InMemoryClientRepository& operator=(const InMemoryClientRepository&) = delete;
    InMemoryClientRepository(InMemoryClientRepository&&) = delete;
    InMemoryClientRepository& operator=(InMemoryClientRepository&&) = delete;

    /**
     * Add in memory client data.
     * @param client Client context associated with the request.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(Client client) override;
    /**
     * Save in memory client data.
     * @param client Client context associated with the request.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status save(const Client& client) override;
    /**
     * Find by ID in memory client data.
     * @param id Identifier of the in memory client.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<Client>>
    findById(const ClientId& id) const override;
    /**
     * @param applicationId Application ID.
     * @return A list of @c Client values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Client>>
    clientsOf(const application::ApplicationId& applicationId) const override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
