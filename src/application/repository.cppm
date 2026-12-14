/*!
 * @file        src/application/repository.cppm
 * @brief       Application persistence boundary.
 *
 * @details
 * Defines application registry storage operations and lookups.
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

export module openproof.application:repository;

import openproof.foundation;
import openproof.identity.core;
import :model;

export namespace openproof::application {

/** Persistence boundary for application records. */
class ApplicationRepository {
public:
    ApplicationRepository(const ApplicationRepository&) = delete;
    ApplicationRepository& operator=(const ApplicationRepository&) = delete;
    /** Release the resources held by this application repository. */
    virtual ~ApplicationRepository() = default;

    /**
     * Add application data.
     * @param application Application.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status add(Application application) = 0;
    /**
     * Save application data.
     * @param application Application.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status save(const Application& application) = 0;
    /**
     * Find by ID application data.
     * @param id Identifier of the application.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<Application>>
    findById(const ApplicationId& id) const = 0;
    /**
     * Find by identifier.
     * @param owner Principal that owns the target record.
     * @param identifier Identifier. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] virtual foundation::Result<std::optional<Application>>
    findByIdentifier(const identity::core::OrganizationId& owner,
                     std::string_view identifier) const = 0;
    /**
     * List application data.
     * @return A list of @c Application values on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<std::vector<Application>> list() const = 0;

protected:
    /** Construct the application repository in its initial state. */
    ApplicationRepository() = default;
};

/** Keeps application records in memory for the lifetime of this instance. */
class InMemoryApplicationRepository final : public ApplicationRepository {
public:
    /** Construct the in memory application repository in its initial state. */
    InMemoryApplicationRepository();
    /** Release the resources held by this in memory application repository. */
    ~InMemoryApplicationRepository() override;
    InMemoryApplicationRepository(const InMemoryApplicationRepository&) = delete;
    InMemoryApplicationRepository& operator=(const InMemoryApplicationRepository&) = delete;
    InMemoryApplicationRepository(InMemoryApplicationRepository&&) = delete;
    InMemoryApplicationRepository& operator=(InMemoryApplicationRepository&&) = delete;

    /**
     * Add in memory application data.
     * @param application Application.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status add(Application application) override;
    /**
     * Save in memory application data.
     * @param application Application.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status save(const Application& application) override;
    /**
     * Find by ID in memory application data.
     * @param id Identifier of the in memory application.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<Application>>
    findById(const ApplicationId& id) const override;
    /**
     * Find by identifier.
     * @param owner Principal that owns the target record.
     * @param identifier Identifier. Borrows the underlying storage.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<Application>>
    findByIdentifier(const identity::core::OrganizationId& owner,
                     std::string_view identifier) const override;
    /**
     * List in memory application data.
     * @return A list of @c Application values on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::vector<Application>> list() const override;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}
