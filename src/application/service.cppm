/*!
 * @file        src/application/service.cppm
 * @brief       Application management service.
 *
 * @details
 * Coordinates validated application registry operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>

export module openproof.application:service;

import openproof.foundation;
import openproof.identity.core;
import openproof.security;
import :model;
import :repository;

export namespace openproof::application {

/** Coordinates application registration and lifecycle changes with the repository. */
class ApplicationRegistry final {
public:
    /**
     * Initialize the application registry with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    ApplicationRegistry(ApplicationRepository& repository,
                        const foundation::ClockSource& clock);

    /**
     * @param owner Principal that owns the target record.
     * @param identifier Identifier.
     * @param displayName Human-readable name for presentation.
     * @param environment Environment.
     * @return @c Application on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Application>
    registerApplication(identity::core::OrganizationId owner,
                        std::string identifier, std::string displayName,
                        Environment environment);
    /**
     * @param id Identifier of the application registry.
     * @return @c Application on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Application>
    suspend(const ApplicationId& id);
    /**
     * @param id Identifier of the application registry.
     * @return @c Application on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Application>
    activate(const ApplicationId& id);
    /**
     * Revoke application registry data.
     * @param id Identifier of the application registry.
     * @return @c Application on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Application>
    revoke(const ApplicationId& id);

private:
    [[nodiscard]] foundation::Result<Application> require(const ApplicationId& id) const;

    ApplicationRepository* m_repository;
    const foundation::ClockSource* m_clock;
};

}
