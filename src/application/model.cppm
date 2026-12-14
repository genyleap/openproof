/*!
 * @file        src/application/model.cppm
 * @brief       Relying application model.
 *
 * @details
 * Represents registered applications and their lifecycle.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>
#include <string_view>

export module openproof.application:model;

import openproof.foundation;
import openproof.identity.core;

export namespace openproof::application {

/** Distinguishes application ID values from other strongly typed identifiers. */
struct ApplicationIdTag {};

/** Strongly typed identifier for application records. */
using ApplicationId = foundation::StrongId<ApplicationIdTag>;

// Native administrative read projection; resource registry is platform-wide.

/** Selects the management read used by application. */
enum class ManagementRead { Applications, Clients, JarKey, Resources, ServiceIdentity, Console };

/** Selects the environment used by application. */
enum class Environment {
    Development,
    Staging,
    Production,
};

/**
 * @param environment Environment.
 * @return A non-owning view of the environment name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view environmentName(Environment environment) noexcept;

/** Selects the application mutation used by application. */
enum class ApplicationMutation { Create, Suspend, Activate, Revoke };

/** Requested application change and its authorization context. */
struct ApplicationMutationCommand final {
    /** Operation for this application mutation command. */
    ApplicationMutation operation;
    /** ID for this application mutation command. */
    ApplicationId id;
    /** Identifier for this application mutation command. */
    std::string identifier;
    /** Name for this application mutation command. */
    std::string name;
    /** Environment for this application mutation command. */
    Environment environment=Environment::Development;
};

/** Lifecycle state controlling application availability. */
enum class ApplicationStatus {
    Active,
    Suspended,
    Revoked,
};

/**
 * Application status name.
 * @param status Lifecycle or response status to apply.
 * @return A non-owning view of the application status name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view applicationStatusName(ApplicationStatus status) noexcept;

/**
 * Application permits authorization.
 * @param status Lifecycle or response status to apply.
 * @return True when the application state permits authorization.
 */
[[nodiscard]] bool applicationPermitsAuthorization(ApplicationStatus status) noexcept;

/**
 * @brief A product that delegates identity and access to OpenProof.
 *
 * Applications are stable logical products. OAuth clients are separate child
 * registrations so a web, native and service client can be rotated or revoked
 * independently without changing the product identity.
 */
class Application final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    Application(const Application& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    Application(Application&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    Application& operator=(const Application& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    Application& operator=(Application&& other);
    /** Release the resources held by this application. */
    ~Application();

    /**
     * Validate the inputs and construct the application.
     * @param id Identifier of the application.
     * @param owner Principal that owns the target record.
     * @param identifier Identifier.
     * @param displayName Human-readable name for presentation.
     * @param environment Environment.
     * @param createdAt Original creation time.
     * @return @c Application on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Application>
    create(ApplicationId id, identity::core::OrganizationId owner,
           std::string identifier, std::string displayName,
           Environment environment, foundation::Instant createdAt);

    /**
     * @param id Identifier of the application.
     * @param owner Principal that owns the target record.
     * @param identifier Identifier.
     * @param displayName Human-readable name for presentation.
     * @param environment Environment.
     * @param status Lifecycle or response status to apply.
     * @param createdAt Original creation time.
     * @param updatedAt Time of the most recent change.
     * @return @c Application on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Application>
    restore(ApplicationId id, identity::core::OrganizationId owner,
            std::string identifier, std::string displayName,
            Environment environment, ApplicationStatus status,
            foundation::Instant createdAt, foundation::Instant updatedAt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const ApplicationId& id() const noexcept;
    /** @return A reference to the owner. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::OrganizationId& owner() const noexcept;
    /** @return A non-owning view of the identifier. Keep the backing storage valid. */
    [[nodiscard]] std::string_view identifier() const noexcept;
    /** @return A non-owning view of the display name. Keep the backing storage valid. */
    [[nodiscard]] std::string_view displayName() const noexcept;
    /** @return Environment associated with this application. */
    [[nodiscard]] Environment environment() const noexcept;
    /** @return Status associated with this application. */
    [[nodiscard]] ApplicationStatus status() const noexcept;
    /** @return Creation timestamp. */
    [[nodiscard]] foundation::Instant createdAt() const noexcept;
    /** @return Time of the most recent change. */
    [[nodiscard]] foundation::Instant updatedAt() const noexcept;
    /** @return True when the decision permits authorization. */
    [[nodiscard]] bool permitsAuthorization() const noexcept;

    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status suspend(foundation::Instant now);
    /**
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status activate(foundation::Instant now);
    /**
     * Revoke application data.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(foundation::Instant now);
    /**
     * @param displayName Human-readable name for presentation.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status rename(std::string displayName,
                                            foundation::Instant now);

private:
    Application(ApplicationId id, identity::core::OrganizationId owner,
                std::string identifier, std::string displayName,
                Environment environment, foundation::Instant createdAt);

    ApplicationId m_id;
    identity::core::OrganizationId m_owner;
    std::string m_identifier;
    std::string m_displayName;
    Environment m_environment{Environment::Development};
    ApplicationStatus m_status{ApplicationStatus::Active};
    foundation::Instant m_createdAt{};
    foundation::Instant m_updatedAt{};
};

}
