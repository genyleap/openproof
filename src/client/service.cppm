/*!
 * @file        src/client/service.cppm
 * @brief       OAuth client management service.
 *
 * @details
 * Coordinates validated client registration and lifecycle operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <string>
#include <vector>

export module openproof.client:service;

import openproof.application;
import openproof.foundation;
import openproof.security;
import :model;
import :repository;

export namespace openproof::client {

/** Key used to derive a verifier from a client credential. */
class ClientSecretKey final {
public:
    /** Release the resources held by this client secret key. */
    ~ClientSecretKey();
    /**
     * Validate the inputs and construct the client secret key.
     * @param key Key selected by the caller for this operation.
     * @return @c ClientSecretKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<ClientSecretKey>
    create(foundation::SecretString key);
    ClientSecretKey(const ClientSecretKey&) = delete;
    ClientSecretKey& operator=(const ClientSecretKey&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    ClientSecretKey(ClientSecretKey&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    ClientSecretKey& operator=(ClientSecretKey&& other) noexcept;
private:
    friend class ClientManager;
    explicit ClientSecretKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

/** New client and any one-time credential returned at registration. */
class ClientRegistration final {
public:
    /** Release the resources held by this client registration. */
    ~ClientRegistration();
    ClientRegistration(const ClientRegistration&) = delete;
    ClientRegistration& operator=(const ClientRegistration&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    ClientRegistration(ClientRegistration&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    ClientRegistration& operator=(ClientRegistration&& other) noexcept;

    /** @return A reference to the client. Keep its owner alive while using it. */
    [[nodiscard]] const Client& client() const noexcept;
    /** @return A reference to the secret. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<foundation::SecretString>& secret() const noexcept;
private:
    friend class ClientManager;
    ClientRegistration(Client client, std::optional<foundation::SecretString> secret);
    Client m_client;
    std::optional<foundation::SecretString> m_secret;
};

/** Coordinates client registration, credential changes and lifecycle transitions. */
class ClientManager final {
public:
    /**
     * Initialize the client manager with the supplied dependencies.
     * @param clients Clients. Keep the referenced object alive while in use.
     * @param applications Applications. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param secretKey Secret key.
     */
    ClientManager(ClientRepository& clients,
                  application::ApplicationRepository& applications,
                  const foundation::ClockSource& clock, ClientSecretKey secretKey);

    /**
     * @param applicationId Application ID.
     * @param displayName Human-readable name for presentation.
     * @param kind Variant selecting the operation's interpretation.
     * @param redirectUris Redirect uris.
     * @param scopes Scope names participating in this operation.
     * @return @c ClientRegistration on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<ClientRegistration>
    registerClient(const application::ApplicationId& applicationId,
                   std::string displayName, ClientKind kind,
                   std::vector<std::string> redirectUris,
                   std::vector<std::string> scopes);

    /**
     * @param id Identifier of the client manager.
     * @return @c SecretString on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<foundation::SecretString>
    rotateSecret(const ClientId& id);
    /**
     * @param id Identifier of the client manager.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Client> suspend(const ClientId& id);
    /**
     * @param id Identifier of the client manager.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Client> activate(const ClientId& id);
    /**
     * Revoke client manager data.
     * @param id Identifier of the client manager.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Client> revoke(const ClientId& id);

    /**
     * @param id Identifier of the client manager.
     * @param presentedSecret Presented secret.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Client>
    authenticate(const ClientId& id,
                 const std::optional<foundation::SecretString>& presentedSecret) const;

    /**
     * @param id Identifier of the client manager.
     * @return @c Client on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<Client> requireActive(const ClientId& id) const;

private:
    [[nodiscard]] foundation::Result<Client> require(const ClientId& id) const;
    [[nodiscard]] foundation::Result<ClientSecretDigest>
    digest(const foundation::SecretString& secret) const;

    ClientRepository* m_clients;
    application::ApplicationRepository* m_applications;
    const foundation::ClockSource* m_clock;
    ClientSecretKey m_secretKey;
};

}
