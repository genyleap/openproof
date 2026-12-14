/*!
 * @file        src/oauth/service.cppm
 * @brief       OAuth authorization orchestration.
 *
 * @details
 * Coordinates client validation, authorization decisions and grant operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>
#include <vector>
#include <string_view>
#include <optional>

export module openproof.oauth:service;

import openproof.client;
import openproof.foundation;
import openproof.identity.provider;
import openproof.identity.core;
import openproof.security;
import openproof.session;
import :model;
import :repository;

export namespace openproof::oauth {

/** Key used to derive the stored representation of an authorization code. */
class AuthorizationCodeKey final {
public:
    /** Release the resources held by this authorization code key. */
    ~AuthorizationCodeKey();
    /**
     * Validate the inputs and construct the authorization code key.
     * @param key Key selected by the caller for this operation.
     * @return @c AuthorizationCodeKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<AuthorizationCodeKey>
    create(foundation::SecretString key);
    AuthorizationCodeKey(const AuthorizationCodeKey&) = delete;
    AuthorizationCodeKey& operator=(const AuthorizationCodeKey&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    AuthorizationCodeKey(AuthorizationCodeKey&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    AuthorizationCodeKey& operator=(AuthorizationCodeKey&& other) noexcept;
private:
    friend class AuthorizationService;
    explicit AuthorizationCodeKey(foundation::SecretString key);
    foundation::SecretString m_key;
};

/** @brief Successful one-time code redemption delivered to the token service. */
class RedeemedAuthorization final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    RedeemedAuthorization(const RedeemedAuthorization& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    RedeemedAuthorization(RedeemedAuthorization&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    RedeemedAuthorization& operator=(const RedeemedAuthorization& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    RedeemedAuthorization& operator=(RedeemedAuthorization&& other);
    /** Release the resources held by this redeemed authorization. */
    ~RedeemedAuthorization();
    /** @return A reference to the client ID. Keep its owner alive while using it. */
    [[nodiscard]] const client::ClientId& clientId() const noexcept;
    /** @return A reference to the identity. Keep its owner alive while using it. */
    [[nodiscard]] const identity::core::IdentityId& identity() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<client::Scope>& scopes() const noexcept;
    /** @return A reference to the nonce. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& nonce() const noexcept;
    /** @return A reference to the resource. Keep its owner alive while using it. */
    [[nodiscard]] const std::optional<std::string>& resource() const noexcept;
    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& provider() const noexcept;
    /** @return Assurance associated with this redeemed authorization. */
    [[nodiscard]] identity::provider::AssuranceLevel assurance() const noexcept;
    /** @return A reference to the strength. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::AuthenticationStrength& strength() const noexcept;
    /** @return Authenticated at associated with this redeemed authorization. */
    [[nodiscard]] foundation::Instant authenticatedAt() const noexcept;
private:
    friend class AuthorizationService;
    explicit RedeemedAuthorization(AuthorizationCode code);
    AuthorizationCode m_code;
};

/** Coordinates client validation, grants and authorization code redemption. */
class AuthorizationService final {
public:
    /**
     * Initialize the authorization service with the supplied dependencies.
     * @param clients Clients. Keep the referenced object alive while in use.
     * @param codes Codes. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param codeLifetime Code lifetime.
     */
    AuthorizationService(client::ClientManager& clients, AuthorizationCodeStore& codes,
                         const foundation::ClockSource& clock,
                         AuthorizationCodeKey key,
                         foundation::Duration codeLifetime);

    /**
     * @param session Session.
     * @param request Request data supplied by the caller.
     * @return @c AuthorizationGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<AuthorizationGrant>
    authorize(const session::AuthenticatedSession& session,
              AuthorizationRequest request);

    /**
     * @param code Code.
     * @param clientId Identifier assigned to the registered client.
     * @param redirectUri Client callback URI for this exchange. Borrows the underlying storage.
     * @param codeVerifier Code verifier. Borrows the underlying storage.
     * @return @c RedeemedAuthorization on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<RedeemedAuthorization>
    redeem(const foundation::SecretString& code, const client::ClientId& clientId,
           std::string_view redirectUri, std::string_view codeVerifier);

private:
    [[nodiscard]] foundation::Result<CodeDigest>
    digest(const foundation::SecretString& code) const;
    [[nodiscard]] static foundation::Result<PkceChallenge>
    challengeForVerifier(std::string_view verifier);

    client::ClientManager* m_clients;
    AuthorizationCodeStore* m_codes;
    const foundation::ClockSource* m_clock;
    AuthorizationCodeKey m_key;
    foundation::Duration m_codeLifetime{};
};

}
