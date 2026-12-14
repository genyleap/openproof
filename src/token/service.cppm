/*!
 * @file        src/token/service.cppm
 * @brief       Token lifecycle service.
 *
 * @details
 * Coordinates delegated token issuance and lifecycle operations.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

export module openproof.token:service;

import openproof.client;
import openproof.foundation;
import openproof.oauth;
import openproof.resource;
import openproof.session;
import :model;
import :repository;

export namespace openproof::token {

/** Key material used to derive stored token verifiers. */
class TokenKey final {
public:
    /** Release the resources held by this token key. */
    ~TokenKey();
    /**
     * Validate the inputs and construct the token key.
     * @param secret Sensitive input. Do not log its contents.
     * @return @c TokenKey on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TokenKey>
    create(foundation::SecretString secret);
    TokenKey(const TokenKey&) = delete;
    TokenKey& operator=(const TokenKey&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    TokenKey(TokenKey&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    TokenKey& operator=(TokenKey&& other) noexcept;
private:
    friend class TokenService;
    explicit TokenKey(foundation::SecretString secret);
    foundation::SecretString m_secret;
};

/** Lifetime limits and issuance rules for tokens. */
class TokenPolicy final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    TokenPolicy(const TokenPolicy& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    TokenPolicy(TokenPolicy&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    TokenPolicy& operator=(const TokenPolicy& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    TokenPolicy& operator=(TokenPolicy&& other);
    /** Release the resources held by this token policy. */
    ~TokenPolicy();

    /**
     * Validate the inputs and construct the token policy.
     * @param accessLifetime Access lifetime.
     * @param refreshLifetime Refresh lifetime.
     * @return @c TokenPolicy on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<TokenPolicy>
    create(foundation::Duration accessLifetime, foundation::Duration refreshLifetime);
    /** @return Access lifetime associated with this token policy. */
    [[nodiscard]] foundation::Duration accessLifetime() const noexcept;
    /** @return Refresh lifetime associated with this token policy. */
    [[nodiscard]] foundation::Duration refreshLifetime() const noexcept;
private:
    TokenPolicy(foundation::Duration accessLifetime, foundation::Duration refreshLifetime);
    foundation::Duration m_accessLifetime{};
    foundation::Duration m_refreshLifetime{};
};

/** @brief Move-only OAuth token response. */
class TokenGrant final {
public:
    /** Release the resources held by this token grant. */
    ~TokenGrant();
    TokenGrant(const TokenGrant&) = delete;
    TokenGrant& operator=(const TokenGrant&) = delete;
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    TokenGrant(TokenGrant&& other) noexcept;
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    TokenGrant& operator=(TokenGrant&& other) noexcept;
    /** @return A reference to the access token. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& accessToken() const noexcept;
    /** @return A reference to the refresh token. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& refreshToken() const noexcept;
    /** @return Expires in associated with this token grant. */
    [[nodiscard]] foundation::Duration expiresIn() const noexcept;
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TokenContext& context() const noexcept;
private:
    friend class TokenService;
    TokenGrant(foundation::SecretString access, foundation::SecretString refresh,
               foundation::Duration expiresIn, TokenContext context);
    foundation::SecretString m_access;
    foundation::SecretString m_refresh;
    foundation::Duration m_expiresIn{};
    TokenContext m_context;
};

/** @brief Access-token-only machine grant returned by client_credentials. */
class MachineTokenGrant final {
public:
    /** Release the resources held by this machine token grant. */
    ~MachineTokenGrant();
    MachineTokenGrant(const MachineTokenGrant&) = delete;
    MachineTokenGrant& operator=(const MachineTokenGrant&) = delete;
    /** Transfer state from the source object. */
    MachineTokenGrant(MachineTokenGrant&&) noexcept;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    MachineTokenGrant& operator=(MachineTokenGrant&&) noexcept;

    /** @return A reference to the access token. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& accessToken() const noexcept;
    /** @return Expires in associated with this machine token grant. */
    [[nodiscard]] foundation::Duration expiresIn() const noexcept;
    /** @return A reference to the context. Keep its owner alive while using it. */
    [[nodiscard]] const TokenContext& context() const noexcept;

private:
    friend class TokenService;
    MachineTokenGrant(foundation::SecretString access, foundation::Duration expiresIn,
                      TokenContext context);
    foundation::SecretString m_access;
    foundation::Duration m_expiresIn{};
    TokenContext m_context;
};

/** @brief Issues, rotates, introspects and revokes opaque OAuth tokens. */
class TokenService final : public session::DelegatedAccessAuthenticator {
public:
    /**
     * Initialize the token service with the supplied dependencies.
     * @param repository Persistence interface used by the service. Keep the referenced object alive while in use.
     * @param clients Clients. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param key Key selected by the caller for this operation.
     * @param policy Rules governing this operation.
     */
    TokenService(TokenRepository& repository, client::ClientManager& clients,
                 const foundation::ClockSource& clock, TokenKey key, TokenPolicy policy);

    /**
     * Issue token data.
     * @param authorization Authorization.
     * @param senderConstraint Optional sender constraint.
     * @return @c TokenGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<TokenGrant>
    issue(const oauth::RedeemedAuthorization& authorization,
          std::optional<SenderConstraint> senderConstraint = std::nullopt);
    /**
     * @param clientId Identifier assigned to the registered client.
     * @param refreshToken Refresh token.
     * @param senderConstraint Optional sender constraint.
     * @return @c TokenGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<TokenGrant>
    refresh(const client::ClientId& clientId, const foundation::SecretString& refreshToken,
            std::optional<SenderConstraint> senderConstraint = std::nullopt);
    /** @brief Issues user tokens from an atomically consumed RFC 8628 device authorization.
     * @param authorization Authorization.
     * @param senderConstraint Optional sender constraint.
     * @return @c TokenGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<TokenGrant> issueDeviceAuthorization(
        const oauth::DeviceAuthorization& authorization,
        std::optional<SenderConstraint> senderConstraint = std::nullopt);
    /**
     * Issue client credentials.
     * @param service Service whose destinations are being addressed.
     * @param audience Intended recipient of the grant or token.
     * @param scopes Scope names participating in this operation.
     * @param senderConstraint Optional sender constraint.
     * @return @c MachineTokenGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<MachineTokenGrant> issueClientCredentials(
        const resource::ServiceIdentity& service, std::string audience,
        std::vector<std::string> scopes,
        std::optional<SenderConstraint> senderConstraint = std::nullopt);
    /** @brief Issues a down-scoped, access-only RFC 8693-style token exchange.
     * @param clientId Identifier assigned to the registered client.
     * @param subjectToken Subject token.
     * @param audience Intended recipient of the grant or token.
     * @param scopes Scope names participating in this operation.
     * @param senderConstraint Optional sender constraint.
     * @return @c MachineTokenGrant on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<MachineTokenGrant> issueTokenExchange(
        const client::ClientId& clientId, const foundation::SecretString& subjectToken,
        std::string audience, std::vector<std::string> scopes,
        std::optional<SenderConstraint> senderConstraint = std::nullopt);
    /**
     * @param accessToken Access token.
     * @return @c TokenClaims on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<TokenClaims>
    introspect(const foundation::SecretString& accessToken);
    /**
     * Revoke token data.
     * @param token Token presented for this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revoke(const foundation::SecretString& token);
    /** Revokes only a token issued to @p clientId; unknown/foreign tokens are a no-op.
     * @param clientId Identifier assigned to the registered client.
     * @param token Token presented for this operation.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status revokeForClient(
        const client::ClientId& clientId, const foundation::SecretString& token);
    /**
     * @param token Token presented for this operation.
     * @return @c DelegatedAccess on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<session::DelegatedAccess>
    authenticateDelegated(const foundation::SecretString& token) override;

private:
    [[nodiscard]] foundation::Result<TokenDigest>
    digest(const foundation::SecretString& token) const;
    [[nodiscard]] foundation::Result<TokenGrant>
    makeInitial(TokenContext context);
    [[nodiscard]] foundation::Result<TokenGrant>
    makeRotation(const RefreshTokenRecord& current);

    TokenRepository& m_repository;
    client::ClientManager& m_clients;
    const foundation::ClockSource& m_clock;
    TokenKey m_key;
    TokenPolicy m_policy;
};

}
