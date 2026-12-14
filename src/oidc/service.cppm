/*!
 * @file        src/oidc/service.cppm
 * @brief       OpenID Connect issuer service.
 *
 * @details
 * Coordinates identity-token issuance and issuer metadata.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <string>
#include <string_view>
#include <optional>
#include <vector>

export module openproof.oidc:service;

import openproof.client;
import openproof.foundation;
import openproof.identity.profile;
import openproof.identity.core;
import openproof.identity.provider;
import openproof.oauth;
import openproof.security;
import openproof.token;

export namespace openproof::oidc {

/** @brief Validated OpenID Provider issuer identifier. */
class Issuer final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    Issuer(const Issuer& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    Issuer(Issuer&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    Issuer& operator=(const Issuer& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    Issuer& operator=(Issuer&& other);
    /** Release the resources held by this issuer. */
    ~Issuer();

    /**
     * Validate the inputs and construct the issuer.
     * @param value Input for issuer.
     * @return @c Issuer on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<Issuer> create(std::string value);
    /** @return A non-owning view of the value. Keep the backing storage valid. */
    [[nodiscard]] std::string_view value() const noexcept;
private:
    explicit Issuer(std::string value);
    std::string m_value;
};

/** Issuer settings and lifetime bounds for OpenID Connect. */
class OidcPolicy final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    OidcPolicy(const OidcPolicy& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    OidcPolicy(OidcPolicy&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    OidcPolicy& operator=(const OidcPolicy& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    OidcPolicy& operator=(OidcPolicy&& other);
    /** Release the resources held by this OIDC policy. */
    ~OidcPolicy();

    /**
     * Validate the inputs and construct the OIDC policy.
     * @param idTokenLifetime ID token lifetime.
     * @return @c OidcPolicy on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<OidcPolicy>
    create(foundation::Duration idTokenLifetime);
    /** @return ID token lifetime associated with this OIDC policy. */
    [[nodiscard]] foundation::Duration idTokenLifetime() const noexcept;
private:
    explicit OidcPolicy(foundation::Duration idTokenLifetime);
    foundation::Duration m_idTokenLifetime{};
};

/** Public verification-only RSA or ML-DSA-65 key retained during a signing-key overlap. */
class PublishedVerificationJwk final {
public:
    /**
     * Copy the source state.
     * @param other Source object for this operation. Keep the referenced object alive while in use.
     */
    PublishedVerificationJwk(const PublishedVerificationJwk& other);
    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    PublishedVerificationJwk(PublishedVerificationJwk&& other);
    /**
     * Copy the source state into this instance.
     * @param other Source object for this operation.
     * @return Reference to the updated object.
     */
    PublishedVerificationJwk& operator=(const PublishedVerificationJwk& other);
    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    PublishedVerificationJwk& operator=(PublishedVerificationJwk&& other);
    /** Release the resources held by this published verification JWK. */
    ~PublishedVerificationJwk();

    /**
     * Validate the inputs and construct the published verification JWK.
     * @param publicKeyPem Public key pem. Borrows the underlying storage.
     * @param keyId Key ID.
     * @return @c PublishedVerificationJwk on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<PublishedVerificationJwk>
    create(std::string_view publicKeyPem, std::string keyId);
private:
    friend class OpenIdProvider;
    explicit PublishedVerificationJwk(std::string json, std::string keyId);
    std::string m_json;
    std::string m_keyId;
};

/** @brief OIDC Core service for discovery, JWKS, ID Token and UserInfo. */
class OpenIdProvider final {
public:
    /**
     * Initialize the open ID provider with the supplied dependencies.
     * @param issuer Issuer.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param signer Signer.
     * @param profiles Profiles. Keep the referenced object alive while in use.
     * @param policy Rules governing this operation.
     * @param publishedVerificationJwks Published verification jwks.
     */
    OpenIdProvider(Issuer issuer, const foundation::ClockSource& clock,
                   security::RsaSha256Signer signer,
                   identity::profile::IdentityProfileRepository& profiles,
                   OidcPolicy policy,
                   std::vector<PublishedVerificationJwk> publishedVerificationJwks = {});
    /**
     * Initialize the open ID provider with the supplied dependencies.
     * @param issuer Issuer.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param signer Signer.
     * @param policy Rules governing this operation.
     * @param publishedVerificationJwks Published verification jwks.
     */
    OpenIdProvider(Issuer issuer,const foundation::ClockSource& clock,
                   security::RsaSha256Signer signer,OidcPolicy policy,
                   std::vector<PublishedVerificationJwk> publishedVerificationJwks = {});

    /** Configure once before publishing the provider to request handlers.
     * @param signer Signer.
     * @param clients Clients.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status enablePqc(
        security::MlDsa65Signer signer, std::vector<std::string> clients);
    /** @return Discovery document associated with this open ID provider. */
    [[nodiscard]] std::string discoveryDocument() const;
    /** @return The resulting string on success, or an error. */
    [[nodiscard]] foundation::Result<std::string> jwksDocument() const;
    /**
     * Issue ID token.
     * @param authorization Authorization.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string>
    issueIdToken(const oauth::RedeemedAuthorization& authorization) const;
    /** Trusted native exchange only: sign validated, locked code state.
     * The transaction must not release the signed token before committing
     * code consumption and initial token family insertion.
     * @param authorization Authorization.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string>
    issueIdTokenForNativeExchange(const oauth::AuthorizationCode& authorization) const;
    /** @brief Signs a JARM authorization response for one OAuth client.
     * @param clientId Identifier assigned to the registered client.
     * @param code Optional code. Borrows the underlying storage.
     * @param state State associated with the current exchange. Borrows the underlying storage.
     * @param error Optional error. Borrows the underlying storage.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string> issueAuthorizationResponse(
        const client::ClientId& clientId, std::optional<std::string_view> code,
        std::optional<std::string_view> state,
        std::optional<std::string_view> error = std::nullopt) const;
    /**
     * @param claims Claims.
     * @return The resulting string on success, or an error.
     */
    [[nodiscard]] foundation::Result<std::string>
    userInfo(const token::TokenClaims& claims) const;
    /** @return A non-owning view of the issuer. Keep the backing storage valid. */
    [[nodiscard]] std::string_view issuer() const noexcept;

private:
    [[nodiscard]] foundation::Result<std::string> signIdToken(
        const client::ClientId& client, const identity::core::IdentityId& identity,
        const std::vector<client::Scope>& scopes,
        const std::optional<std::string>& nonce,
        identity::provider::AssuranceLevel assurance,
        const identity::provider::AuthenticationStrength& strength,
        foundation::Instant authenticatedAt) const;
    Issuer m_issuer;
    const foundation::ClockSource* m_clock;
    security::RsaSha256Signer m_signer;
    std::optional<security::MlDsa65Signer> m_pqcSigner;
    std::vector<std::string> m_pqcClients;
    std::vector<PublishedVerificationJwk> m_publishedVerificationJwks;
    identity::profile::IdentityProfileRepository* m_profiles{};
    OidcPolicy m_policy;
};

}
