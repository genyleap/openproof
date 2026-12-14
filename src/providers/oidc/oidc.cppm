/*!
 * @file        src/providers/oidc/oidc.cppm
 * @brief       Upstream OpenID Connect provider.
 *
 * @details
 * Coordinates external OIDC authorization and proof exchange.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <chrono>
// GCC 16 named-module Asio TLS definition is owned by an ordinary TU.
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

export module openproof.provider.oidc;

import openproof.foundation;
import openproof.identity.provider;

export namespace openproof::provider::oidc {

/** @brief Client authentication used at the upstream token endpoint. */
enum class OidcClientAuthenticationMethod {
    ClientSecretPost,
    ClientSecretBasic,
};

/** @brief Browser response transport expected from the upstream authorization endpoint. */
enum class OidcAuthorizationResponseMode {
    Query,
    FormPost,
};

/** @brief Proof Key for Code Exchange policy for the upstream authorization code flow. */
enum class OidcPkceMode {
    S256,
    Disabled,
};

/** @brief Nonce binding policy for the upstream OpenID Connect flow. */
enum class OidcNonceMode {
    Required,
    Disabled,
};

/**
 * Builds a Sign in with Apple OAuth client secret using the required ES256 JWT.
 * The default lifetime is one hour because a fresh credential is generated for
 * every token exchange; callers may request a longer value within Apple's limit.
 * @param teamId Team ID.
 * @param clientId Identifier assigned to the registered client.
 * @param keyId Key ID.
 * @param privateKeyPem Private key pem.
 * @param now Reference time used for this decision.
 * @param lifetime Duration of the validity interval.
 * @return @c SecretString on success, or an error describing the failure.
 */
[[nodiscard]] foundation::Result<foundation::SecretString> makeAppleClientSecret(
    std::string teamId, std::string clientId, std::string keyId,
    foundation::SecretString privateKeyPem, foundation::Instant now,
    foundation::Duration lifetime = std::chrono::hours{1});

/** @brief Validated configuration for an external OpenID Connect authentication provider. */
class OidcProviderConfig final {
public:
    /**
     * Validate the inputs and construct the OIDC provider config.
     * @param providerId Identifier selecting the identity provider.
     * @param issuer Issuer.
     * @param clientId Identifier assigned to the registered client.
     * @param clientSecret Client secret.
     * @param callbackUri Callback URI.
     * @param scopes Scope names participating in this operation.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @param clientAuthentication Client authentication.
     * @param authorizationResponseMode Authorization response mode.
     * @param pkceMode PKCE mode.
     * @param nonceMode Nonce mode.
     * @param idTokenIssuer ID token issuer.
     * @return @c OidcProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<OidcProviderConfig> create(
        identity::provider::ProviderId providerId, std::string issuer,
        std::string clientId, foundation::SecretString clientSecret,
        std::string callbackUri, std::vector<std::string> scopes,
        foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime,
        OidcClientAuthenticationMethod clientAuthentication =
            OidcClientAuthenticationMethod::ClientSecretPost,
        OidcAuthorizationResponseMode authorizationResponseMode =
            OidcAuthorizationResponseMode::Query,
        OidcPkceMode pkceMode = OidcPkceMode::S256,
        OidcNonceMode nonceMode = OidcNonceMode::Required,
        std::string idTokenIssuer = {});

    /**
     * @param providerId Identifier selecting the identity provider.
     * @param issuer Issuer.
     * @param clientId Identifier assigned to the registered client.
     * @param teamId Team ID.
     * @param keyId Key ID.
     * @param privateKeyPem Private key pem.
     * @param callbackUri Callback URI.
     * @param scopes Scope names participating in this operation.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @return @c OidcProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<OidcProviderConfig> createApple(
        identity::provider::ProviderId providerId, std::string issuer,
        std::string clientId, std::string teamId, std::string keyId,
        foundation::SecretString privateKeyPem, std::string callbackUri,
        std::vector<std::string> scopes, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime);

    OidcProviderConfig(const OidcProviderConfig&) = delete;
    OidcProviderConfig& operator=(const OidcProviderConfig&) = delete;
    /** Transfer state from the source object. */
    OidcProviderConfig(OidcProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    OidcProviderConfig& operator=(OidcProviderConfig&&) noexcept = default;

    /** @return A reference to the provider ID. Keep its owner alive while using it. */
    [[nodiscard]] const identity::provider::ProviderId& providerId() const noexcept;
    /** @return A non-owning view of the issuer. Keep the backing storage valid. */
    [[nodiscard]] std::string_view issuer() const noexcept;
    /** @return A non-owning view of the client ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view clientId() const noexcept;
    /** @return A reference to the client secret. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& clientSecret() const noexcept;
    /**
     * Client secret at.
     * @param now Reference time used for this decision.
     * @return @c SecretString on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<foundation::SecretString>
    clientSecretAt(foundation::Instant now) const;
    /** @return A non-owning view of the callback URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view callbackUri() const noexcept;
    /** @return A reference to the scopes. Keep its owner alive while using it. */
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return Challenge lifetime associated with this OIDC provider config. */
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;
    /** @return Client authentication associated with this OIDC provider config. */
    [[nodiscard]] OidcClientAuthenticationMethod clientAuthentication() const noexcept;
    /** @return Authorization response mode associated with this OIDC provider config. */
    [[nodiscard]] OidcAuthorizationResponseMode authorizationResponseMode() const noexcept;
    /** @return PKCE mode associated with this OIDC provider config. */
    [[nodiscard]] OidcPkceMode pkceMode() const noexcept;
    /** @return Nonce mode associated with this OIDC provider config. */
    [[nodiscard]] OidcNonceMode nonceMode() const noexcept;
    /** @return A non-owning view of the ID token issuer. Keep the backing storage valid. */
    [[nodiscard]] std::string_view idTokenIssuer() const noexcept;

private:
    friend class OidcAuthenticationProvider;
    OidcProviderConfig(identity::provider::ProviderId providerId, std::string issuer,
                       std::string clientId, foundation::SecretString clientSecret,
                       std::string callbackUri, std::vector<std::string> scopes,
                       foundation::SecretString derivationKey,
                       foundation::Duration challengeLifetime,
                       OidcClientAuthenticationMethod clientAuthentication,
                       OidcAuthorizationResponseMode authorizationResponseMode,
                       OidcPkceMode pkceMode, OidcNonceMode nonceMode,
                       std::string idTokenIssuer);

    identity::provider::ProviderId m_providerId;
    std::string m_issuer;
    std::string m_idTokenIssuer;
    std::string m_clientId;
    foundation::SecretString m_clientSecret;
    bool m_dynamicAppleClientSecret{false};
    std::string m_appleTeamId;
    std::string m_appleKeyId;
    foundation::SecretString m_applePrivateKey;
    std::string m_callbackUri;
    std::vector<std::string> m_scopes;
    foundation::SecretString m_derivationKey;
    foundation::Duration m_challengeLifetime{};
    OidcClientAuthenticationMethod m_clientAuthentication{
        OidcClientAuthenticationMethod::ClientSecretPost};
    OidcAuthorizationResponseMode m_authorizationResponseMode{
        OidcAuthorizationResponseMode::Query};
    OidcPkceMode m_pkceMode{OidcPkceMode::S256};
    OidcNonceMode m_nonceMode{OidcNonceMode::Required};
};

/**
 * @brief Discovery-driven OIDC Authorization Code provider with configurable nonce and PKCE policies.
 *
 * Discovery metadata, token responses and JWKS are fetched over verified TLS. ID Tokens are
 * accepted only after RS256 signature, issuer, audience, expiry, issued-at and configured
 * nonce-binding checks.
 */
class OidcAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                           public identity::provider::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the OIDC authentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param caFile Ca file.
     */
    OidcAuthenticationProvider(OidcProviderConfig config,
                               const foundation::ClockSource& clock,
                               std::string caFile = {});
    /** Release the resources held by this OIDC authentication provider. */
    ~OidcAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    // Native asynchronous OIDC discovery/challenge and code-exchange/JWKS
    // verification. Own the request/response across all network suspensions.
    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;
    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @param response Response received for the current exchange.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationOutcome>>
    completeAuthenticationAsync(identity::provider::AuthenticationResponse response) override;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

} // namespace openproof::provider::oidc
