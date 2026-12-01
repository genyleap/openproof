/*!
 * @file        src/providers/oidc/oidc.cppm
 * @brief       Upstream OpenID Connect provider.
 *
 * @details
 * Coordinates external OIDC authorization and proof exchange.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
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
 */
[[nodiscard]] foundation::Result<foundation::SecretString> makeAppleClientSecret(
    std::string teamId, std::string clientId, std::string keyId,
    foundation::SecretString privateKeyPem, foundation::Instant now,
    foundation::Duration lifetime = std::chrono::hours{1});

/** @brief Validated configuration for an external OpenID Connect authentication provider. */
class OidcProviderConfig final {
public:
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

    [[nodiscard]] static foundation::Result<OidcProviderConfig> createApple(
        identity::provider::ProviderId providerId, std::string issuer,
        std::string clientId, std::string teamId, std::string keyId,
        foundation::SecretString privateKeyPem, std::string callbackUri,
        std::vector<std::string> scopes, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime);

    OidcProviderConfig(const OidcProviderConfig&) = delete;
    OidcProviderConfig& operator=(const OidcProviderConfig&) = delete;
    OidcProviderConfig(OidcProviderConfig&&) noexcept = default;
    OidcProviderConfig& operator=(OidcProviderConfig&&) noexcept = default;

    [[nodiscard]] const identity::provider::ProviderId& providerId() const noexcept;
    [[nodiscard]] std::string_view issuer() const noexcept;
    [[nodiscard]] std::string_view clientId() const noexcept;
    [[nodiscard]] const foundation::SecretString& clientSecret() const noexcept;
    [[nodiscard]] foundation::Result<foundation::SecretString>
    clientSecretAt(foundation::Instant now) const;
    [[nodiscard]] std::string_view callbackUri() const noexcept;
    [[nodiscard]] const std::vector<std::string>& scopes() const noexcept;
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;
    [[nodiscard]] OidcClientAuthenticationMethod clientAuthentication() const noexcept;
    [[nodiscard]] OidcAuthorizationResponseMode authorizationResponseMode() const noexcept;
    [[nodiscard]] OidcPkceMode pkceMode() const noexcept;
    [[nodiscard]] OidcNonceMode nonceMode() const noexcept;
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
    OidcAuthenticationProvider(OidcProviderConfig config,
                               const foundation::ClockSource& clock,
                               std::string caFile = {});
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
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationOutcome>>
    completeAuthenticationAsync(identity::provider::AuthenticationResponse response) override;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

} // namespace openproof::provider::oidc
