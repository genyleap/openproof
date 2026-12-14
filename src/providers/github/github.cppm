/*!
 * @file        src/providers/github/github.cppm
 * @brief       GitHub authentication provider.
 *
 * @details
 * Coordinates GitHub OAuth proof exchange and external account claims.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
// GCC 16 named-module Asio TSS must be explicitly anchored in an ordinary TU.
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <string>
#include <string_view>

export module openproof.provider.github;

import openproof.foundation;
import openproof.identity.provider;

export namespace openproof::provider::github {

/** @brief Validated GitHub OAuth browser-login configuration. */
class GitHubProviderConfig final {
public:
    /**
     * Validate the inputs and construct the git hub provider config.
     * @param clientId Identifier assigned to the registered client.
     * @param clientSecret Client secret.
     * @param callbackUri Callback URI.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @return @c GitHubProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<GitHubProviderConfig> create(
        std::string clientId, foundation::SecretString clientSecret,
        std::string callbackUri, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime);

    GitHubProviderConfig(const GitHubProviderConfig&) = delete;
    GitHubProviderConfig& operator=(const GitHubProviderConfig&) = delete;
    /** Transfer state from the source object. */
    GitHubProviderConfig(GitHubProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    GitHubProviderConfig& operator=(GitHubProviderConfig&&) noexcept = default;

    /** @return A non-owning view of the client ID. Keep the backing storage valid. */
    [[nodiscard]] std::string_view clientId() const noexcept;
    /** @return A reference to the client secret. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& clientSecret() const noexcept;
    /** @return A non-owning view of the callback URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view callbackUri() const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return Challenge lifetime associated with this git hub provider config. */
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;

private:
    GitHubProviderConfig(std::string clientId, foundation::SecretString clientSecret,
                         std::string callbackUri, foundation::SecretString derivationKey,
                         foundation::Duration challengeLifetime);

    std::string m_clientId;
    foundation::SecretString m_clientSecret;
    std::string m_callbackUri;
    foundation::SecretString m_derivationKey;
    foundation::Duration m_challengeLifetime{};
};

/** @brief GitHub OAuth Authorization Code + PKCE identity provider. */
class GitHubAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                            public identity::provider::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the git hub authentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param caFile Ca file.
     */
    GitHubAuthenticationProvider(GitHubProviderConfig config,
                                 const foundation::ClockSource& clock,
                                 std::string caFile = {});
    /** Release the resources held by this git hub authentication provider. */
    ~GitHubAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;

    /** Native nonblocking GitHub OAuth code exchange and identity lookup.
     * Owns the callback across every await; callers must separately enforce
     * the authentication transaction's single-use and expiry constraints.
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

} // namespace openproof::provider::github
