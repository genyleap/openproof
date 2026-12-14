/*!
 * @file        src/providers/x/x.cppm
 * @brief       X authentication provider.
 *
 * @details
 * Coordinates OAuth proof exchange and external X account claims.
 *
 * @author      Kambiz Asadzadeh
 * @since       20 Sep 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <memory>
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <string>
#include <string_view>

export module openproof.provider.x;

import openproof.foundation;
import openproof.identity.provider;

export namespace openproof::provider::x {

/** @brief Validated X OAuth 1.0a three-legged browser-login configuration. */
class XProviderConfig final {
public:
    /**
     * Validate the inputs and construct the xprovider config.
     * @param apiKey API key.
     * @param apiSecret API secret.
     * @param callbackUri Callback URI.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @return @c XProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<XProviderConfig> create(
        std::string apiKey, foundation::SecretString apiSecret,
        std::string callbackUri, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime);

    XProviderConfig(const XProviderConfig&) = delete;
    XProviderConfig& operator=(const XProviderConfig&) = delete;
    /** Transfer state from the source object. */
    XProviderConfig(XProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    XProviderConfig& operator=(XProviderConfig&&) noexcept = default;

    /** @return A non-owning view of the API key. Keep the backing storage valid. */
    [[nodiscard]] std::string_view apiKey() const noexcept;
    /** @return A reference to the API secret. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& apiSecret() const noexcept;
    /** @return A non-owning view of the callback URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view callbackUri() const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return Challenge lifetime associated with this xprovider config. */
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;

private:
    XProviderConfig(std::string apiKey, foundation::SecretString apiSecret,
                    std::string callbackUri, foundation::SecretString derivationKey,
                    foundation::Duration challengeLifetime);

    std::string m_apiKey;
    foundation::SecretString m_apiSecret;
    std::string m_callbackUri;
    foundation::SecretString m_derivationKey;
    foundation::Duration m_challengeLifetime{};
};

/**
 * @brief X OAuth 1.0a three-legged identity provider.
 *
 * The provider intentionally stops at oauth/access_token. That response itself
 * supplies the stable X user id and screen name, so OpenProof does not call a
 * profile/user lookup endpoint just to establish identity.
 */
class XAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                        public identity::provider::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the xauthentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param caFile Ca file.
     */
    XAuthenticationProvider(XProviderConfig config,
                            const foundation::ClockSource& clock,
                            std::string caFile = {});
    /** Release the resources held by this xauthentication provider. */
    ~XAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    [[nodiscard]] identity::provider::RedirectProofKind redirectProofKind() const noexcept override
    { return identity::provider::RedirectProofKind::OAuth1; }

    /** Nonblocking OAuth 1.0a request-token exchange; owns request across awaits.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<
        foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;

    /** Nonblocking OAuth 1.0a access-token completion with sealed challenge binding.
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

} // namespace openproof::provider::x
