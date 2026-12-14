/*!
 * @file        src/providers/enterprise/enterprise.cppm
 * @brief       Enterprise authentication providers.
 *
 * @details
 * Declares enterprise proof verification for directory and SAML providers.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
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

export module openproof.provider.enterprise;

import openproof.foundation;
import openproof.identity.provider;

export namespace openproof::provider::enterprise {

/** @brief Validated LDAPS search-then-bind authentication configuration. */
class LdapProviderConfig final {
public:
    /**
     * Validate the inputs and construct the LDAP provider config.
     * @param uri URI.
     * @param baseDn Base dn.
     * @param usernameAttribute Username attribute.
     * @param subjectAttribute Subject attribute.
     * @param displayNameAttribute Display name attribute.
     * @param emailAttribute Email attribute.
     * @param serviceBindDn Service bind dn.
     * @param serviceBindPassword Service bind password.
     * @param derivationKey Derivation key.
     * @param caFile Ca file.
     * @param challengeLifetime Challenge lifetime.
     * @return @c LdapProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<LdapProviderConfig> create(
        std::string uri, std::string baseDn, std::string usernameAttribute,
        std::string subjectAttribute, std::string displayNameAttribute,
        std::string emailAttribute, std::string serviceBindDn,
        foundation::SecretString serviceBindPassword, foundation::SecretString derivationKey,
        std::string caFile, foundation::Duration challengeLifetime);

    /** @return A non-owning view of the URI. Keep the backing storage valid. */
    [[nodiscard]] std::string_view uri() const noexcept;
    /** @return A non-owning view of the base dn. Keep the backing storage valid. */
    [[nodiscard]] std::string_view baseDn() const noexcept;
    /** @return A non-owning view of the username attribute. Keep the backing storage valid. */
    [[nodiscard]] std::string_view usernameAttribute() const noexcept;
    /** @return A non-owning view of the subject attribute. Keep the backing storage valid. */
    [[nodiscard]] std::string_view subjectAttribute() const noexcept;
    /** @return A non-owning view of the display name attribute. Keep the backing storage valid. */
    [[nodiscard]] std::string_view displayNameAttribute() const noexcept;
    /** @return A non-owning view of the email attribute. Keep the backing storage valid. */
    [[nodiscard]] std::string_view emailAttribute() const noexcept;
    /** @return A non-owning view of the service bind dn. Keep the backing storage valid. */
    [[nodiscard]] std::string_view serviceBindDn() const noexcept;
    /** @return A reference to the service bind password. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& serviceBindPassword() const noexcept;
    /** @return A reference to the derivation key. Keep its owner alive while using it. */
    [[nodiscard]] const foundation::SecretString& derivationKey() const noexcept;
    /** @return A non-owning view of the ca file. Keep the backing storage valid. */
    [[nodiscard]] std::string_view caFile() const noexcept;
    /** @return Challenge lifetime associated with this LDAP provider config. */
    [[nodiscard]] foundation::Duration challengeLifetime() const noexcept;

    LdapProviderConfig(const LdapProviderConfig&) = delete;
    LdapProviderConfig& operator=(const LdapProviderConfig&) = delete;
    /** Transfer state from the source object. */
    LdapProviderConfig(LdapProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    LdapProviderConfig& operator=(LdapProviderConfig&&) noexcept = default;

private:
    friend class LdapAuthenticationProvider;
    LdapProviderConfig(std::string uri, std::string baseDn, std::string usernameAttribute,
                       std::string subjectAttribute, std::string displayNameAttribute,
                       std::string emailAttribute, std::string serviceBindDn,
                       foundation::SecretString serviceBindPassword, foundation::SecretString derivationKey,
                       std::string caFile, foundation::Duration challengeLifetime);

    std::string m_uri;
    std::string m_baseDn;
    std::string m_usernameAttribute;
    std::string m_subjectAttribute;
    std::string m_displayNameAttribute;
    std::string m_emailAttribute;
    std::string m_serviceBindDn;
    foundation::SecretString m_serviceBindPassword;
    foundation::SecretString m_derivationKey;
    std::string m_caFile;
    foundation::Duration m_challengeLifetime{};
};

/** @brief Enterprise LDAP authentication over certificate-verified LDAPS. */
class LdapAuthenticationProvider final : public identity::provider::AuthenticationProvider,
                                         public identity::provider::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the LDAP authentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    LdapAuthenticationProvider(LdapProviderConfig config,
                               const foundation::ClockSource& clock);
    /** Release the resources held by this LDAP authentication provider. */
    ~LdapAuthenticationProvider() override;

    /** Startup readiness of the prepared certificate trust store.
     * @return True when native trust configuration is ready.
     */
    [[nodiscard]] bool nativeTrustReady() const noexcept;
    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    // Native LDAPv3 bind/search on one Asio-managed certificate-pinned LDAPS
    // connection. The original ABI remains available only for compatibility.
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

/** @brief Validated SAML 2.0 Web Browser SSO service-provider configuration. */
class SamlProviderConfig final {
public:
    /**
     * Validate the inputs and construct the saml provider config.
     * @param spEntityId Sp entity ID.
     * @param assertionConsumerServiceUri Assertion consumer service URI.
     * @param idpEntityId Idp entity ID.
     * @param idpSsoUrl Idp sso URL.
     * @param idpCertificatePem Idp certificate pem.
     * @param derivationKey Derivation key.
     * @param challengeLifetime Challenge lifetime.
     * @param clockSkew Clock skew.
     * @return @c SamlProviderConfig on success, or an error describing the failure.
     */
    [[nodiscard]] static foundation::Result<SamlProviderConfig> create(
        std::string spEntityId, std::string assertionConsumerServiceUri,
        std::string idpEntityId, std::string idpSsoUrl,
        std::string idpCertificatePem, foundation::SecretString derivationKey,
        foundation::Duration challengeLifetime, foundation::Duration clockSkew);

    SamlProviderConfig(const SamlProviderConfig&) = delete;
    SamlProviderConfig& operator=(const SamlProviderConfig&) = delete;
    /** Transfer state from the source object. */
    SamlProviderConfig(SamlProviderConfig&&) noexcept = default;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    SamlProviderConfig& operator=(SamlProviderConfig&&) noexcept = default;

private:
    friend class SamlAuthenticationProvider;
    SamlProviderConfig(std::string spEntityId, std::string assertionConsumerServiceUri,
                       std::string idpEntityId, std::string idpSsoUrl,
                       std::string idpCertificatePem,
                       foundation::SecretString derivationKey,
                       foundation::Duration challengeLifetime,
                       foundation::Duration clockSkew);

    std::string m_spEntityId;
    std::string m_acsUri;
    std::string m_idpEntityId;
    std::string m_idpSsoUrl;
    std::string m_idpCertificatePem;
    foundation::SecretString m_derivationKey;
    foundation::Duration m_challengeLifetime{};
    foundation::Duration m_clockSkew{};
};

/** @brief SAML 2.0 Redirect/AuthnRequest + POST/XMLDSIG authentication provider. */
class SamlAuthenticationProvider final : public identity::provider::AuthenticationProvider,
    public identity::provider::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the saml authentication provider with the supplied dependencies.
     * @param config Configuration used to initialize this component.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     */
    SamlAuthenticationProvider(SamlProviderConfig config,
                               const foundation::ClockSource& clock);
    /** Release the resources held by this saml authentication provider. */
    ~SamlAuthenticationProvider() override;

    [[nodiscard]] identity::provider::ProviderId id() const override;
    [[nodiscard]] identity::provider::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] identity::provider::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationChallenge>
    beginAuthentication(const identity::provider::AuthenticationRequest& request) override;
    [[nodiscard]] foundation::Result<identity::provider::AuthenticationOutcome>
    completeAuthentication(const identity::provider::AuthenticationResponse& response) override;

    [[nodiscard]] identity::provider::RedirectProofKind redirectProofKind() const noexcept override
    { return identity::provider::RedirectProofKind::SamlAssertion; }
    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<identity::provider::AuthenticationChallenge>>
    beginAuthenticationAsync(identity::provider::AuthenticationRequest request) override;
    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @param response Response received for the current exchange.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<identity::provider::AuthenticationOutcome>>
    completeAuthenticationAsync(identity::provider::AuthenticationResponse response) override;

private:
    class Implementation;
    std::unique_ptr<Implementation> m_implementation;
};

} // namespace openproof::provider::enterprise
