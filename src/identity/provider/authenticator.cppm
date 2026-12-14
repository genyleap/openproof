/*!
 * @file        src/identity/provider/authenticator.cppm
 * @brief       Authentication provider interface.
 *
 * @details
 * Defines provider proof challenges, responses and verification capabilities.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <memory>
// Pin Asio's thread-context TLS symbol to the ordinary non-module TU.
// Otherwise exporting awaitable from this GCC16 BMI duplicates a strong
// call_stack::top_ definition in consumers of the provider SPI.
#include <boost/asio/detail/call_stack.hpp>
#include "../../gateway/asio_thread_context_extern.hpp"
#include <boost/asio/awaitable.hpp>
#include <string>
#include <string_view>

export module openproof.identity.provider:authenticator;

import openproof.foundation;

import :assurance;
import :outcome;

export namespace openproof::identity::provider {

/**
 * @brief How a provider interacts with the subject, independent of protocol.
 *
 * This enumeration deliberately names *interaction shapes*, not protocols. An
 * earlier revision enumerated `Oidc`, `Wallet`, `Farcaster`, `Ens`, `Telecom`
 * and so on, which meant adding a provider required editing this file -- the
 * exact coupling the SPI exists to prevent. Protocol identity belongs to
 * @c ProviderId, which is an opaque string and needs no change here.
 *
 * The set is closed because it describes the orchestration the caller must
 * perform, and a caller can only implement the shapes it knows about. Each
 * value tells the caller what to do next and nothing about which protocol is
 * behind it:
 *
 *  - @c Redirect          send the subject elsewhere and await a callback
 *                         (OIDC, OAuth 2.0, enterprise SAML)
 *  - @c ChallengeResponse issue a challenge, receive a signed or computed answer
 *                         (WebAuthn, wallet signatures, TOTP)
 *  - @c OutOfBand         deliver over a separate channel and await confirmation
 *                         (email link, SMS code, USSD session, push approval)
 *  - @c Assertion         accept and verify an assertion minted elsewhere
 *                         (service tokens, mTLS, pre-issued proofs)
 *  - @c Delegated         an operator or external authority vouches after an
 *                         offline process (in-person verification, KYC)
 */
enum class InteractionModel {
    Redirect,
    ChallengeResponse,
    OutOfBand,
    Assertion,
    Delegated,
};

/** @brief Returns the stable wire name of @p model, for example "redirect".
 * @param model Model.
 * @return A non-owning view of the interaction model name. Keep the backing storage valid.
 */
[[nodiscard]] std::string_view interactionModelName(InteractionModel model) noexcept;

/** @brief Tag for the identifier of an in-flight authentication challenge. */
struct ChallengeIdTag {};

/** @brief Identifies one in-flight challenge. Single-use and server-issued. */
using ChallengeId = foundation::StrongId<ChallengeIdTag>;

/**
 * @brief Context describing the caller, used for risk evaluation and audit.
 *
 * Every field is attacker-controlled and must be treated as untrusted input. It
 * informs risk scoring; it never authenticates anyone.
 */
class ClientContext final {
public:
    /** Construct the client context in its initial state. */
    ClientContext() = default;

    /**
     * Set remote address.
     * @param value Input for set remote address.
     */
    void setRemoteAddress(std::string value);
    /**
     * Set user agent.
     * @param value Input for set user agent.
     */
    void setUserAgent(std::string value);

    /** @return A non-owning view of the remote address. Keep the backing storage valid. */
    [[nodiscard]] std::string_view remoteAddress() const noexcept;
    /** @return A non-owning view of the user agent. Keep the backing storage valid. */
    [[nodiscard]] std::string_view userAgent() const noexcept;

private:
    std::string m_remoteAddress;
    std::string m_userAgent;
};

/**
 * @brief A request to begin authentication with a provider.
 */
class AuthenticationRequest final {
public:
    /**
     * Construct the authentication request from the supplied values.
     * @param provider Identity provider involved in this exchange.
     * @param client Client context associated with the request.
     */
    AuthenticationRequest(ProviderId provider, ClientContext client);

    /** @return A reference to the provider. Keep its owner alive while using it. */
    [[nodiscard]] const ProviderId& provider() const noexcept;
    /** @return A reference to the client. Keep its owner alive while using it. */
    [[nodiscard]] const ClientContext& client() const noexcept;

    /** @brief The minimum assurance the caller needs, when it has a requirement.
     * @return A reference to the requested assurance. Keep its owner alive while using it.
     */
    [[nodiscard]] const std::optional<AssuranceLevel>& requestedAssurance() const noexcept;
    /**
     * Set requested assurance.
     * @param level Level to evaluate or represent.
     */
    void setRequestedAssurance(AssuranceLevel level);

    /**
     * @brief Provider-specific inputs, such as a redirect URI or a wallet address.
     *
     * Untrusted. A provider must validate every parameter it consumes; in
     * particular a redirect target must be checked against a registered
     * allow-list, never merely reflected.
     * @return A reference to the parameters. Keep its owner alive while using it.
     */
    [[nodiscard]] const AttributeMap& parameters() const noexcept;
    /**
     * @param key Key selected by the caller for this operation.
     * @param value Input for set parameter.
     */
    void setParameter(std::string key, std::string value);

private:
    ProviderId m_provider;
    ClientContext m_client;
    std::optional<AssuranceLevel> m_requestedAssurance;
    AttributeMap m_parameters;
};

/**
 * @brief A challenge issued to the client, to be answered to complete authentication.
 *
 * One shape covers every protocol the platform must support: an OIDC
 * authorization URL with state and nonce, a WebAuthn challenge, a wallet nonce
 * bound to a domain and chain, a magic-link token, a USSD session reference.
 *
 * Two properties are mandatory for every provider and are represented here
 * rather than left to each implementation: a challenge expires, and it is
 * identified by a server-issued single-use identifier. Together they close the
 * replay and stale-challenge paths that this class of protocol is prone to.
 */
class AuthenticationChallenge final {
public:
    /**
     * Construct the authentication challenge from the supplied values.
     * @param id Identifier of the authentication challenge.
     * @param expiresAt Time at which the record ceases to be valid.
     */
    AuthenticationChallenge(ChallengeId id, foundation::Instant expiresAt);

    /** @return A reference to the ID. Keep its owner alive while using it. */
    [[nodiscard]] const ChallengeId& id() const noexcept;
    /** @return Instant at which validity ends. */
    [[nodiscard]] foundation::Instant expiresAt() const noexcept;

    /** @brief Returns whether the challenge is expired at @p now.
     * @param now Reference time used for this decision.
     * @return True when the supplied time has reached the expiry boundary.
     */
    [[nodiscard]] bool isExpiredAt(foundation::Instant now) const noexcept;

    /** @brief Provider-specific data the client needs, such as a URL or a nonce.
     * @return A reference to the parameters. Keep its owner alive while using it.
     */
    [[nodiscard]] const AttributeMap& parameters() const noexcept;
    /**
     * @param key Key selected by the caller for this operation.
     * @param value Input for set parameter.
     */
    void setParameter(std::string key, std::string value);

private:
    ChallengeId m_id;
    foundation::Instant m_expiresAt;
    AttributeMap m_parameters;
};

/**
 * @brief The client's answer to a challenge.
 */
class AuthenticationResponse final {
public:
    /**
     * Construct the authentication response from the supplied values.
     * @param challengeId Challenge ID.
     * @param client Client context associated with the request.
     */
    AuthenticationResponse(ChallengeId challengeId, ClientContext client);

    AuthenticationResponse(const AuthenticationResponse&) = delete;
    AuthenticationResponse& operator=(const AuthenticationResponse&) = delete;
    /** Transfer state from the source object. */
    AuthenticationResponse(AuthenticationResponse&&) noexcept;
    /**
     * Replace the current state by move assignment.
     * @return Reference to the updated object.
     */
    AuthenticationResponse& operator=(AuthenticationResponse&&) noexcept;
    /** Release the resources held by this authentication response. */
    ~AuthenticationResponse();

    /** @return A reference to the challenge ID. Keep its owner alive while using it. */
    [[nodiscard]] const ChallengeId& challengeId() const noexcept;
    /** @return A reference to the client. Keep its owner alive while using it. */
    [[nodiscard]] const ClientContext& client() const noexcept;

    /**
     * @brief Provider-specific response data: an authorization code, a signature,
     *        an assertion, a one-time code.
     *
     * Entirely untrusted until the provider has verified it.
     * @return A reference to the parameters. Keep its owner alive while using it.
     */
    [[nodiscard]] const SecretAttributeMap& parameters() const noexcept;
    /**
     * @param key Key selected by the caller for this operation.
     * @param value Input @c CredentialValue.
     */
    void setParameter(std::string key, CredentialValue value);

private:
    class Storage;

    ChallengeId m_challengeId;
    ClientContext m_client;
    std::unique_ptr<Storage> m_storage;
};

/**
 * @brief The extension point every authentication method implements.
 *
 * This is the architectural boundary of the platform. The identity core depends
 * on this interface and on nothing below it, so Google, Apple, GitHub, a
 * passkey, an Ethereum wallet, ENS, Farcaster, LDAP, SAML, a telecom operator,
 * a smart card, an in-person verification desk and a protocol invented after
 * this code was written are all additions rather than modifications.
 *
 * Implementations must uphold these obligations, none of which the core can
 * check on their behalf:
 *
 *  - Prove, do not assume. A client-supplied identifier -- a wallet address, an
 *    email, a username -- is an assertion until cryptographically or
 *    protocol-verified.
 *  - Bind every challenge to a single-use, server-issued nonce, and reject a
 *    reused or expired one.
 *  - Validate issuer, audience, signature and expiry where the protocol has
 *    them, and bind to the origin or domain where the protocol allows it.
 *  - Populate VerifiedClaims only with claims actually verified.
 *  - Record audit-grade, credential-free evidence.
 *  - Never accept, store, log or transmit a private key.
 *
 * @note Implementations must be safe to call concurrently: the registry hands
 *       the same instance to every request thread.
 */
class AuthenticationProvider {
public:
    AuthenticationProvider(const AuthenticationProvider&) = delete;
    AuthenticationProvider& operator=(const AuthenticationProvider&) = delete;
    AuthenticationProvider(AuthenticationProvider&&) = delete;
    AuthenticationProvider& operator=(AuthenticationProvider&&) = delete;

    /** Release the resources held by this authentication provider. */
    virtual ~AuthenticationProvider() = default;

    /** @brief The provider's stable identifier, unique within the registry.
     * @return ID associated with this authentication provider.
     */
    [[nodiscard]] virtual ProviderId id() const = 0;

    /**
     * @brief How this provider interacts with the subject.
     *
     * Tells the caller what orchestration to perform. It deliberately does not
     * identify the protocol; @ref id() does that, and the identity core never
     * branches on either.
     * @return Interaction pattern expected by this provider.
     */
    [[nodiscard]] virtual InteractionModel interactionModel() const noexcept = 0;

    /**
     * @brief The highest assurance this provider may ever claim.
     *
     * Declared by the provider and constrained by policy. It exists so that a
     * misconfigured or compromised provider cannot assert an arbitrarily high
     * level for an exchange that did not justify it.
     * @return Highest assurance level this provider may assert.
     */
    [[nodiscard]] virtual AssuranceLevel maximumClaimableAssurance() const noexcept = 0;

    /** @brief Issues a challenge for @p request.
     * @param request Request data supplied by the caller.
     * @return @c AuthenticationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<AuthenticationChallenge>
    beginAuthentication(const AuthenticationRequest& request) = 0;

    /**
     * @brief Verifies @p response and produces a normalized outcome.
     *
     * Must fail rather than return a partially verified outcome. A failure here
     * is a denied authentication, never a downgraded one.
     * @param response Response received for the current exchange.
     * @return @c AuthenticationOutcome on success, or an error describing the failure.
     */
    [[nodiscard]] virtual foundation::Result<AuthenticationOutcome>
    completeAuthentication(const AuthenticationResponse& response) = 0;

protected:
    /** Construct the authentication provider in its initial state. */
    AuthenticationProvider() = default;
};

/** Selects the redirect proof kind used by provider. */
enum class RedirectProofKind { AuthorizationCode, OAuth1, SamlAssertion };

/**
 * @brief Provider-neutral optional capability for asynchronous verification.
 *
 * A provider implements this alongside AuthenticationProvider when its
 * challenge issuance or proof verification can suspend on network I/O.
 * The trusted coordinator, not an HTTP handler, owns transaction redemption,
 * binding checks, assurance caps and canonical identity resolution. A provider
 * that does not implement this capability must never be invoked synchronously
 * on a coroutine reactor as an implicit fallback.
 *
 * Requests are move-only values: an implementation owns the entire callback
 * and credentials for the lifetime of any suspension.
 */
class CoroutineAuthenticationProvider {
public:
    CoroutineAuthenticationProvider(const CoroutineAuthenticationProvider&) = delete;
    CoroutineAuthenticationProvider& operator=(const CoroutineAuthenticationProvider&) = delete;
    /** Release the resources held by this coroutine authentication provider. */
    virtual ~CoroutineAuthenticationProvider() = default;

    /** Native redirect providers declare the proof family they verify.
     * Non-redirect providers do not use this capability.
     * @return Redirect proof kind associated with this coroutine authentication provider.
     */
    [[nodiscard]] virtual RedirectProofKind redirectProofKind() const noexcept
    { return RedirectProofKind::AuthorizationCode; }

    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<AuthenticationChallenge>>
    beginAuthenticationAsync(AuthenticationRequest request) = 0;

    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @param response Response received for the current exchange.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<AuthenticationOutcome>>
    completeAuthenticationAsync(AuthenticationResponse response) = 0;

protected:
    /** Construct the coroutine authentication provider in its initial state. */
    CoroutineAuthenticationProvider() = default;
};

}
