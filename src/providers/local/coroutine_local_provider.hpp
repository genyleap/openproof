/*!
 * @file        src/providers/local/coroutine_local_provider.hpp
 * @brief       Native local authentication provider.
 *
 * @details
 * Connects first-party credential verification to asynchronous proof handling.
 *
 * @author      Kambiz Asadzadeh
 * @since       26 Nov 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

#pragma once
#include <boost/asio/awaitable.hpp>
#include <optional>
#include <string>

import openproof.foundation;
import openproof.identity.provider;
import openproof.provider.local;

namespace openproof::provider::local {

// Implementations must verify the full proof against a current credential
// generation. The trusted coordinator owns single-use challenge redemption.

/** Material supplied for local verification during authentication. */
struct LocalCredentialProof final {
    /** Verification for this local credential proof. */
    LocalVerification verification;
    /** Canonical owner for this local credential proof. */
    std::string canonicalOwner;
    /** Password generation for this local credential proof. */
    foundation::Instant passwordGeneration;
};

/** Asynchronous verification boundary for local credential proofs. */
class CoroutineLocalProofVerifier {
public:
    /** Release the resources held by this coroutine local proof verifier. */
    virtual ~CoroutineLocalProofVerifier() = default;
    /**
     * Verify asynchronously. Keep the receiver alive through completion.
     * @param subject Subject for which the operation is requested.
     * @param password Sensitive password material. Do not log or retain extra copies.
     * @param totp Optional TOTP.
     * @param recovery Optional recovery.
     * @param now Reference time used for this decision.
     * @return An awaitable yielding @c LocalCredentialProof or the operation error.
     */
    [[nodiscard]] virtual boost::asio::awaitable<foundation::Result<LocalCredentialProof>>
    verifyAsync(idp::ExternalSubject subject, foundation::SecretString password,
        std::optional<foundation::SecretString> totp,
        std::optional<foundation::SecretString> recovery, foundation::Instant now) = 0;
};

/** Coordinates native local authentication through the supplied verifier. */
class CoroutineLocalAuthenticationProvider final : public idp::AuthenticationProvider,
    public idp::CoroutineAuthenticationProvider {
public:
    /**
     * Initialize the coroutine local authentication provider with the supplied dependencies.
     * @param id Identifier of the coroutine local authentication provider.
     * @param verifier Verifier. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param lifetime Duration of the validity interval.
     */
    CoroutineLocalAuthenticationProvider(idp::ProviderId id, CoroutineLocalProofVerifier& verifier,
        const foundation::ClockSource& clock, foundation::Duration lifetime);
    [[nodiscard]] idp::ProviderId id() const override;
    [[nodiscard]] idp::InteractionModel interactionModel() const noexcept override;
    [[nodiscard]] idp::AssuranceLevel maximumClaimableAssurance() const noexcept override;
    /**
     * Start an authentication exchange with this provider.
     * @param request Request data supplied by the caller.
     * @return @c AuthenticationChallenge on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<idp::AuthenticationChallenge>
    beginAuthentication(const idp::AuthenticationRequest& request) override;
    /**
     * Resolve the provider response for an existing exchange.
     * @return @c AuthenticationOutcome on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<idp::AuthenticationOutcome>
    completeAuthentication(const idp::AuthenticationResponse&) override;
    /**
     * Begin authentication asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller.
     * @return An awaitable yielding @c AuthenticationChallenge or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<idp::AuthenticationChallenge>>
    beginAuthenticationAsync(idp::AuthenticationRequest request) override;
    /**
     * Complete authentication asynchronously. Keep the receiver alive through completion.
     * @param response Response received for the current exchange.
     * @return An awaitable yielding @c AuthenticationOutcome or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<idp::AuthenticationOutcome>>
    completeAuthenticationAsync(idp::AuthenticationResponse response) override;
private:
    idp::ProviderId m_id;
    CoroutineLocalProofVerifier& m_verifier;
    const foundation::ClockSource& m_clock;
    foundation::Duration m_lifetime;
};
}
