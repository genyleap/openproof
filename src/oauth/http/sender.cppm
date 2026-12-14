/*!
 * @file        src/oauth/http/sender.cppm
 * @brief       OAuth sender-constraint HTTP boundary.
 *
 * @details
 * Coordinates request-bound proof verification for delegated credentials.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <optional>
#include <functional>
#include <boost/asio/awaitable.hpp>
#include <string>

export module openproof.oauth.http.sender;

import openproof.foundation;
import openproof.gateway;
import openproof.oauth;
import openproof.session;
import openproof.token;

export namespace openproof::oauth::http {

/**
 * @brief Verifies RFC 9449 DPoP proofs and authenticated mTLS certificate forwarding.
 *
 * mTLS forwarding is accepted only when an ingress assertion is HMAC-authenticated,
 * request-bound, time-bounded, and replay-protected. A raw client-certificate header
 * is never trusted.
 */
class SenderProofVerifier final : public gateway::SenderConstraintVerifier {
public:
    /**
     * Initialize the sender proof verifier with the supplied dependencies.
     * @param dpop DPoP. Keep the referenced object alive while in use.
     * @param mtlsReplays Mtls replays. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param publicOrigin Public origin.
     * @param mtlsForwardingKey Optional mtls forwarding key.
     */
    SenderProofVerifier(DpopService& dpop, MtlsForwardingReplayStore& mtlsReplays,
                        const foundation::ClockSource& clock,
                        std::string publicOrigin,
                        std::optional<foundation::SecretString> mtlsForwardingKey);
    /**
     * Initialize the sender proof verifier with the supplied dependencies.
     * @param dpop DPoP. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param publicOrigin Public origin.
     * @param mtlsForwardingKey Optional mtls forwarding key.
     */
    SenderProofVerifier(DpopService& dpop,const foundation::ClockSource& clock,
                        std::string publicOrigin,std::optional<foundation::SecretString> mtlsForwardingKey);

    /** @brief Returns a sender binding presented at an OAuth token endpoint, if any.
     * @param request Request data supplied by the caller.
     * @return An optional match on success, or an error if the operation failed.
     */
    [[nodiscard]] foundation::Result<std::optional<token::SenderConstraint>>
    tokenEndpointConstraint(gateway::HttpRequest& request);

    /** @brief Verifies the sender binding carried by an OAuth token at a protocol endpoint.
     * @param request Request data supplied by the caller.
     * @param constraint Constraint.
     * @param accessToken Access token.
     * @param dpopAuthorizationScheme DPoP authorization scheme.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status verifyTokenConstraint(
        gateway::HttpRequest& request,
        const token::SenderConstraint& constraint,
        const foundation::SecretString& accessToken,
        bool dpopAuthorizationScheme);

    /**
     * Verify sender proof verifier data.
     * @param request Request data supplied by the caller.
     * @param constraint Constraint.
     * @param accessToken Access token.
     * @param dpopAuthorizationScheme DPoP authorization scheme.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status verify(
        gateway::HttpRequest& request,
        const session::DelegatedSenderConstraint& constraint,
        const foundation::SecretString& accessToken,
        bool dpopAuthorizationScheme) override;

    /** Callback for consume replay operations. Keep captured dependencies alive through completion. */
    using ConsumeReplay=std::function<boost::asio::awaitable<foundation::Status>(
        session::DelegatedSenderConstraintKind,std::string,std::string,
        foundation::Instant,foundation::Instant)>;

    // Cryptographic preparation runs before suspension. The callback receives
    // only the verified replay key and time window, never a raw bearer.
    /**
     * Verify asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller. Keep this reference valid through completion.
     * @param constraint Constraint. Keep this reference valid through completion.
     * @param accessToken Access token. Keep this reference valid through completion.
     * @param dpopAuthorizationScheme DPoP authorization scheme.
     * @param consume Consume.
     * @return An awaitable yielding success or the operation error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Status> verifyAsync(
        gateway::HttpRequest& request,const session::DelegatedSenderConstraint& constraint,
        const foundation::SecretString& accessToken,bool dpopAuthorizationScheme,
        ConsumeReplay consume);

    /**
     * Token endpoint constraint asynchronously. Keep the receiver alive through completion.
     * @param request Request data supplied by the caller. Keep this reference valid through completion.
     * @param consume Consume.
     * @return An awaitable yielding an optional match or a lookup error.
     */
    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<token::SenderConstraint>>>
    tokenEndpointConstraintAsync(gateway::HttpRequest& request,ConsumeReplay consume);

private:
    /** Evidence used to distinguish a new presentation from a repeated one. */
    struct ReplayProof final {
        /** Binding for this replay proof. */
        token::SenderConstraint binding;
        /** Identifier for this replay proof. */
        std::string identifier;
        foundation::Instant expiresAt, ///< End of the validity interval.
                            now, ///< Reference time used to check the presentation.
                            issuedAt; ///< Issuance timestamp.
    };
    [[nodiscard]] foundation::Result<ReplayProof> prepareDpop(
        gateway::HttpRequest& request,const foundation::SecretString* accessToken);
    [[nodiscard]] foundation::Result<ReplayProof> prepareMtlsForwarding(
        gateway::HttpRequest& request);
    [[nodiscard]] static boost::asio::awaitable<foundation::Status>
    consumePreparedAsync(foundation::Result<ReplayProof> proof,ConsumeReplay consume);
    [[nodiscard]] static boost::asio::awaitable<foundation::Result<std::optional<token::SenderConstraint>>>
    consumeTokenProofAsync(foundation::Result<std::optional<ReplayProof>> proof,ConsumeReplay consume);
    [[nodiscard]] foundation::Result<token::SenderConstraint> verifyDpop(
        gateway::HttpRequest& request,
        const foundation::SecretString* accessToken = nullptr);
    [[nodiscard]] foundation::Result<token::SenderConstraint> verifyMtlsForwarding(
        gateway::HttpRequest& request);
    [[nodiscard]] std::string expectedHtu(const gateway::HttpRequest& request) const;

    DpopService* m_dpop;
    MtlsForwardingReplayStore* m_mtlsReplays{};
    const foundation::ClockSource* m_clock;
    std::string m_publicOrigin;
    std::optional<foundation::SecretString> m_mtlsForwardingKey;
};

}
