/*!
 * @file        src/oauth/http/sender.cppm
 * @brief       OAuth sender-constraint HTTP boundary.
 *
 * @details
 * Coordinates request-bound proof verification for delegated credentials.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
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
    SenderProofVerifier(DpopService& dpop, MtlsForwardingReplayStore& mtlsReplays,
                        const foundation::ClockSource& clock,
                        std::string publicOrigin,
                        std::optional<foundation::SecretString> mtlsForwardingKey);
    SenderProofVerifier(DpopService& dpop,const foundation::ClockSource& clock,
                        std::string publicOrigin,std::optional<foundation::SecretString> mtlsForwardingKey);

    /** @brief Returns a sender binding presented at an OAuth token endpoint, if any. */
    [[nodiscard]] foundation::Result<std::optional<token::SenderConstraint>>
    tokenEndpointConstraint(gateway::HttpRequest& request);

    /** @brief Verifies the sender binding carried by an OAuth token at a protocol endpoint. */
    [[nodiscard]] foundation::Status verifyTokenConstraint(
        gateway::HttpRequest& request,
        const token::SenderConstraint& constraint,
        const foundation::SecretString& accessToken,
        bool dpopAuthorizationScheme);

    [[nodiscard]] foundation::Status verify(
        gateway::HttpRequest& request,
        const session::DelegatedSenderConstraint& constraint,
        const foundation::SecretString& accessToken,
        bool dpopAuthorizationScheme) override;

    using ConsumeReplay=std::function<boost::asio::awaitable<foundation::Status>(
        session::DelegatedSenderConstraintKind,std::string,std::string,
        foundation::Instant,foundation::Instant)>;

    // Cryptographic preparation runs before suspension. The callback receives
    // only the verified replay key and time window, never a raw bearer.
    [[nodiscard]] boost::asio::awaitable<foundation::Status> verifyAsync(
        gateway::HttpRequest& request,const session::DelegatedSenderConstraint& constraint,
        const foundation::SecretString& accessToken,bool dpopAuthorizationScheme,
        ConsumeReplay consume);

    [[nodiscard]] boost::asio::awaitable<foundation::Result<std::optional<token::SenderConstraint>>>
    tokenEndpointConstraintAsync(gateway::HttpRequest& request,ConsumeReplay consume);

private:
    struct ReplayProof final {
        token::SenderConstraint binding;
        std::string identifier;
        foundation::Instant expiresAt,now,issuedAt;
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
