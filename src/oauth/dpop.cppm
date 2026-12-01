/*!
 * @file        src/oauth/dpop.cppm
 * @brief       Demonstration of Proof-of-Possession.
 *
 * @details
 * Defines OAuth sender-constrained proof validation and replay-related
 * vocabulary.
 *
 * @author      OpenProof contributors
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 OpenProof contributors.
 * @license     No project-wide license is declared in this repository.
 */

module;

#include <string_view>
#include <utility>

export module openproof.oauth:dpop;

import openproof.foundation;

export namespace openproof::oauth {

/** @brief Durable replay boundary for RFC 9449 DPoP proof identifiers. */
class DpopReplayStore {
public:
    DpopReplayStore(const DpopReplayStore&) = delete;
    DpopReplayStore& operator=(const DpopReplayStore&) = delete;
    virtual ~DpopReplayStore() = default;

    /** Atomically consumes one (JWK thumbprint, jti) proof tuple. */
    [[nodiscard]] virtual foundation::Status consumeDpopReplay(
        std::string_view jwkThumbprint, std::string_view jwtId,
        foundation::Instant expiresAt, foundation::Instant now) = 0;

protected:
    DpopReplayStore() = default;
};

/** @brief Durable replay boundary for authenticated mTLS forwarding assertions. */
class MtlsForwardingReplayStore {
public:
    MtlsForwardingReplayStore(const MtlsForwardingReplayStore&) = delete;
    MtlsForwardingReplayStore& operator=(const MtlsForwardingReplayStore&) = delete;
    virtual ~MtlsForwardingReplayStore() = default;

    [[nodiscard]] virtual foundation::Status consumeMtlsForwardingReplay(
        std::string_view certificateThumbprint, std::string_view nonce,
        foundation::Instant expiresAt, foundation::Instant now) = 0;

protected:
    MtlsForwardingReplayStore() = default;
};

/** @brief Temporal and replay policy for a cryptographically verified DPoP proof. */
class DpopService final {
public:
    DpopService(DpopReplayStore& replays, const foundation::ClockSource& clock,
                foundation::Duration proofLifetime);
    DpopService(const foundation::ClockSource& clock,foundation::Duration proofLifetime);

    /**
     * @brief Accepts one already-signature-verified proof and consumes its replay identifier.
     * @param jwkThumbprint RFC 7638 thumbprint of the proof key.
     * @param jwtId DPoP jti claim.
     * @param issuedAt DPoP iat claim.
     */
    [[nodiscard]] foundation::Status consume(
        std::string_view jwkThumbprint, std::string_view jwtId,
        foundation::Instant issuedAt);

    // Validate the already verified proof without performing storage I/O.
    // Returns (expiry, observation time) for a single atomic replay write.
    [[nodiscard]] foundation::Result<std::pair<foundation::Instant,foundation::Instant>>
    replayWindow(std::string_view jwkThumbprint,std::string_view jwtId,
        foundation::Instant issuedAt) const;

private:
    DpopReplayStore* m_replays{};
    const foundation::ClockSource* m_clock;
    foundation::Duration m_proofLifetime{};
};

}
