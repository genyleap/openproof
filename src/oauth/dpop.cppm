/*!
 * @file        src/oauth/dpop.cppm
 * @brief       Demonstration of Proof-of-Possession.
 *
 * @details
 * Defines OAuth sender-constrained proof validation and replay-related
 * vocabulary.
 *
 * @author      Kambiz Asadzadeh
 * @since       13 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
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
    /** Release the resources held by this DPoP replay store. */
    virtual ~DpopReplayStore() = default;

    /** Atomically consumes one (JWK thumbprint, jti) proof tuple.
     * @param jwkThumbprint JWK thumbprint. Borrows the underlying storage.
     * @param jwtId JWT ID. Borrows the underlying storage.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status consumeDpopReplay(
        std::string_view jwkThumbprint, std::string_view jwtId,
        foundation::Instant expiresAt, foundation::Instant now) = 0;

protected:
    /** Construct the DPoP replay store in its initial state. */
    DpopReplayStore() = default;
};

/** @brief Durable replay boundary for authenticated mTLS forwarding assertions. */
class MtlsForwardingReplayStore {
public:
    MtlsForwardingReplayStore(const MtlsForwardingReplayStore&) = delete;
    MtlsForwardingReplayStore& operator=(const MtlsForwardingReplayStore&) = delete;
    /** Release the resources held by this mtls forwarding replay store. */
    virtual ~MtlsForwardingReplayStore() = default;

    /**
     * Consume mtls forwarding replay.
     * @param certificateThumbprint Certificate thumbprint. Borrows the underlying storage.
     * @param nonce Nonce. Borrows the underlying storage.
     * @param expiresAt Time at which the record ceases to be valid.
     * @param now Reference time used for this decision.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] virtual foundation::Status consumeMtlsForwardingReplay(
        std::string_view certificateThumbprint, std::string_view nonce,
        foundation::Instant expiresAt, foundation::Instant now) = 0;

protected:
    /** Construct the mtls forwarding replay store in its initial state. */
    MtlsForwardingReplayStore() = default;
};

/** @brief Temporal and replay policy for a cryptographically verified DPoP proof. */
class DpopService final {
public:
    /**
     * Initialize the DPoP service with the supplied dependencies.
     * @param replays Replays. Keep the referenced object alive while in use.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param proofLifetime Proof lifetime.
     */
    DpopService(DpopReplayStore& replays, const foundation::ClockSource& clock,
                foundation::Duration proofLifetime);
    /**
     * Initialize the DPoP service with the supplied dependencies.
     * @param clock Time source for timestamps and expiry checks. Keep the referenced object alive while in use.
     * @param proofLifetime Proof lifetime.
     */
    DpopService(const foundation::ClockSource& clock,foundation::Duration proofLifetime);

    /**
     * @brief Accepts one already-signature-verified proof and consumes its replay identifier.
     * @param jwkThumbprint RFC 7638 thumbprint of the proof key.
     * @param jwtId DPoP jti claim.
     * @param issuedAt DPoP iat claim.
     * @return Success or the error that prevented completion.
     */
    [[nodiscard]] foundation::Status consume(
        std::string_view jwkThumbprint, std::string_view jwtId,
        foundation::Instant issuedAt);

    // Validate the already verified proof without performing storage I/O.
    // Returns (expiry, observation time) for a single atomic replay write.
    /**
     * @param jwkThumbprint JWK thumbprint. Borrows the underlying storage.
     * @param jwtId JWT ID. Borrows the underlying storage.
     * @param issuedAt Time at which the record was issued.
     * @return The result on success, or an error describing the failure.
     */
    [[nodiscard]] foundation::Result<std::pair<foundation::Instant,foundation::Instant>>
    replayWindow(std::string_view jwkThumbprint,std::string_view jwtId,
        foundation::Instant issuedAt) const;

private:
    DpopReplayStore* m_replays{};
    const foundation::ClockSource* m_clock;
    foundation::Duration m_proofLifetime{};
};

}
